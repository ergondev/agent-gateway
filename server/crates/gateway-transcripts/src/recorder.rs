//! Asynchronous, shutdown-drained transcript capture pipeline.
//!
//! Offloads FastCDC chunking, gzip compression, and dialect normalisation to `spawn_blocking`
//! so live proxy/voice/runner latency stays minimal, while draining all queued writes cleanly
//! during graceful server shutdown.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::warn;

use crate::codec::chunk_and_compress;
use crate::model::{
    new_transcript_id, ExternalTranscriptIngest, IngestOutcome, NormalisedTranscript,
    PayloadDescriptor, RawPayloadDirection, StorageTier, TranscriptError, TranscriptExportItem,
    TranscriptFilter, TranscriptModality, TranscriptRecord, TranscriptUsage,
    DEFAULT_SOURCE_GATEWAY,
};
use crate::normalize::{normalize_turn, TranscriptDialect};
use crate::redact::{redact_headers_btree, redact_path_query};
use crate::store::{StorableTranscript, TranscriptStore};

/// Configuration for [`TranscriptRecorder`].
#[derive(Debug, Clone)]
pub struct TranscriptRecorderConfig {
    pub source_gateway: String,
    pub max_concurrent_writes: usize,
    pub write_timeout: Duration,
    /// Maximum total bytes of raw request/response payloads allowed in the in-memory background
    /// capture queue before overflowing to `spool_dir` (or dropping with metric increment).
    pub max_queued_bytes: usize,
    /// Optional local directory where captures are spooled as NDJSON if Postgres writes fail
    /// after retries, if the memory budget is exceeded, or if shutdown drain times out.
    pub spool_dir: Option<PathBuf>,
    /// Number of retry attempts for transient store errors before spooling/dropping.
    pub max_retries: usize,
}

impl Default for TranscriptRecorderConfig {
    fn default() -> Self {
        Self {
            source_gateway: DEFAULT_SOURCE_GATEWAY.to_string(),
            max_concurrent_writes: 6,
            write_timeout: Duration::from_secs(15),
            max_queued_bytes: 64 * 1024 * 1024, // 64 MiB
            spool_dir: None,
            max_retries: 3,
        }
    }
}

/// Snapshot of runtime transcript capture health metrics (for `/metrics` and alerts).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TranscriptRecorderMetrics {
    pub persisted_total: u64,
    pub spooled_total: u64,
    pub dropped_total: u64,
    pub queued_bytes: usize,
}

#[derive(Default)]
struct RecorderCounters {
    persisted_total: AtomicU64,
    spooled_total: AtomicU64,
    dropped_total: AtomicU64,
    queued_bytes: AtomicUsize,
}

struct ByteBudgetGuard {
    counters: Arc<RecorderCounters>,
    bytes: usize,
}

impl Drop for ByteBudgetGuard {
    fn drop(&mut self) {
        self.counters
            .queued_bytes
            .fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// Raw capture produced by a proxy, voice, or runner turn.
#[derive(Debug, Clone)]
pub struct RawCapture {
    pub source_record_id: Option<String>,
    pub usage_ledger_v2_id: Option<i64>,
    pub recorded_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,

    pub app_id: String,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub account_id: Option<String>,
    pub model: String,
    pub requested_model: Option<String>,
    pub modality: TranscriptModality,
    pub track: String,
    pub dialect: TranscriptDialect,

    pub http_method: Option<String>,
    pub request_path: Option<String>,
    pub request_query: Option<String>,
    pub status_code: Option<i32>,
    pub latency_ms: Option<i64>,
    pub streaming: bool,

    pub usage: TranscriptUsage,

    pub raw_request_headers: BTreeMap<String, Vec<String>>,
    pub raw_response_headers: BTreeMap<String, Vec<String>>,
    pub raw_request_body: Option<Vec<u8>>,
    pub raw_request_content_type: Option<String>,
    pub raw_response_body: Option<Vec<u8>>,
    pub raw_response_content_type: Option<String>,
}

/// Shared transcript recorder wired into proxy, voice, runner, and admin routes.
#[derive(Clone)]
pub struct TranscriptRecorder {
    store: Arc<dyn TranscriptStore>,
    config: TranscriptRecorderConfig,
    permits: Arc<Semaphore>,
    inflight: Arc<Mutex<JoinSet<()>>>,
    closed: Arc<AtomicBool>,
    counters: Arc<RecorderCounters>,
}

impl TranscriptRecorder {
    pub fn new(store: Arc<dyn TranscriptStore>, config: TranscriptRecorderConfig) -> Self {
        let permits = Arc::new(Semaphore::new(config.max_concurrent_writes.max(1)));
        Self {
            store,
            config,
            permits,
            inflight: Arc::new(Mutex::new(JoinSet::new())),
            closed: Arc::new(AtomicBool::new(false)),
            counters: Arc::new(RecorderCounters::default()),
        }
    }

    pub fn store(&self) -> &Arc<dyn TranscriptStore> {
        &self.store
    }

    pub fn source_gateway(&self) -> &str {
        &self.config.source_gateway
    }

    pub fn metrics(&self) -> TranscriptRecorderMetrics {
        TranscriptRecorderMetrics {
            persisted_total: self.counters.persisted_total.load(Ordering::Relaxed),
            spooled_total: self.counters.spooled_total.load(Ordering::Relaxed),
            dropped_total: self.counters.dropped_total.load(Ordering::Relaxed),
            queued_bytes: self.counters.queued_bytes.load(Ordering::Relaxed),
        }
    }

    /// Synchronously builds, compresses, normalises, and persists a captured turn.
    pub async fn record_now(&self, capture: RawCapture) -> Result<IngestOutcome, TranscriptError> {
        let source_gateway = self.config.source_gateway.clone();
        let storable = tokio::task::spawn_blocking(move || build_storable(source_gateway, capture))
            .await
            .map_err(|e| {
                TranscriptError::Store(format!("transcript encoding task failed: {e}"))
            })??;
        let out = self.store.insert(storable).await?;
        self.counters
            .persisted_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    /// Schedules persistence of a captured turn in the background, bounded by `max_queued_bytes`,
    /// retried on transient store errors, spooled to disk on exhaustion, and tracked for graceful
    /// shutdown.
    pub fn record_background(&self, capture: RawCapture) {
        let approx_bytes = estimate_capture_bytes(&capture);
        if self.closed.load(Ordering::Acquire) {
            self.spool_or_drop(&capture, "recorder closed during shutdown");
            return;
        }

        // Enforce in-memory byte budget atomically (H3).
        let max_bytes = self.config.max_queued_bytes.max(1);
        let mut current = self.counters.queued_bytes.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(approx_bytes);
            if next > max_bytes {
                self.spool_or_drop(&capture, "in-memory capture byte budget exceeded");
                return;
            }
            match self.counters.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let budget_guard = ByteBudgetGuard {
            counters: Arc::clone(&self.counters),
            bytes: approx_bytes,
        };

        let permits = Arc::clone(&self.permits);
        let handle_store = Arc::clone(&self.store);
        let source_gateway = self.config.source_gateway.clone();
        let timeout = self.config.write_timeout;
        let max_retries = self.config.max_retries;
        let spool_dir = self.config.spool_dir.clone();
        let counters = Arc::clone(&self.counters);

        let mut set = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            drop(set);
            drop(budget_guard);
            self.spool_or_drop(&capture, "recorder closed during shutdown");
            return;
        }
        // Reap already-finished tasks so the JoinSet stays small.
        while set.try_join_next().is_some() {}
        set.spawn(async move {
            let _budget_guard = budget_guard;
            let Ok(permit) = permits.acquire_owned().await else {
                spool_or_drop_static(
                    &capture,
                    &source_gateway,
                    spool_dir.as_deref(),
                    &counters,
                    "semaphore closed",
                );
                return;
            };
            let _permit = permit;
            let capture_for_spool = spool_dir.as_ref().map(|_| capture.clone());
            let sg_for_build = source_gateway.clone();
            let storable =
                match tokio::task::spawn_blocking(move || build_storable(sg_for_build, capture))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        warn!(%err, "failed to encode transcript for storage");
                        if let Some(cap) = capture_for_spool {
                            spool_or_drop_static(
                                &cap,
                                &source_gateway,
                                spool_dir.as_deref(),
                                &counters,
                                "encode error",
                            );
                        } else {
                            counters.dropped_total.fetch_add(1, Ordering::Relaxed);
                        }
                        return;
                    }
                    Err(err) => {
                        warn!(%err, "transcript encoding task panicked");
                        if let Some(cap) = capture_for_spool {
                            spool_or_drop_static(
                                &cap,
                                &source_gateway,
                                spool_dir.as_deref(),
                                &counters,
                                "encode panic",
                            );
                        } else {
                            counters.dropped_total.fetch_add(1, Ordering::Relaxed);
                        }
                        return;
                    }
                };

            let attempts = max_retries.max(1);
            let mut last_err: Option<String> = None;
            for attempt in 0..attempts {
                if attempt > 0 {
                    let backoff_ms =
                        100u64.saturating_mul(3u64.saturating_pow((attempt - 1) as u32));
                    tokio::time::sleep(Duration::from_millis(backoff_ms.min(2000))).await;
                }
                match tokio::time::timeout(timeout, handle_store.insert(storable.clone())).await {
                    Ok(Ok(_)) => {
                        counters.persisted_total.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    Ok(Err(TranscriptError::Conflict(msg))) => {
                        warn!(%msg, "transcript conflict; not retrying");
                        counters.dropped_total.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    Ok(Err(err)) => {
                        last_err = Some(err.to_string());
                    }
                    Err(_) => {
                        last_err = Some("write timeout".to_string());
                    }
                }
            }
            let reason = last_err.unwrap_or_else(|| "unknown error".to_string());
            warn!(error = %reason, attempts, "failed to persist transcript after retries");
            if let Some(cap) = capture_for_spool {
                spool_or_drop_static(
                    &cap,
                    &source_gateway,
                    spool_dir.as_deref(),
                    &counters,
                    &reason,
                );
            } else {
                counters.dropped_total.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    fn spool_or_drop(&self, capture: &RawCapture, reason: &str) {
        spool_or_drop_static(
            capture,
            &self.config.source_gateway,
            self.config.spool_dir.as_deref(),
            &self.counters,
            reason,
        );
    }

    /// Persists an externally ingested record (for dual-track cutover with legacy `ergon-gateway`).
    pub async fn ingest_external(
        &self,
        ingest: ExternalTranscriptIngest,
    ) -> Result<IngestOutcome, TranscriptError> {
        validate_external_ingest(&ingest)?;
        let storable = tokio::task::spawn_blocking(move || build_storable_external(ingest))
            .await
            .map_err(|e| TranscriptError::Store(format!("external ingest task failed: {e}")))??;
        let out = self.store.insert(storable).await?;
        self.counters
            .persisted_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    /// Exports matching transcript records (optionally with base64-encoded raw payloads)
    /// for NDJSON archival or dual-track cutover sync.
    pub async fn export_batch(
        &self,
        filter: &TranscriptFilter,
        include_raw: bool,
    ) -> Result<Vec<TranscriptExportItem>, TranscriptError> {
        let page = self.store.list(filter).await?;
        let mut out = Vec::with_capacity(page.items.len());
        for summary in page.items {
            if let Some(item) = self.export_one(&summary.id, include_raw).await? {
                out.push(item);
            }
        }
        Ok(out)
    }

    /// Exports a single transcript record (optionally with base64-encoded raw payloads) for
    /// streaming NDJSON export without buffering the full batch in memory (H6).
    pub async fn export_one(
        &self,
        id: &str,
        include_raw: bool,
    ) -> Result<Option<TranscriptExportItem>, TranscriptError> {
        let Some(record) = self.store.get(id).await? else {
            return Ok(None);
        };
        let (raw_request_base64, raw_response_base64) = if include_raw {
            let req = self
                .store
                .get_raw_payload(&record.id, RawPayloadDirection::Request)
                .await?
                .map(|(b, _)| STANDARD.encode(b));
            let resp = self
                .store
                .get_raw_payload(&record.id, RawPayloadDirection::Response)
                .await?
                .map(|(b, _)| STANDARD.encode(b));
            (req, resp)
        } else {
            (None, None)
        };
        Ok(Some(TranscriptExportItem {
            record,
            raw_request_base64,
            raw_response_base64,
        }))
    }

    /// Closes the recorder to new background writes and waits up to `budget` for all in-flight
    /// background transcript writes to complete (H5). Returns the number of unfinished tasks if
    /// the budget expired.
    pub async fn drain(&self, budget: Duration) -> usize {
        self.closed.store(true, Ordering::Release);
        let mut set = {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        if set.is_empty() {
            return 0;
        }
        if budget.is_zero() {
            let remaining = set.len();
            warn!(
                remaining,
                "transcript drain skipped due to zero shutdown budget"
            );
            self.counters
                .dropped_total
                .fetch_add(remaining as u64, Ordering::Relaxed);
            return remaining;
        }
        let finished =
            tokio::time::timeout(budget, async { while set.join_next().await.is_some() {} }).await;
        if finished.is_err() {
            let remaining = set.len();
            warn!(
                remaining,
                budget_ms = budget.as_millis() as u64,
                "transcript drain timed out with unfinished writes"
            );
            self.counters
                .dropped_total
                .fetch_add(remaining as u64, Ordering::Relaxed);
            return remaining;
        }
        0
    }
}

fn estimate_capture_bytes(capture: &RawCapture) -> usize {
    capture.raw_request_body.as_ref().map_or(0, Vec::len)
        + capture.raw_response_body.as_ref().map_or(0, Vec::len)
        + 1024
}

fn spool_or_drop_static(
    capture: &RawCapture,
    source_gateway: &str,
    spool_dir: Option<&Path>,
    counters: &RecorderCounters,
    reason: &str,
) {
    if let Some(dir) = spool_dir {
        if let Err(err) = write_spool_line(dir, source_gateway, capture) {
            warn!(%err, reason, "failed to spool transcript to disk; transcript lost");
            counters.dropped_total.fetch_add(1, Ordering::Relaxed);
        } else {
            warn!(reason, dir = %dir.display(), "spooled transcript to disk for replay");
            counters.spooled_total.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        warn!(reason, "transcript dropped (no spool_dir configured)");
        counters.dropped_total.fetch_add(1, Ordering::Relaxed);
    }
}

fn write_spool_line(
    dir: &Path,
    source_gateway: &str,
    capture: &RawCapture,
) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(dir)?;
    let ingest = ExternalTranscriptIngest {
        source_gateway: source_gateway.to_string(),
        source_record_id: capture
            .source_record_id
            .clone()
            .unwrap_or_else(new_transcript_id),
        recorded_at: capture.recorded_at,
        completed_at: capture.completed_at,
        app_id: capture.app_id.clone(),
        project: capture.project.clone(),
        issue_id: capture.issue_id.clone(),
        agent_id: capture.agent_id.clone(),
        session_id: capture.session_id.clone(),
        provider: capture.provider.clone(),
        account_id: capture.account_id.clone(),
        model: capture.model.clone(),
        requested_model: capture.requested_model.clone(),
        modality: capture.modality,
        track: capture.track.clone(),
        api_dialect: capture.dialect.as_str().to_string(),
        http_method: capture.http_method.clone(),
        request_path: capture
            .request_path
            .as_deref()
            .map(|p| redact_path_query(p, capture.request_query.as_deref())),
        status_code: capture.status_code,
        latency_ms: capture.latency_ms,
        streaming: capture.streaming,
        finish_reason: None,
        usage: capture.usage,
        raw_request_headers: redact_headers_btree(&capture.raw_request_headers),
        raw_response_headers: redact_headers_btree(&capture.raw_response_headers),
        raw_request_base64: capture
            .raw_request_body
            .as_deref()
            .map(|b| STANDARD.encode(b)),
        raw_request_content_type: capture.raw_request_content_type.clone(),
        raw_response_base64: capture
            .raw_response_body
            .as_deref()
            .map(|b| STANDARD.encode(b)),
        raw_response_content_type: capture.raw_response_content_type.clone(),
        normalised: None,
    };
    let line = serde_json::to_string(&ingest)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let path = dir.join("transcript-spool.ndjson");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Validates an [`ExternalTranscriptIngest`] payload before storage (L3).
pub fn validate_external_ingest(ingest: &ExternalTranscriptIngest) -> Result<(), TranscriptError> {
    const MAX_ID_LEN: usize = 256;
    let check_required = |name: &str, val: &str| -> Result<(), TranscriptError> {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Err(TranscriptError::InvalidInput(format!(
                "{name} must not be empty"
            )));
        }
        if trimmed.len() > MAX_ID_LEN {
            return Err(TranscriptError::InvalidInput(format!(
                "{name} exceeds maximum length of {MAX_ID_LEN} bytes"
            )));
        }
        Ok(())
    };
    let check_opt_len = |name: &str, val: Option<&str>| -> Result<(), TranscriptError> {
        if let Some(v) = val {
            if v.len() > MAX_ID_LEN {
                return Err(TranscriptError::InvalidInput(format!(
                    "{name} exceeds maximum length of {MAX_ID_LEN} bytes"
                )));
            }
        }
        Ok(())
    };

    check_required("source_gateway", &ingest.source_gateway)?;
    check_required("source_record_id", &ingest.source_record_id)?;
    check_required("app_id", &ingest.app_id)?;
    check_required("provider", &ingest.provider)?;
    check_required("model", &ingest.model)?;
    check_opt_len("project", ingest.project.as_deref())?;
    check_opt_len("issue_id", ingest.issue_id.as_deref())?;
    check_opt_len("agent_id", ingest.agent_id.as_deref())?;
    check_opt_len("session_id", ingest.session_id.as_deref())?;
    check_opt_len("account_id", ingest.account_id.as_deref())?;

    if ingest.latency_ms.is_some_and(|v| v < 0) {
        return Err(TranscriptError::InvalidInput(
            "latency_ms must not be negative".to_string(),
        ));
    }
    let u = &ingest.usage;
    if u.input_tokens < 0
        || u.output_tokens < 0
        || u.cache_read_tokens < 0
        || u.cache_write_tokens < 0
        || u.reasoning_tokens < 0
        || u.tts_characters < 0
        || u.audio_input_ms < 0
        || u.audio_output_ms < 0
        || u.cost_usd_micros.is_some_and(|c| c < 0)
    {
        return Err(TranscriptError::InvalidInput(
            "usage counters and cost_usd_micros must not be negative".to_string(),
        ));
    }
    Ok(())
}

fn build_storable(
    source_gateway: String,
    capture: RawCapture,
) -> Result<StorableTranscript, TranscriptError> {
    let id = new_transcript_id();
    let source_record_id = capture.source_record_id.unwrap_or_else(|| id.clone());

    let norm_out = normalize_turn(
        capture.dialect,
        capture.raw_request_body.as_deref(),
        capture.raw_response_body.as_deref(),
        capture.raw_response_content_type.as_deref(),
        capture.streaming,
    );

    let raw_request = capture
        .raw_request_body
        .as_deref()
        .map(|bytes| chunk_and_compress(bytes, capture.raw_request_content_type.clone()))
        .transpose()?;
    let raw_response = capture
        .raw_response_body
        .as_deref()
        .map(|bytes| chunk_and_compress(bytes, capture.raw_response_content_type.clone()))
        .transpose()?;
    let system_prompt_payload = norm_out
        .system_prompt_bytes
        .as_deref()
        .map(|bytes| chunk_and_compress(bytes, Some("text/plain; charset=utf-8".to_string())))
        .transpose()?;
    let tools_payload = norm_out
        .tools_bytes
        .as_deref()
        .map(|bytes| chunk_and_compress(bytes, Some("application/json".to_string())))
        .transpose()?;

    let request_path = capture
        .request_path
        .as_deref()
        .map(|p| redact_path_query(p, capture.request_query.as_deref()));

    let record = TranscriptRecord {
        id,
        source_gateway,
        source_record_id,
        usage_ledger_v2_id: capture.usage_ledger_v2_id,
        recorded_at: capture.recorded_at,
        completed_at: capture.completed_at,
        app_id: capture.app_id,
        project: capture.project,
        issue_id: capture.issue_id,
        agent_id: capture.agent_id,
        session_id: capture.session_id,
        provider: capture.provider,
        account_id: capture.account_id,
        model: capture.model,
        requested_model: capture.requested_model,
        modality: capture.modality,
        track: capture.track,
        api_dialect: capture.dialect.as_str().to_string(),
        http_method: capture.http_method,
        request_path,
        status_code: capture.status_code,
        latency_ms: capture.latency_ms,
        streaming: capture.streaming,
        finish_reason: norm_out.normalised.output.finish_reason.clone(),
        usage: capture.usage,
        raw_request_headers: redact_headers_btree(&capture.raw_request_headers),
        raw_response_headers: redact_headers_btree(&capture.raw_response_headers),
        raw_request: raw_request.as_ref().map(|p| PayloadDescriptor {
            sha256: p.sha256.clone(),
            raw_bytes: p.raw_bytes as i64,
            content_type: p.content_type.clone(),
        }),
        raw_response: raw_response.as_ref().map(|p| PayloadDescriptor {
            sha256: p.sha256.clone(),
            raw_bytes: p.raw_bytes as i64,
            content_type: p.content_type.clone(),
        }),
        system_prompt_sha256: system_prompt_payload.as_ref().map(|p| p.sha256.clone()),
        tools_sha256: tools_payload.as_ref().map(|p| p.sha256.clone()),
        normalised: norm_out.normalised,
        redaction_applied: true,
        storage_tier: StorageTier::HotPg,
        archive_ref: None,
    };

    Ok(StorableTranscript {
        record,
        raw_request,
        raw_response,
        system_prompt_payload,
        tools_payload,
    })
}

fn build_storable_external(
    ingest: ExternalTranscriptIngest,
) -> Result<StorableTranscript, TranscriptError> {
    let raw_req_bytes = ingest
        .raw_request_base64
        .as_deref()
        .map(|s| {
            STANDARD.decode(s).map_err(|e| {
                TranscriptError::InvalidInput(format!("invalid raw_request_base64: {e}"))
            })
        })
        .transpose()?;
    let raw_resp_bytes = ingest
        .raw_response_base64
        .as_deref()
        .map(|s| {
            STANDARD.decode(s).map_err(|e| {
                TranscriptError::InvalidInput(format!("invalid raw_response_base64: {e}"))
            })
        })
        .transpose()?;

    let dialect = TranscriptDialect::parse(&ingest.api_dialect);
    let computed = normalize_turn(
        dialect,
        raw_req_bytes.as_deref(),
        raw_resp_bytes.as_deref(),
        ingest.raw_response_content_type.as_deref(),
        ingest.streaming,
    );

    let normalised: NormalisedTranscript = ingest.normalised.unwrap_or(computed.normalised);
    let sys_bytes = normalised
        .system_prompt
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec())
        .or(computed.system_prompt_bytes);

    let raw_request = raw_req_bytes
        .as_deref()
        .map(|b| chunk_and_compress(b, ingest.raw_request_content_type.clone()))
        .transpose()?;
    let raw_response = raw_resp_bytes
        .as_deref()
        .map(|b| chunk_and_compress(b, ingest.raw_response_content_type.clone()))
        .transpose()?;
    let system_prompt_payload = sys_bytes
        .as_deref()
        .map(|b| chunk_and_compress(b, Some("text/plain; charset=utf-8".to_string())))
        .transpose()?;
    let tools_payload = computed
        .tools_bytes
        .as_deref()
        .map(|b| chunk_and_compress(b, Some("application/json".to_string())))
        .transpose()?;

    let id = new_transcript_id();
    let finish_reason = ingest
        .finish_reason
        .or_else(|| normalised.output.finish_reason.clone());

    let record = TranscriptRecord {
        id,
        source_gateway: ingest.source_gateway,
        source_record_id: ingest.source_record_id,
        usage_ledger_v2_id: None,
        recorded_at: ingest.recorded_at,
        completed_at: ingest.completed_at,
        app_id: ingest.app_id,
        project: ingest.project,
        issue_id: ingest.issue_id,
        agent_id: ingest.agent_id,
        session_id: ingest.session_id,
        provider: ingest.provider,
        account_id: ingest.account_id,
        model: ingest.model,
        requested_model: ingest.requested_model,
        modality: ingest.modality,
        track: ingest.track,
        api_dialect: ingest.api_dialect,
        http_method: ingest.http_method,
        request_path: ingest.request_path.map(|p| {
            if let Some((path, q)) = p.split_once('?') {
                redact_path_query(path, Some(q))
            } else {
                p
            }
        }),
        status_code: ingest.status_code,
        latency_ms: ingest.latency_ms,
        streaming: ingest.streaming,
        finish_reason,
        usage: ingest.usage,
        raw_request_headers: redact_headers_btree(&ingest.raw_request_headers),
        raw_response_headers: redact_headers_btree(&ingest.raw_response_headers),
        raw_request: raw_request.as_ref().map(|p| PayloadDescriptor {
            sha256: p.sha256.clone(),
            raw_bytes: p.raw_bytes as i64,
            content_type: p.content_type.clone(),
        }),
        raw_response: raw_response.as_ref().map(|p| PayloadDescriptor {
            sha256: p.sha256.clone(),
            raw_bytes: p.raw_bytes as i64,
            content_type: p.content_type.clone(),
        }),
        system_prompt_sha256: system_prompt_payload.as_ref().map(|p| p.sha256.clone()),
        tools_sha256: tools_payload.as_ref().map(|p| p.sha256.clone()),
        normalised,
        redaction_applied: true,
        storage_tier: StorageTier::HotPg,
        archive_ref: None,
    };

    Ok(StorableTranscript {
        record,
        raw_request,
        raw_response,
        system_prompt_payload,
        tools_payload,
    })
}
