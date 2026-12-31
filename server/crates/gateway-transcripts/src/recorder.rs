//! Asynchronous, shutdown-drained transcript capture pipeline.
//!
//! Offloads FastCDC chunking, gzip compression, and dialect normalisation to `spawn_blocking`
//! so live proxy/voice/runner latency stays minimal, while draining all queued writes cleanly
//! during graceful server shutdown.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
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
    /// write queue before overflowing to `spool_dir` (or dropping with metric increment).
    pub max_queued_bytes: usize,
    /// Separate maximum total bytes allowed for live in-flight streaming/voice/runner capture
    /// buffers so long-lived sessions can never starve the background write queue (R3-1).
    pub max_live_bytes: usize,
    /// Maximum live capture buffer bytes a single app may hold simultaneously (R3-1).
    pub max_live_bytes_per_app: usize,
    /// Optional local directory where captures are spooled as NDJSON if Postgres writes fail
    /// after retries, if the memory budget is exceeded, or if shutdown drain times out.
    pub spool_dir: Option<PathBuf>,
    /// Maximum size in bytes of the local spool file before further overflow captures are dropped.
    pub max_spool_bytes: u64,
    /// Maximum total bytes of raw payloads queued for background overflow spooling (R4-2).
    pub max_spool_queued_bytes: usize,
    /// Number of retry attempts for transient store errors before spooling/dropping.
    pub max_retries: usize,
}

impl Default for TranscriptRecorderConfig {
    fn default() -> Self {
        Self {
            source_gateway: DEFAULT_SOURCE_GATEWAY.to_string(),
            max_concurrent_writes: 6,
            write_timeout: Duration::from_secs(15),
            max_queued_bytes: 64 * 1024 * 1024,       // 64 MiB
            max_live_bytes: 64 * 1024 * 1024,         // 64 MiB (isolated from write queue)
            max_live_bytes_per_app: 16 * 1024 * 1024, // 16 MiB per app
            spool_dir: None,
            max_spool_bytes: 256 * 1024 * 1024,       // 256 MiB
            max_spool_queued_bytes: 32 * 1024 * 1024, // 32 MiB
            max_retries: 5,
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
    pub spool_queued_bytes: usize,
}

#[derive(Default)]
struct RecorderCounters {
    persisted_total: AtomicU64,
    spooled_total: AtomicU64,
    dropped_total: AtomicU64,
    queued_bytes: AtomicUsize,
    spool_queued_bytes: AtomicUsize,
    live_bytes: AtomicUsize,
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

struct SpoolByteBudgetGuard {
    counters: Arc<RecorderCounters>,
    bytes: usize,
}

impl Drop for SpoolByteBudgetGuard {
    fn drop(&mut self) {
        self.counters
            .spool_queued_bytes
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
    spool_tasks: Arc<Mutex<JoinSet<()>>>,
    spool_permits: Arc<Semaphore>,
    spool_encode_permits: Arc<Semaphore>,
    pending_captures: Arc<Mutex<HashMap<u64, RawCapture>>>,
    live_bytes_by_app: Arc<Mutex<HashMap<String, usize>>>,
    next_seq: Arc<AtomicU64>,
    spool_lock: Arc<Mutex<()>>,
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
            spool_tasks: Arc::new(Mutex::new(JoinSet::new())),
            spool_permits: Arc::new(Semaphore::new(64)),
            spool_encode_permits: Arc::new(Semaphore::new(2)),
            pending_captures: Arc::new(Mutex::new(HashMap::new())),
            live_bytes_by_app: Arc::new(Mutex::new(HashMap::new())),
            next_seq: Arc::new(AtomicU64::new(1)),
            spool_lock: Arc::new(Mutex::new(())),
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
            spool_queued_bytes: self.counters.spool_queued_bytes.load(Ordering::Relaxed),
        }
    }

    /// Returns S3 Parquet writer and chunk deduplication metrics from the backing store.
    pub fn s3_metrics(&self) -> crate::store::S3MetricsSnapshot {
        self.store.s3_metrics()
    }

    /// Reserves `bytes` against the dedicated live-buffer byte budget (`max_live_bytes`),
    /// completely isolated from `max_queued_bytes` so live streams/voice sessions cannot starve
    /// background transcript persistence (R3-1).
    pub fn try_reserve_live_bytes(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let max_bytes = self.config.max_live_bytes.max(1);
        let mut current = self.counters.live_bytes.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(bytes);
            if next > max_bytes {
                return false;
            }
            match self.counters.live_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// Releases previously reserved live capture bytes back to the live-buffer budget.
    pub fn release_live_bytes(&self, bytes: usize) {
        if bytes > 0 {
            self.counters.live_bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    /// Reserves `bytes` against both the per-app live-buffer cap (`max_live_bytes_per_app`) and
    /// the global live-buffer cap (`max_live_bytes`) so one app cannot starve others (R3-1).
    pub fn try_reserve_live_bytes_for_app(&self, app_id: &str, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let per_app_cap = self.config.max_live_bytes_per_app.max(1);
        {
            let mut map = self
                .live_bytes_by_app
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = map.entry(app_id.to_string()).or_insert(0);
            let next = entry.saturating_add(bytes);
            if next > per_app_cap {
                return false;
            }
            *entry = next;
        }
        if !self.try_reserve_live_bytes(bytes) {
            let mut map = self
                .live_bytes_by_app
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = map.get_mut(app_id) {
                *entry = entry.saturating_sub(bytes);
                if *entry == 0 {
                    map.remove(app_id);
                }
            }
            return false;
        }
        true
    }

    /// Releases previously reserved live capture bytes for `app_id`.
    pub fn release_live_bytes_for_app(&self, app_id: &str, bytes: usize) {
        if bytes == 0 {
            return;
        }
        {
            let mut map = self
                .live_bytes_by_app
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = map.get_mut(app_id) {
                *entry = entry.saturating_sub(bytes);
                if *entry == 0 {
                    map.remove(app_id);
                }
            }
        }
        self.release_live_bytes(bytes);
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
            self.spool_or_drop_background(capture, "recorder closed during shutdown");
            return;
        }

        // Enforce in-memory byte budget atomically (H3).
        let max_bytes = self.config.max_queued_bytes.max(1);
        let mut current = self.counters.queued_bytes.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(approx_bytes);
            if next > max_bytes {
                self.spool_or_drop_background(capture, "in-memory capture byte budget exceeded");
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
        let max_spool_bytes = self.config.max_spool_bytes;
        let spool_lock = Arc::clone(&self.spool_lock);
        let pending_captures = Arc::clone(&self.pending_captures);
        let counters = Arc::clone(&self.counters);

        let mut set = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            drop(set);
            drop(budget_guard);
            self.spool_or_drop_background(capture, "recorder closed during shutdown");
            return;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        if spool_dir.is_some() {
            pending_captures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(seq, capture.clone());
        }
        // Reap already-finished tasks so the JoinSet stays small.
        while set.try_join_next().is_some() {}
        set.spawn(async move {
            let _budget_guard = budget_guard;
            let Ok(permit) = permits.acquire_owned().await else {
                let cap = pending_captures
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&seq)
                    .unwrap_or(capture);
                spool_or_drop_async(
                    cap,
                    source_gateway,
                    spool_dir,
                    max_spool_bytes,
                    spool_lock,
                    counters,
                    "semaphore closed".to_string(),
                )
                .await;
                return;
            };
            let _permit = permit;
            let sg_for_build = source_gateway.clone();
            let storable =
                match tokio::task::spawn_blocking(move || build_storable(sg_for_build, capture))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        warn!(%err, "failed to encode transcript for storage");
                        let cap = pending_captures
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&seq);
                        if let Some(cap) = cap {
                            spool_or_drop_async(
                                cap,
                                source_gateway,
                                spool_dir,
                                max_spool_bytes,
                                spool_lock,
                                counters,
                                "encode error".to_string(),
                            )
                            .await;
                        } else {
                            counters.dropped_total.fetch_add(1, Ordering::Relaxed);
                        }
                        return;
                    }
                    Err(err) => {
                        warn!(%err, "transcript encoding task panicked");
                        let cap = pending_captures
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&seq);
                        if let Some(cap) = cap {
                            spool_or_drop_async(
                                cap,
                                source_gateway,
                                spool_dir,
                                max_spool_bytes,
                                spool_lock,
                                counters,
                                "encode panic".to_string(),
                            )
                            .await;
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
                        200u64.saturating_mul(2u64.saturating_pow((attempt - 1) as u32));
                    tokio::time::sleep(Duration::from_millis(backoff_ms.min(2000))).await;
                }
                match tokio::time::timeout(timeout, handle_store.insert(storable.clone())).await {
                    Ok(Ok(_)) => {
                        pending_captures
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&seq);
                        counters.persisted_total.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    Ok(Err(TranscriptError::Conflict(msg))) => {
                        pending_captures
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&seq);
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
            let cap = pending_captures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&seq);
            if let Some(cap) = cap {
                spool_or_drop_async(
                    cap,
                    source_gateway,
                    spool_dir,
                    max_spool_bytes,
                    spool_lock,
                    counters,
                    reason,
                )
                .await;
            } else {
                counters.dropped_total.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// Offloads overflow or post-close spooling onto a bounded, byte-budgeted, drain-tracked
    /// blocking task so Tokio async worker threads never run base64/JSON/file I/O or wait on
    /// `spool_lock`, and overflow memory stays strictly bounded (R3-2, R4-2).
    fn spool_or_drop_background(&self, capture: RawCapture, reason: &'static str) {
        if self.config.spool_dir.is_none() {
            warn!(reason, "transcript dropped (no spool_dir configured)");
            self.counters.dropped_total.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let approx_bytes = estimate_capture_bytes(&capture);
        let max_spool_queued = self.config.max_spool_queued_bytes.max(1);
        let mut current = self.counters.spool_queued_bytes.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(approx_bytes);
            if next > max_spool_queued {
                warn!(
                    reason,
                    approx_bytes,
                    max_spool_queued,
                    "overflow spool byte budget exceeded; transcript dropped"
                );
                self.counters.dropped_total.fetch_add(1, Ordering::Relaxed);
                return;
            }
            match self.counters.spool_queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let spool_budget_guard = SpoolByteBudgetGuard {
            counters: Arc::clone(&self.counters),
            bytes: approx_bytes,
        };
        let Ok(permit) = Arc::clone(&self.spool_permits).try_acquire_owned() else {
            drop(spool_budget_guard);
            warn!(
                reason,
                "overflow spool task queue saturated; transcript dropped"
            );
            self.counters.dropped_total.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let encode_permits = Arc::clone(&self.spool_encode_permits);
        let source_gateway = self.config.source_gateway.clone();
        let spool_dir = self.config.spool_dir.clone();
        let max_spool_bytes = self.config.max_spool_bytes;
        let spool_lock = Arc::clone(&self.spool_lock);
        let counters = Arc::clone(&self.counters);
        let mut spool_set = self
            .spool_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while spool_set.try_join_next().is_some() {}
        spool_set.spawn(async move {
            let _budget_guard = spool_budget_guard;
            let _permit = permit;
            // Limit concurrent base64/JSON encoding so memory never spikes before `spool_lock` (R4-2).
            let Ok(_encode_permit) = encode_permits.acquire_owned().await else {
                counters.dropped_total.fetch_add(1, Ordering::Relaxed);
                return;
            };
            spool_or_drop_async(
                capture,
                source_gateway,
                spool_dir,
                max_spool_bytes,
                spool_lock,
                counters,
                reason.to_string(),
            )
            .await;
        });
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
    /// Drains all queued/in-flight transcript writes and overflow spool tasks within `budget`.
    /// Returns the number of unfinished writes that were aborted (and spooled if `spool_dir` is
    /// configured, or dropped otherwise).
    pub async fn drain(&self, budget: Duration) -> usize {
        let start = std::time::Instant::now();
        self.closed.store(true, Ordering::Release);
        let mut set = {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        let unfinished = if set.is_empty() {
            0
        } else if budget.is_zero() {
            let remaining = set.len();
            set.abort_all();
            while set.join_next().await.is_some() {}
            warn!(
                remaining,
                "transcript drain skipped due to zero shutdown budget"
            );
            self.spool_unfinished_after_drain(remaining, "zero shutdown drain budget")
                .await
        } else {
            let finished =
                tokio::time::timeout(budget, async { while set.join_next().await.is_some() {} })
                    .await;
            if finished.is_err() {
                let remaining = set.len();
                set.abort_all();
                while set.join_next().await.is_some() {}
                warn!(
                    remaining,
                    budget_ms = budget.as_millis() as u64,
                    "transcript drain timed out with unfinished writes"
                );
                self.spool_unfinished_after_drain(remaining, "shutdown drain timeout")
                    .await
            } else {
                0
            }
        };

        // Drain any background overflow spool tasks spawned before or during shutdown (R3-2, R4-5).
        let mut spool_set = {
            let mut guard = self
                .spool_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        let mut lost_spool = 0usize;
        if !spool_set.is_empty() {
            let remaining_budget = budget.saturating_sub(start.elapsed());
            let timed_out = if remaining_budget.is_zero() {
                true
            } else {
                tokio::time::timeout(remaining_budget, async {
                    while spool_set.join_next().await.is_some() {}
                })
                .await
                .is_err()
            };
            if timed_out {
                lost_spool = spool_set.len();
                spool_set.abort_all();
                while spool_set.join_next().await.is_some() {}
                if lost_spool > 0 {
                    warn!(
                        lost_spool,
                        budget_ms = budget.as_millis() as u64,
                        "transcript drain timed out with unfinished overflow spool tasks"
                    );
                    self.counters
                        .dropped_total
                        .fetch_add(lost_spool as u64, Ordering::Relaxed);
                }
            }
        }
        // Flush any buffered Parquet batches in the backing store within the remaining budget.
        let flush_budget = budget.saturating_sub(start.elapsed());
        if !flush_budget.is_zero() {
            match tokio::time::timeout(flush_budget, self.store.flush()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    warn!(%err, "transcript store flush failed during shutdown drain");
                }
                Err(_) => {
                    warn!(
                        budget_ms = flush_budget.as_millis() as u64,
                        "transcript store flush timed out during shutdown drain"
                    );
                }
            }
        }
        unfinished.saturating_add(lost_spool)
    }

    async fn spool_unfinished_after_drain(&self, remaining: usize, reason: &str) -> usize {
        let pending: Vec<RawCapture> = {
            let mut guard = self
                .pending_captures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain().map(|(_, cap)| cap).collect()
        };
        if self.config.spool_dir.is_some() && !pending.is_empty() {
            let count = pending.len();
            let source_gateway = self.config.source_gateway.clone();
            let spool_dir = self.config.spool_dir.clone();
            let max_spool_bytes = self.config.max_spool_bytes;
            let spool_lock = Arc::clone(&self.spool_lock);
            let counters = Arc::clone(&self.counters);
            let reason_owned = reason.to_string();
            let _ = tokio::task::spawn_blocking(move || {
                for cap in pending {
                    spool_or_drop_static(
                        &cap,
                        &source_gateway,
                        spool_dir.as_deref(),
                        max_spool_bytes,
                        &spool_lock,
                        &counters,
                        &reason_owned,
                    );
                }
            })
            .await;
            return count;
        }
        self.counters
            .dropped_total
            .fetch_add(remaining as u64, Ordering::Relaxed);
        remaining
    }
}

fn estimate_capture_bytes(capture: &RawCapture) -> usize {
    capture.raw_request_body.as_ref().map_or(0, Vec::len)
        + capture.raw_response_body.as_ref().map_or(0, Vec::len)
        + 1024
}

async fn spool_or_drop_async(
    capture: RawCapture,
    source_gateway: String,
    spool_dir: Option<PathBuf>,
    max_spool_bytes: u64,
    spool_lock: Arc<Mutex<()>>,
    counters: Arc<RecorderCounters>,
    reason: String,
) {
    let _ = tokio::task::spawn_blocking(move || {
        spool_or_drop_static(
            &capture,
            &source_gateway,
            spool_dir.as_deref(),
            max_spool_bytes,
            &spool_lock,
            &counters,
            &reason,
        );
    })
    .await;
}

fn spool_or_drop_static(
    capture: &RawCapture,
    source_gateway: &str,
    spool_dir: Option<&Path>,
    max_spool_bytes: u64,
    spool_lock: &Mutex<()>,
    counters: &RecorderCounters,
    reason: &str,
) {
    if let Some(dir) = spool_dir {
        if let Err(err) =
            write_spool_line(dir, source_gateway, capture, max_spool_bytes, spool_lock)
        {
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
    max_spool_bytes: u64,
    spool_lock: &Mutex<()>,
) -> Result<(), std::io::Error> {
    let ingest = ExternalTranscriptIngest {
        source_gateway: source_gateway.to_string(),
        source_record_id: capture
            .source_record_id
            .clone()
            .unwrap_or_else(new_transcript_id),
        usage_ledger_v2_id: capture.usage_ledger_v2_id,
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
    let mut buf = serde_json::to_vec(&ingest)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    buf.push(b'\n');

    let _guard = spool_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(unix)]
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
    }
    let path = dir.join("transcript-spool.ndjson");
    let current_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if max_spool_bytes > 0 && current_len.saturating_add(buf.len() as u64) > max_spool_bytes {
        return Err(std::io::Error::other(format!(
            "transcript spool file exceeded max_spool_bytes ({max_spool_bytes})"
        )));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path)?;
    if let Err(err) = file.write_all(&buf) {
        let _ = file.set_len(current_len);
        return Err(err);
    }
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

    let project = ingest
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| ingest.app_id.clone());

    let record = TranscriptRecord {
        id,
        source_gateway: ingest.source_gateway,
        source_record_id: ingest.source_record_id,
        usage_ledger_v2_id: ingest.usage_ledger_v2_id,
        recorded_at: ingest.recorded_at,
        completed_at: ingest.completed_at,
        app_id: ingest.app_id,
        project: Some(project),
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

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use tokio::sync::Notify;

    use super::*;
    use crate::model::{TranscriptPage, TranscriptStorageStats};

    struct BlockingStore {
        gate: Arc<Notify>,
        fail_always: bool,
    }

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let base = std::env::var_os("CARGO_TARGET_TMPDIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let dir = base.join(format!("{prefix}-{}", new_transcript_id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[async_trait]
    impl TranscriptStore for BlockingStore {
        async fn insert(&self, _t: StorableTranscript) -> Result<IngestOutcome, TranscriptError> {
            self.gate.notified().await;
            if self.fail_always {
                Err(TranscriptError::Store("simulated db down".to_string()))
            } else {
                Ok(IngestOutcome {
                    id: "tr_test".to_string(),
                    inserted: true,
                })
            }
        }

        async fn get(&self, _id: &str) -> Result<Option<TranscriptRecord>, TranscriptError> {
            Ok(None)
        }

        async fn list(&self, _f: &TranscriptFilter) -> Result<TranscriptPage, TranscriptError> {
            Ok(TranscriptPage {
                items: Vec::new(),
                total: 0,
                next_cursor: None,
            })
        }

        async fn get_raw_payload(
            &self,
            _id: &str,
            _dir: RawPayloadDirection,
        ) -> Result<Option<(Vec<u8>, Option<String>)>, TranscriptError> {
            Ok(None)
        }

        async fn stats(&self) -> Result<TranscriptStorageStats, TranscriptError> {
            Ok(TranscriptStorageStats {
                total_records: 0,
                unique_payloads: 0,
                unique_blobs: 0,
                logical_raw_bytes: 0,
                unique_uncompressed_bytes: 0,
                stored_compressed_bytes: 0,
                deduplication_ratio: 1.0,
                hot_blob_count: 0,
                cold_blob_count: 0,
                by_source_gateway: Vec::new(),
            })
        }
    }

    fn sample_capture(id: &str, body_len: usize) -> RawCapture {
        RawCapture {
            source_record_id: Some(id.to_string()),
            usage_ledger_v2_id: Some(4242),
            recorded_at: Utc::now(),
            completed_at: Some(Utc::now()),
            app_id: "app-test".to_string(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "openai".to_string(),
            account_id: None,
            model: "gpt-5".to_string(),
            requested_model: None,
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::OpenAiChat,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/chat/completions".to_string()),
            request_query: None,
            status_code: Some(200),
            latency_ms: Some(10),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(vec![b'a'; body_len]),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(b"{}".to_vec()),
            raw_response_content_type: Some("application/json".to_string()),
        }
    }

    #[tokio::test]
    async fn drain_timeout_spools_unfinished_captures_with_0600_mode_and_ledger_id() {
        let dir = TestTempDir::new("agw-spool-drain");
        let spool_dir = dir.path().join("spool");
        let store = Arc::new(BlockingStore {
            gate: Arc::new(Notify::new()),
            fail_always: false,
        });
        let recorder = TranscriptRecorder::new(
            store,
            TranscriptRecorderConfig {
                spool_dir: Some(spool_dir.clone()),
                max_spool_bytes: 10 * 1024 * 1024,
                max_retries: 1,
                ..TranscriptRecorderConfig::default()
            },
        );

        recorder.record_background(sample_capture("turn-1", 64));
        recorder.record_background(sample_capture("turn-2", 64));

        // Drain with a tiny timeout so both blocked writes are aborted and spooled.
        recorder.drain(Duration::from_millis(30)).await;

        let health = recorder.metrics();
        assert_eq!(health.spooled_total, 2);
        assert_eq!(health.dropped_total, 0);

        let spool_file = spool_dir.join("transcript-spool.ndjson");
        let content = std::fs::read_to_string(&spool_file).expect("spool file exists");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let parsed: ExternalTranscriptIngest =
                serde_json::from_str(line).expect("valid ndjson line");
            assert_eq!(parsed.usage_ledger_v2_id, Some(4242));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file_mode = std::fs::metadata(&spool_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = std::fs::metadata(&spool_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
    }

    #[tokio::test]
    async fn spool_respects_max_spool_bytes_and_live_byte_budget_bounds_memory() {
        let dir = TestTempDir::new("agw-spool-cap");
        let spool_dir = dir.path().join("spool-cap");
        let store = Arc::new(BlockingStore {
            gate: Arc::new(Notify::new()),
            fail_always: false,
        });
        let recorder = TranscriptRecorder::new(
            store,
            TranscriptRecorderConfig {
                max_queued_bytes: 100,
                max_live_bytes: 100,
                max_live_bytes_per_app: 80,
                spool_dir: Some(spool_dir.clone()),
                max_spool_bytes: 512,
                ..TranscriptRecorderConfig::default()
            },
        );

        // Live byte reservation enforces both per-app and global live caps.
        assert!(recorder.try_reserve_live_bytes_for_app("app-a", 60));
        assert!(!recorder.try_reserve_live_bytes_for_app("app-a", 30)); // exceeds per-app 80
        assert!(recorder.try_reserve_live_bytes_for_app("app-b", 40)); // global now 100/100
        assert!(!recorder.try_reserve_live_bytes_for_app("app-c", 1)); // exceeds global 100
        recorder.release_live_bytes_for_app("app-a", 60);
        recorder.release_live_bytes_for_app("app-b", 40);
        assert!(recorder.try_reserve_live_bytes(100));
        recorder.release_live_bytes(100);

        // Oversized capture overflows directly to background spool; a huge payload exceeds
        // max_spool_bytes and must be dropped rather than filling disk.
        recorder.record_background(sample_capture("too-big-for-spool", 2048));
        recorder.drain(Duration::from_secs(2)).await;
        let health = recorder.metrics();
        assert_eq!(health.dropped_total, 1);
    }

    #[tokio::test]
    async fn full_live_buffers_do_not_starve_background_persistence() {
        let store = Arc::new(crate::InMemoryTranscriptStore::new());
        let recorder = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());

        // Fill the entire 64 MiB default live-buffer budget (e.g. 4 x 16 MiB Realtime sessions).
        for i in 0..4 {
            assert!(recorder
                .try_reserve_live_bytes_for_app(&format!("voice-app-{i}"), 16 * 1024 * 1024));
        }
        assert!(!recorder.try_reserve_live_bytes_for_app("voice-app-4", 1));

        // Background persistence for other apps uses its own isolated write-queue budget and
        // must persist all 10 turns with 0 drops.
        for i in 0..10 {
            let mut cap = sample_capture(&format!("small-turn-{i}"), 64);
            cap.app_id = "other-app".to_string();
            recorder.record_background(cap);
        }
        recorder.drain(Duration::from_secs(5)).await;

        let health = recorder.metrics();
        assert_eq!(health.persisted_total, 10);
        assert_eq!(health.dropped_total, 0);

        for i in 0..4 {
            recorder.release_live_bytes_for_app(&format!("voice-app-{i}"), 16 * 1024 * 1024);
        }
    }

    #[tokio::test]
    async fn overflow_spool_byte_budget_bounds_memory_and_drops_excess() {
        let dir = TestTempDir::new("agw-spool-queue-cap");
        let spool_dir = dir.path().join("spool-qcap");
        let store = Arc::new(crate::InMemoryTranscriptStore::new());
        let recorder = TranscriptRecorder::new(
            store,
            TranscriptRecorderConfig {
                max_queued_bytes: 100, // force every capture to overflow to spool
                max_spool_queued_bytes: 6000,
                spool_dir: Some(spool_dir.clone()),
                max_spool_bytes: 10 * 1024 * 1024,
                ..TranscriptRecorderConfig::default()
            },
        );

        // Hold spool_lock so queued overflow spool tasks remain in flight while we enqueue a burst.
        let guard = recorder.spool_lock.lock().unwrap();
        for i in 0..10 {
            recorder.record_background(sample_capture(&format!("burst-{i}"), 2048));
        }
        let during = recorder.metrics();
        assert!(
            during.spool_queued_bytes > 0 && during.spool_queued_bytes <= 6000,
            "expected spool_queued_bytes in (0, 6000], got {}",
            during.spool_queued_bytes
        );
        assert_eq!(
            during.dropped_total, 9,
            "9 of 10 oversized overflow captures must be dropped immediately by max_spool_queued_bytes"
        );
        drop(guard);

        let unfinished = recorder.drain(Duration::from_secs(2)).await;
        assert_eq!(unfinished, 0);
        let after = recorder.metrics();
        assert_eq!(after.spooled_total, 1);
        assert_eq!(after.dropped_total, 9);
        assert_eq!(after.spool_queued_bytes, 0);
    }

    #[tokio::test]
    async fn drain_counts_unfinished_overflow_spool_tasks_as_dropped() {
        let dir = TestTempDir::new("agw-spool-drain-timeout");
        let spool_dir = dir.path().join("spool-timeout");
        let store = Arc::new(crate::InMemoryTranscriptStore::new());
        let recorder = TranscriptRecorder::new(
            store,
            TranscriptRecorderConfig {
                max_queued_bytes: 100, // force overflow to spool_tasks
                max_spool_queued_bytes: 1024 * 1024,
                spool_dir: Some(spool_dir),
                max_spool_bytes: 10 * 1024 * 1024,
                ..TranscriptRecorderConfig::default()
            },
        );

        let lock_for_thread = Arc::clone(&recorder.spool_lock);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = lock_for_thread.lock().unwrap();
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();

        recorder.record_background(sample_capture("stuck-spool", 2048));
        // Drain with a tiny budget while spool_lock is held; must abort and count as dropped.
        let unfinished = recorder.drain(Duration::from_millis(20)).await;
        assert_eq!(unfinished, 1);
        assert_eq!(recorder.metrics().dropped_total, 1);
        let _ = release_tx.send(());
        holder.join().unwrap();
    }
}
