//! Asynchronous, shutdown-drained transcript capture pipeline.
//!
//! Offloads FastCDC chunking, gzip compression, and dialect normalisation to `spawn_blocking`
//! so live proxy/voice/runner latency stays minimal, while draining all queued writes cleanly
//! during graceful server shutdown.

use std::collections::BTreeMap;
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
}

impl Default for TranscriptRecorderConfig {
    fn default() -> Self {
        Self {
            source_gateway: DEFAULT_SOURCE_GATEWAY.to_string(),
            max_concurrent_writes: 32,
            write_timeout: Duration::from_secs(15),
        }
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
}

impl TranscriptRecorder {
    pub fn new(store: Arc<dyn TranscriptStore>, config: TranscriptRecorderConfig) -> Self {
        let permits = Arc::new(Semaphore::new(config.max_concurrent_writes.max(1)));
        Self {
            store,
            config,
            permits,
            inflight: Arc::new(Mutex::new(JoinSet::new())),
        }
    }

    pub fn store(&self) -> &Arc<dyn TranscriptStore> {
        &self.store
    }

    pub fn source_gateway(&self) -> &str {
        &self.config.source_gateway
    }

    /// Synchronously builds, compresses, normalises, and persists a captured turn.
    pub async fn record_now(&self, capture: RawCapture) -> Result<IngestOutcome, TranscriptError> {
        let source_gateway = self.config.source_gateway.clone();
        let storable = tokio::task::spawn_blocking(move || build_storable(source_gateway, capture))
            .await
            .map_err(|e| {
                TranscriptError::Store(format!("transcript encoding task failed: {e}"))
            })??;
        self.store.insert(storable).await
    }

    /// Schedules persistence of a captured turn in the background, tracked for graceful shutdown.
    pub fn record_background(&self, capture: RawCapture) {
        let permits = Arc::clone(&self.permits);
        let handle_store = Arc::clone(&self.store);
        let source_gateway = self.config.source_gateway.clone();
        let timeout = self.config.write_timeout;

        let mut set = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Reap already-finished tasks so the JoinSet stays small.
        while set.try_join_next().is_some() {}
        set.spawn(async move {
            let Ok(permit) = permits.acquire_owned().await else {
                return;
            };
            let _permit = permit;
            let storable =
                match tokio::task::spawn_blocking(move || build_storable(source_gateway, capture))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        warn!(%err, "failed to encode transcript for storage");
                        return;
                    }
                    Err(err) => {
                        warn!(%err, "transcript encoding task panicked");
                        return;
                    }
                };
            match tokio::time::timeout(timeout, handle_store.insert(storable)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => warn!(%err, "failed to persist transcript record"),
                Err(_) => warn!("timed out persisting transcript record"),
            }
        });
    }

    /// Persists an externally ingested record (for dual-track cutover with legacy `ergon-gateway`).
    pub async fn ingest_external(
        &self,
        ingest: ExternalTranscriptIngest,
    ) -> Result<IngestOutcome, TranscriptError> {
        if ingest.source_gateway.trim().is_empty() {
            return Err(TranscriptError::InvalidInput(
                "source_gateway must not be empty".to_string(),
            ));
        }
        if ingest.source_record_id.trim().is_empty() {
            return Err(TranscriptError::InvalidInput(
                "source_record_id must not be empty".to_string(),
            ));
        }
        if ingest.app_id.trim().is_empty() {
            return Err(TranscriptError::InvalidInput(
                "app_id must not be empty".to_string(),
            ));
        }
        let storable = tokio::task::spawn_blocking(move || build_storable_external(ingest))
            .await
            .map_err(|e| TranscriptError::Store(format!("external ingest task failed: {e}")))??;
        self.store.insert(storable).await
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
            let Some(record) = self.store.get(&summary.id).await? else {
                continue;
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
            out.push(TranscriptExportItem {
                record,
                raw_request_base64,
                raw_response_base64,
            });
        }
        Ok(out)
    }

    /// Waits up to `budget` for all in-flight background transcript writes to complete.
    pub async fn drain(&self, budget: Duration) {
        let mut set = {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        let _ =
            tokio::time::timeout(budget, async { while set.join_next().await.is_some() {} }).await;
    }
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
