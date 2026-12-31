//! Direct-to-S3 buffered Hive-partitioned Parquet writer and content-addressed FastCDC chunk store.
//!
//! Writes:
//! - Content-addressed chunks: `<prefix>/chunks/<sha256[0..2]>/<sha256>.gz`
//! - Payload manifests: `<prefix>/manifests/<sha256[0..2]>/<sha256>.json`
//! - Transcript Parquet parts: `<prefix>/transcripts/dt=YYYY-MM-DD/app=<app>/part-<epoch_ms>-<hex>.parquet`
//! - Usage ledger Parquet parts: `<prefix>/usage/dt=YYYY-MM-DD/app=<app>/part-<epoch_ms>-<hex>.parquet`

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use arrow_array::builder::{BooleanBuilder, Int32Builder, Int64Builder, StringBuilder};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tracing::{error, warn};

use crate::codec::{reconstruct_payload, CompressionCodec, EncodedPayload};
use crate::model::{
    encode_cursor, IngestOutcome, PayloadDescriptor, RawPayloadDirection, SourceGatewayStats,
    StorageTier, TranscriptError, TranscriptFilter, TranscriptPage, TranscriptRecord,
    TranscriptStorageStats, TranscriptSummary,
};
use crate::s3::{is_valid_sha256_hex, sanitize_partition_value, PutIfNoneMatchOutcome, S3Client};
use crate::store::{S3MetricsSnapshot, StorableTranscript, TranscriptStore};

/// Selects which transcript persistence backend is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranscriptStoreMode {
    /// Legacy/default Postgres store (default when `GATEWAY_S3_BUCKET` is unset).
    Postgres,
    /// Direct-to-S3 buffered Parquet + content-addressed chunks (zero Postgres `BYTEA` writes).
    S3,
    /// Cutover mode: writes to both Postgres and S3 while reading from Postgres.
    Dual,
}

impl TranscriptStoreMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::S3 => "s3",
            Self::Dual => "dual",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, TranscriptError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "postgres" | "pg" => Ok(Self::Postgres),
            "s3" => Ok(Self::S3),
            "dual" => Ok(Self::Dual),
            other => Err(TranscriptError::InvalidInput(format!(
                "invalid GATEWAY_TRANSCRIPT_STORE '{other}' (expected postgres, s3, or dual)"
            ))),
        }
    }

    /// Reads `GATEWAY_TRANSCRIPT_STORE`, defaulting to `Postgres` when `has_s3_bucket` is false
    /// and `S3` when `has_s3_bucket` is true and the mode env var is unset.
    pub fn from_env(has_s3_bucket: bool) -> Result<Self, TranscriptError> {
        match std::env::var("GATEWAY_TRANSCRIPT_STORE") {
            Ok(raw) if !raw.trim().is_empty() => {
                let mode = Self::parse(&raw)?;
                if matches!(mode, Self::S3 | Self::Dual) && !has_s3_bucket {
                    return Err(TranscriptError::InvalidInput(format!(
                        "GATEWAY_TRANSCRIPT_STORE={} requires GATEWAY_S3_BUCKET to be set",
                        mode.as_str()
                    )));
                }
                Ok(mode)
            }
            _ => Ok(if has_s3_bucket {
                Self::S3
            } else {
                Self::Postgres
            }),
        }
    }
}

/// Default hard cap for the bounded in-memory recent index (32 MiB).
pub const DEFAULT_MAX_RECENT_BYTES: usize = 32 * 1024 * 1024;
/// Default hard cap for local Parquet spill disk usage (256 MiB).
pub const DEFAULT_MAX_SPILL_BYTES: u64 = 256 * 1024 * 1024;
/// Default hard cap for queued + in-flight `DualTranscriptStore` mirror bytes (32 MiB).
pub const DEFAULT_MAX_MIRROR_QUEUED_BYTES: usize = 32 * 1024 * 1024;
/// Bounded queue capacity for non-blocking `DualTranscriptStore` mirroring.
const DUAL_MIRROR_QUEUE_CAPACITY: usize = 1024;

/// Buffering, deduplication cache, and spill configuration for [`S3TranscriptStore`].
#[derive(Debug, Clone)]
pub struct ParquetBufferConfig {
    pub max_buffer_rows: usize,
    pub max_buffer_bytes: usize,
    pub flush_interval: Duration,
    pub chunk_cache_capacity: usize,
    pub recent_records_capacity: usize,
    pub max_recent_bytes: usize,
    pub max_spill_bytes: u64,
    pub max_mirror_queued_bytes: usize,
    pub spool_dir: Option<PathBuf>,
}

impl Default for ParquetBufferConfig {
    fn default() -> Self {
        Self {
            max_buffer_rows: 500,
            max_buffer_bytes: 16 * 1024 * 1024, // 16 MiB
            flush_interval: Duration::from_secs(30),
            chunk_cache_capacity: 65_536,
            recent_records_capacity: 10_000,
            max_recent_bytes: DEFAULT_MAX_RECENT_BYTES,
            max_spill_bytes: DEFAULT_MAX_SPILL_BYTES,
            max_mirror_queued_bytes: DEFAULT_MAX_MIRROR_QUEUED_BYTES,
            spool_dir: None,
        }
    }
}

impl ParquetBufferConfig {
    pub fn from_env(spool_dir: Option<PathBuf>) -> Result<Self, TranscriptError> {
        let mut cfg = Self {
            spool_dir,
            ..Self::default()
        };
        if let Some(v) = parse_env_usize("GATEWAY_S3_MAX_BUFFER_ROWS")? {
            cfg.max_buffer_rows = v.max(1);
        }
        if let Some(v) = parse_env_usize("GATEWAY_S3_MAX_BUFFER_BYTES")? {
            cfg.max_buffer_bytes = v.max(1024);
        }
        if let Some(v) = parse_env_usize("GATEWAY_S3_FLUSH_INTERVAL_SECS")? {
            cfg.flush_interval = Duration::from_secs((v as u64).max(1));
        }
        if let Some(v) = parse_env_usize("GATEWAY_S3_CHUNK_CACHE_CAPACITY")? {
            cfg.chunk_cache_capacity = v.max(64);
        }
        if let Some(v) = parse_env_usize("GATEWAY_S3_MAX_RECENT_BYTES")? {
            cfg.max_recent_bytes = v.max(64 * 1024);
        }
        if let Some(v) = parse_env_u64("GATEWAY_S3_MAX_SPILL_BYTES")? {
            cfg.max_spill_bytes = v.max(1024);
        }
        if let Some(v) = parse_env_usize("GATEWAY_S3_MAX_MIRROR_QUEUED_BYTES")? {
            cfg.max_mirror_queued_bytes = v.max(1024);
        }
        Ok(cfg)
    }
}

fn parse_env_u64(name: &str) -> Result<Option<u64>, TranscriptError> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<u64>().map(Some).map_err(|_| {
            TranscriptError::InvalidInput(format!(
                "invalid {name} value (expected positive integer)"
            ))
        }),
        _ => Ok(None),
    }
}

fn parse_env_usize(name: &str) -> Result<Option<usize>, TranscriptError> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<usize>().map(Some).map_err(|_| {
            TranscriptError::InvalidInput(format!(
                "invalid {name} value (expected positive integer)"
            ))
        }),
        _ => Ok(None),
    }
}

/// Chunk entry inside a [`PayloadManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    pub sha256: String,
    pub codec: String,
}

/// Reconstruction manifest stored in S3 and embedded in Parquet rows so payloads reconstruct
/// bit-for-bit losslessly from S3 alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadManifest {
    pub sha256: String,
    pub raw_bytes: usize,
    pub stored_bytes: usize,
    pub content_type: Option<String>,
    pub chunks: Vec<ChunkRef>,
}

/// Conditional-PUT marker stored at `<prefix>/keys/<sha256(app_id + "\0" + source_key)>.json`
/// for cross-replica and post-restart idempotency and `409 Conflict` detection in `s3` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SourceKeyMarker {
    transcript_id: String,
    content_sha256: String,
    manifest_key: Option<String>,
}

impl PayloadManifest {
    pub fn from_encoded(encoded: &EncodedPayload) -> Self {
        Self {
            sha256: encoded.sha256.clone(),
            raw_bytes: encoded.raw_bytes,
            stored_bytes: encoded.stored_bytes,
            content_type: encoded.content_type.clone(),
            chunks: encoded
                .chunks
                .iter()
                .map(|c| ChunkRef {
                    sha256: c.sha256.clone(),
                    codec: c.codec.as_str().to_string(),
                })
                .collect(),
        }
    }
}

/// Flattened row persisted into `<prefix>/usage/dt=YYYY-MM-DD/app=<app>/part-*.parquet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageParquetRecord {
    pub recorded_at: DateTime<Utc>,
    pub admitted_at: Option<DateTime<Utc>>,
    pub ledger_id: i64,
    pub app_id: String,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub account_id: Option<String>,
    pub model: String,
    pub modality: String,
    pub track: String,
    pub status_code: Option<i32>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub tts_characters: i64,
    pub audio_input_ms: i64,
    pub audio_output_ms: i64,
    pub cost_usd_micros: Option<i64>,
    pub charged_tokens: i64,
    pub unpriced: bool,
    pub estimated: bool,
}

impl UsageParquetRecord {
    fn estimate_bytes(&self) -> usize {
        256 + self.app_id.len()
            + self.project.as_ref().map_or(0, String::len)
            + self.session_id.as_ref().map_or(0, String::len)
            + self.model.len()
            + self.provider.len()
    }
}

/// Flattened row persisted into `<prefix>/transcripts/dt=YYYY-MM-DD/app=<app>/part-*.parquet`.
#[derive(Debug, Clone)]
pub struct TranscriptParquetRow {
    pub record: TranscriptRecord,
    pub raw_request_manifest_json: Option<String>,
    pub raw_response_manifest_json: Option<String>,
    pub raw_request_stored_bytes: i64,
    pub raw_response_stored_bytes: i64,
    pub normalised_json: String,
    pub raw_request_headers_json: String,
    pub raw_response_headers_json: String,
}

impl TranscriptParquetRow {
    fn from_item(
        record: TranscriptRecord,
        req_manifest: Option<&PayloadManifest>,
        resp_manifest: Option<&PayloadManifest>,
    ) -> Result<Self, TranscriptError> {
        let raw_request_manifest_json = req_manifest
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| TranscriptError::Store(format!("serialize request manifest: {e}")))?;
        let raw_response_manifest_json = resp_manifest
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| TranscriptError::Store(format!("serialize response manifest: {e}")))?;
        let normalised_json = serde_json::to_string(&record.normalised)
            .map_err(|e| TranscriptError::Store(format!("serialize normalised transcript: {e}")))?;
        let raw_request_headers_json = serde_json::to_string(&record.raw_request_headers)
            .map_err(|e| TranscriptError::Store(format!("serialize request headers: {e}")))?;
        let raw_response_headers_json = serde_json::to_string(&record.raw_response_headers)
            .map_err(|e| TranscriptError::Store(format!("serialize response headers: {e}")))?;
        Ok(Self {
            raw_request_stored_bytes: req_manifest.map_or(0, |m| m.stored_bytes as i64),
            raw_response_stored_bytes: resp_manifest.map_or(0, |m| m.stored_bytes as i64),
            record,
            raw_request_manifest_json,
            raw_response_manifest_json,
            normalised_json,
            raw_request_headers_json,
            raw_response_headers_json,
        })
    }

    fn estimate_bytes(&self) -> usize {
        512 + self.normalised_json.len()
            + self.raw_request_headers_json.len()
            + self.raw_response_headers_json.len()
            + self
                .raw_request_manifest_json
                .as_ref()
                .map_or(0, String::len)
            + self
                .raw_response_manifest_json
                .as_ref()
                .map_or(0, String::len)
    }
}

/// Arrow schema for Hive-partitioned `transcript_records` Parquet files.
///
/// Partition columns `dt` (`YYYY-MM-DD` UTC) and `app` (sanitized `app_id`) live in the S3 Hive
/// directory path and are intentionally omitted from the Parquet body.
pub fn transcript_parquet_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("id", DataType::Utf8, false),
        Field::new("source_gateway", DataType::Utf8, false),
        Field::new("source_record_id", DataType::Utf8, false),
        Field::new("usage_ledger_v2_id", DataType::Int64, true),
        Field::new("recorded_at", DataType::Utf8, false),
        Field::new("completed_at", DataType::Utf8, true),
        Field::new("app_id", DataType::Utf8, false),
        Field::new("project", DataType::Utf8, true),
        Field::new("issue_id", DataType::Utf8, true),
        Field::new("agent_id", DataType::Utf8, true),
        Field::new("session_id", DataType::Utf8, true),
        Field::new("provider", DataType::Utf8, false),
        Field::new("account_id", DataType::Utf8, true),
        Field::new("model", DataType::Utf8, false),
        Field::new("requested_model", DataType::Utf8, true),
        Field::new("modality", DataType::Utf8, false),
        Field::new("track", DataType::Utf8, false),
        Field::new("api_dialect", DataType::Utf8, false),
        Field::new("http_method", DataType::Utf8, true),
        Field::new("request_path", DataType::Utf8, true),
        Field::new("status_code", DataType::Int32, true),
        Field::new("latency_ms", DataType::Int64, true),
        Field::new("streaming", DataType::Boolean, false),
        Field::new("finish_reason", DataType::Utf8, true),
        Field::new("input_tokens", DataType::Int64, false),
        Field::new("output_tokens", DataType::Int64, false),
        Field::new("cache_read_tokens", DataType::Int64, false),
        Field::new("cache_write_tokens", DataType::Int64, false),
        Field::new("reasoning_tokens", DataType::Int64, false),
        Field::new("tts_characters", DataType::Int64, false),
        Field::new("audio_input_ms", DataType::Int64, false),
        Field::new("audio_output_ms", DataType::Int64, false),
        Field::new("cost_usd_micros", DataType::Int64, true),
        Field::new("raw_request_sha256", DataType::Utf8, true),
        Field::new("raw_request_bytes", DataType::Int64, false),
        Field::new("raw_request_stored_bytes", DataType::Int64, false),
        Field::new("raw_request_content_type", DataType::Utf8, true),
        Field::new("raw_request_manifest_json", DataType::Utf8, true),
        Field::new("raw_response_sha256", DataType::Utf8, true),
        Field::new("raw_response_bytes", DataType::Int64, false),
        Field::new("raw_response_stored_bytes", DataType::Int64, false),
        Field::new("raw_response_content_type", DataType::Utf8, true),
        Field::new("raw_response_manifest_json", DataType::Utf8, true),
        Field::new("system_prompt_sha256", DataType::Utf8, true),
        Field::new("tools_sha256", DataType::Utf8, true),
        Field::new("raw_request_headers_json", DataType::Utf8, false),
        Field::new("raw_response_headers_json", DataType::Utf8, false),
        Field::new("normalised_json", DataType::Utf8, false),
        Field::new("redaction_applied", DataType::Boolean, false),
    ]))
}

/// Arrow schema for Hive-partitioned `usage_ledger` Parquet files.
pub fn usage_parquet_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("recorded_at", DataType::Utf8, false),
        Field::new("admitted_at", DataType::Utf8, true),
        Field::new("ledger_id", DataType::Int64, false),
        Field::new("app_id", DataType::Utf8, false),
        Field::new("project", DataType::Utf8, true),
        Field::new("issue_id", DataType::Utf8, true),
        Field::new("agent_id", DataType::Utf8, true),
        Field::new("session_id", DataType::Utf8, true),
        Field::new("provider", DataType::Utf8, false),
        Field::new("account_id", DataType::Utf8, true),
        Field::new("model", DataType::Utf8, false),
        Field::new("modality", DataType::Utf8, false),
        Field::new("track", DataType::Utf8, false),
        Field::new("status_code", DataType::Int32, true),
        Field::new("input_tokens", DataType::Int64, false),
        Field::new("output_tokens", DataType::Int64, false),
        Field::new("cache_read_tokens", DataType::Int64, false),
        Field::new("cache_write_tokens", DataType::Int64, false),
        Field::new("reasoning_tokens", DataType::Int64, false),
        Field::new("tts_characters", DataType::Int64, false),
        Field::new("audio_input_ms", DataType::Int64, false),
        Field::new("audio_output_ms", DataType::Int64, false),
        Field::new("cost_usd_micros", DataType::Int64, true),
        Field::new("charged_tokens", DataType::Int64, false),
        Field::new("unpriced", DataType::Boolean, false),
        Field::new("estimated", DataType::Boolean, false),
    ]))
}

/// Encodes a slice of [`TranscriptParquetRow`] into Snappy-compressed Parquet bytes.
pub fn encode_transcript_parquet(
    rows: &[TranscriptParquetRow],
) -> Result<Vec<u8>, TranscriptError> {
    let n = rows.len();
    let mut id = StringBuilder::with_capacity(n, n * 32);
    let mut source_gateway = StringBuilder::with_capacity(n, n * 16);
    let mut source_record_id = StringBuilder::with_capacity(n, n * 32);
    let mut usage_ledger_v2_id = Int64Builder::with_capacity(n);
    let mut recorded_at = StringBuilder::with_capacity(n, n * 32);
    let mut completed_at = StringBuilder::with_capacity(n, n * 32);
    let mut app_id = StringBuilder::with_capacity(n, n * 24);
    let mut project = StringBuilder::with_capacity(n, n * 16);
    let mut issue_id = StringBuilder::with_capacity(n, n * 16);
    let mut agent_id = StringBuilder::with_capacity(n, n * 16);
    let mut session_id = StringBuilder::with_capacity(n, n * 24);
    let mut provider = StringBuilder::with_capacity(n, n * 16);
    let mut account_id = StringBuilder::with_capacity(n, n * 16);
    let mut model = StringBuilder::with_capacity(n, n * 24);
    let mut requested_model = StringBuilder::with_capacity(n, n * 24);
    let mut modality = StringBuilder::with_capacity(n, n * 12);
    let mut track = StringBuilder::with_capacity(n, n * 16);
    let mut api_dialect = StringBuilder::with_capacity(n, n * 16);
    let mut http_method = StringBuilder::with_capacity(n, n * 8);
    let mut request_path = StringBuilder::with_capacity(n, n * 32);
    let mut status_code = Int32Builder::with_capacity(n);
    let mut latency_ms = Int64Builder::with_capacity(n);
    let mut streaming = BooleanBuilder::with_capacity(n);
    let mut finish_reason = StringBuilder::with_capacity(n, n * 16);
    let mut input_tokens = Int64Builder::with_capacity(n);
    let mut output_tokens = Int64Builder::with_capacity(n);
    let mut cache_read_tokens = Int64Builder::with_capacity(n);
    let mut cache_write_tokens = Int64Builder::with_capacity(n);
    let mut reasoning_tokens = Int64Builder::with_capacity(n);
    let mut tts_characters = Int64Builder::with_capacity(n);
    let mut audio_input_ms = Int64Builder::with_capacity(n);
    let mut audio_output_ms = Int64Builder::with_capacity(n);
    let mut cost_usd_micros = Int64Builder::with_capacity(n);
    let mut raw_request_sha256 = StringBuilder::with_capacity(n, n * 64);
    let mut raw_request_bytes = Int64Builder::with_capacity(n);
    let mut raw_request_stored_bytes = Int64Builder::with_capacity(n);
    let mut raw_request_content_type = StringBuilder::with_capacity(n, n * 24);
    let mut raw_request_manifest_json = StringBuilder::with_capacity(n, n * 128);
    let mut raw_response_sha256 = StringBuilder::with_capacity(n, n * 64);
    let mut raw_response_bytes = Int64Builder::with_capacity(n);
    let mut raw_response_stored_bytes = Int64Builder::with_capacity(n);
    let mut raw_response_content_type = StringBuilder::with_capacity(n, n * 24);
    let mut raw_response_manifest_json = StringBuilder::with_capacity(n, n * 128);
    let mut system_prompt_sha256 = StringBuilder::with_capacity(n, n * 64);
    let mut tools_sha256 = StringBuilder::with_capacity(n, n * 64);
    let mut raw_request_headers_json = StringBuilder::with_capacity(n, n * 128);
    let mut raw_response_headers_json = StringBuilder::with_capacity(n, n * 128);
    let mut normalised_json = StringBuilder::with_capacity(n, n * 256);
    let mut redaction_applied = BooleanBuilder::with_capacity(n);

    for row in rows {
        let r = &row.record;
        id.append_value(&r.id);
        source_gateway.append_value(&r.source_gateway);
        source_record_id.append_value(&r.source_record_id);
        usage_ledger_v2_id.append_option(r.usage_ledger_v2_id);
        recorded_at.append_value(
            r.recorded_at
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        );
        completed_at.append_option(
            r.completed_at
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)),
        );
        app_id.append_value(&r.app_id);
        project.append_option(r.project.as_deref());
        issue_id.append_option(r.issue_id.as_deref());
        agent_id.append_option(r.agent_id.as_deref());
        session_id.append_option(r.session_id.as_deref());
        provider.append_value(&r.provider);
        account_id.append_option(r.account_id.as_deref());
        model.append_value(&r.model);
        requested_model.append_option(r.requested_model.as_deref());
        modality.append_value(r.modality.as_str());
        track.append_value(&r.track);
        api_dialect.append_value(&r.api_dialect);
        http_method.append_option(r.http_method.as_deref());
        request_path.append_option(r.request_path.as_deref());
        status_code.append_option(r.status_code);
        latency_ms.append_option(r.latency_ms);
        streaming.append_value(r.streaming);
        finish_reason.append_option(r.finish_reason.as_deref());
        input_tokens.append_value(r.usage.input_tokens);
        output_tokens.append_value(r.usage.output_tokens);
        cache_read_tokens.append_value(r.usage.cache_read_tokens);
        cache_write_tokens.append_value(r.usage.cache_write_tokens);
        reasoning_tokens.append_value(r.usage.reasoning_tokens);
        tts_characters.append_value(r.usage.tts_characters);
        audio_input_ms.append_value(r.usage.audio_input_ms);
        audio_output_ms.append_value(r.usage.audio_output_ms);
        cost_usd_micros.append_option(r.usage.cost_usd_micros);
        raw_request_sha256.append_option(r.raw_request.as_ref().map(|p| p.sha256.as_str()));
        raw_request_bytes.append_value(r.raw_request.as_ref().map_or(0, |p| p.raw_bytes));
        raw_request_stored_bytes.append_value(row.raw_request_stored_bytes);
        raw_request_content_type.append_option(
            r.raw_request
                .as_ref()
                .and_then(|p| p.content_type.as_deref()),
        );
        raw_request_manifest_json.append_option(row.raw_request_manifest_json.as_deref());
        raw_response_sha256.append_option(r.raw_response.as_ref().map(|p| p.sha256.as_str()));
        raw_response_bytes.append_value(r.raw_response.as_ref().map_or(0, |p| p.raw_bytes));
        raw_response_stored_bytes.append_value(row.raw_response_stored_bytes);
        raw_response_content_type.append_option(
            r.raw_response
                .as_ref()
                .and_then(|p| p.content_type.as_deref()),
        );
        raw_response_manifest_json.append_option(row.raw_response_manifest_json.as_deref());
        system_prompt_sha256.append_option(r.system_prompt_sha256.as_deref());
        tools_sha256.append_option(r.tools_sha256.as_deref());
        raw_request_headers_json.append_value(&row.raw_request_headers_json);
        raw_response_headers_json.append_value(&row.raw_response_headers_json);
        normalised_json.append_value(&row.normalised_json);
        redaction_applied.append_value(r.redaction_applied);
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(id.finish()),
        Arc::new(source_gateway.finish()),
        Arc::new(source_record_id.finish()),
        Arc::new(usage_ledger_v2_id.finish()),
        Arc::new(recorded_at.finish()),
        Arc::new(completed_at.finish()),
        Arc::new(app_id.finish()),
        Arc::new(project.finish()),
        Arc::new(issue_id.finish()),
        Arc::new(agent_id.finish()),
        Arc::new(session_id.finish()),
        Arc::new(provider.finish()),
        Arc::new(account_id.finish()),
        Arc::new(model.finish()),
        Arc::new(requested_model.finish()),
        Arc::new(modality.finish()),
        Arc::new(track.finish()),
        Arc::new(api_dialect.finish()),
        Arc::new(http_method.finish()),
        Arc::new(request_path.finish()),
        Arc::new(status_code.finish()),
        Arc::new(latency_ms.finish()),
        Arc::new(streaming.finish()),
        Arc::new(finish_reason.finish()),
        Arc::new(input_tokens.finish()),
        Arc::new(output_tokens.finish()),
        Arc::new(cache_read_tokens.finish()),
        Arc::new(cache_write_tokens.finish()),
        Arc::new(reasoning_tokens.finish()),
        Arc::new(tts_characters.finish()),
        Arc::new(audio_input_ms.finish()),
        Arc::new(audio_output_ms.finish()),
        Arc::new(cost_usd_micros.finish()),
        Arc::new(raw_request_sha256.finish()),
        Arc::new(raw_request_bytes.finish()),
        Arc::new(raw_request_stored_bytes.finish()),
        Arc::new(raw_request_content_type.finish()),
        Arc::new(raw_request_manifest_json.finish()),
        Arc::new(raw_response_sha256.finish()),
        Arc::new(raw_response_bytes.finish()),
        Arc::new(raw_response_stored_bytes.finish()),
        Arc::new(raw_response_content_type.finish()),
        Arc::new(raw_response_manifest_json.finish()),
        Arc::new(system_prompt_sha256.finish()),
        Arc::new(tools_sha256.finish()),
        Arc::new(raw_request_headers_json.finish()),
        Arc::new(raw_response_headers_json.finish()),
        Arc::new(normalised_json.finish()),
        Arc::new(redaction_applied.finish()),
    ];

    write_parquet_batch(transcript_parquet_schema(), columns)
}

/// Encodes a slice of [`UsageParquetRecord`] into Snappy-compressed Parquet bytes.
pub fn encode_usage_parquet(rows: &[UsageParquetRecord]) -> Result<Vec<u8>, TranscriptError> {
    let n = rows.len();
    let mut recorded_at = StringBuilder::with_capacity(n, n * 32);
    let mut admitted_at = StringBuilder::with_capacity(n, n * 32);
    let mut ledger_id = Int64Builder::with_capacity(n);
    let mut app_id = StringBuilder::with_capacity(n, n * 24);
    let mut project = StringBuilder::with_capacity(n, n * 16);
    let mut issue_id = StringBuilder::with_capacity(n, n * 16);
    let mut agent_id = StringBuilder::with_capacity(n, n * 16);
    let mut session_id = StringBuilder::with_capacity(n, n * 24);
    let mut provider = StringBuilder::with_capacity(n, n * 16);
    let mut account_id = StringBuilder::with_capacity(n, n * 16);
    let mut model = StringBuilder::with_capacity(n, n * 24);
    let mut modality = StringBuilder::with_capacity(n, n * 12);
    let mut track = StringBuilder::with_capacity(n, n * 16);
    let mut status_code = Int32Builder::with_capacity(n);
    let mut input_tokens = Int64Builder::with_capacity(n);
    let mut output_tokens = Int64Builder::with_capacity(n);
    let mut cache_read_tokens = Int64Builder::with_capacity(n);
    let mut cache_write_tokens = Int64Builder::with_capacity(n);
    let mut reasoning_tokens = Int64Builder::with_capacity(n);
    let mut tts_characters = Int64Builder::with_capacity(n);
    let mut audio_input_ms = Int64Builder::with_capacity(n);
    let mut audio_output_ms = Int64Builder::with_capacity(n);
    let mut cost_usd_micros = Int64Builder::with_capacity(n);
    let mut charged_tokens = Int64Builder::with_capacity(n);
    let mut unpriced = BooleanBuilder::with_capacity(n);
    let mut estimated = BooleanBuilder::with_capacity(n);

    for row in rows {
        recorded_at.append_value(
            row.recorded_at
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        );
        admitted_at.append_option(
            row.admitted_at
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)),
        );
        ledger_id.append_value(row.ledger_id);
        app_id.append_value(&row.app_id);
        project.append_option(row.project.as_deref());
        issue_id.append_option(row.issue_id.as_deref());
        agent_id.append_option(row.agent_id.as_deref());
        session_id.append_option(row.session_id.as_deref());
        provider.append_value(&row.provider);
        account_id.append_option(row.account_id.as_deref());
        model.append_value(&row.model);
        modality.append_value(&row.modality);
        track.append_value(&row.track);
        status_code.append_option(row.status_code);
        input_tokens.append_value(row.input_tokens);
        output_tokens.append_value(row.output_tokens);
        cache_read_tokens.append_value(row.cache_read_tokens);
        cache_write_tokens.append_value(row.cache_write_tokens);
        reasoning_tokens.append_value(row.reasoning_tokens);
        tts_characters.append_value(row.tts_characters);
        audio_input_ms.append_value(row.audio_input_ms);
        audio_output_ms.append_value(row.audio_output_ms);
        cost_usd_micros.append_option(row.cost_usd_micros);
        charged_tokens.append_value(row.charged_tokens);
        unpriced.append_value(row.unpriced);
        estimated.append_value(row.estimated);
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(recorded_at.finish()),
        Arc::new(admitted_at.finish()),
        Arc::new(ledger_id.finish()),
        Arc::new(app_id.finish()),
        Arc::new(project.finish()),
        Arc::new(issue_id.finish()),
        Arc::new(agent_id.finish()),
        Arc::new(session_id.finish()),
        Arc::new(provider.finish()),
        Arc::new(account_id.finish()),
        Arc::new(model.finish()),
        Arc::new(modality.finish()),
        Arc::new(track.finish()),
        Arc::new(status_code.finish()),
        Arc::new(input_tokens.finish()),
        Arc::new(output_tokens.finish()),
        Arc::new(cache_read_tokens.finish()),
        Arc::new(cache_write_tokens.finish()),
        Arc::new(reasoning_tokens.finish()),
        Arc::new(tts_characters.finish()),
        Arc::new(audio_input_ms.finish()),
        Arc::new(audio_output_ms.finish()),
        Arc::new(cost_usd_micros.finish()),
        Arc::new(charged_tokens.finish()),
        Arc::new(unpriced.finish()),
        Arc::new(estimated.finish()),
    ];

    write_parquet_batch(usage_parquet_schema(), columns)
}

fn write_parquet_batch(
    schema: Arc<Schema>,
    columns: Vec<ArrayRef>,
) -> Result<Vec<u8>, TranscriptError> {
    let batch = RecordBatch::try_new(schema.clone(), columns)
        .map_err(|e| TranscriptError::Store(format!("arrow RecordBatch build failed: {e}")))?;
    let props = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .build();
    let mut buf = Vec::new();
    {
        let mut writer = ArrowWriter::try_new(&mut buf, schema, Some(props))
            .map_err(|e| TranscriptError::Store(format!("parquet writer init failed: {e}")))?;
        writer
            .write(&batch)
            .map_err(|e| TranscriptError::Store(format!("parquet batch write failed: {e}")))?;
        writer
            .close()
            .map_err(|e| TranscriptError::Store(format!("parquet writer close failed: {e}")))?;
    }
    Ok(buf)
}

struct ChunkHashCache {
    capacity: usize,
    map: HashMap<String, CompressionCodec>,
    order: VecDeque<String>,
}

impl ChunkHashCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, hash: &str) -> Option<CompressionCodec> {
        self.map.get(hash).copied()
    }

    fn insert(&mut self, hash: String, codec: CompressionCodec) {
        if let Some(existing) = self.map.get_mut(&hash) {
            *existing = codec;
            return;
        }
        if self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            }
        }
        self.map.insert(hash.clone(), codec);
        self.order.push_back(hash);
    }
}

/// Computes a deterministic content digest matching the Postgres / in-memory conflict contract:
/// `(app_id, raw_request.sha256, raw_response.sha256)`.
fn record_content_digest(record: &TranscriptRecord) -> String {
    let mut hasher = Sha256::new();
    hasher.update(record.app_id.len().to_le_bytes());
    hasher.update(record.app_id.as_bytes());
    if let Some(ref req) = record.raw_request {
        hasher.update([1u8]);
        hasher.update(req.sha256.len().to_le_bytes());
        hasher.update(req.sha256.as_bytes());
    } else {
        hasher.update([0u8]);
    }
    if let Some(ref resp) = record.raw_response {
        hasher.update([1u8]);
        hasher.update(resp.sha256.len().to_le_bytes());
        hasher.update(resp.sha256.as_bytes());
    } else {
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

fn estimate_manifest_bytes(m: &PayloadManifest) -> usize {
    128 + m.sha256.len()
        + m.content_type.as_ref().map_or(0, String::len)
        + m.chunks
            .iter()
            .map(|c| c.sha256.len() + c.codec.len() + 32)
            .sum::<usize>()
}

/// Lightweight in-memory metadata entry for [`RecentIndex`].
///
/// Intentionally omits full normalised transcript bodies and HTTP headers so the index remains
/// strictly bounded by both entry count and bytes; full records are fetched from S3 on `get(id)`.
struct RecentEntry {
    summary: TranscriptSummary,
    raw_request: Option<PayloadDescriptor>,
    raw_response: Option<PayloadDescriptor>,
    approx_bytes: usize,
}

impl RecentEntry {
    fn from_record(record: &TranscriptRecord, content_digest_len: usize) -> Self {
        let summary = TranscriptSummary::from(record);
        let approx_bytes = 256
            + summary.id.len()
            + summary.source_gateway.len()
            + summary.source_record_id.len()
            + summary.app_id.len()
            + summary.project.as_ref().map_or(0, String::len)
            + summary.issue_id.as_ref().map_or(0, String::len)
            + summary.agent_id.as_ref().map_or(0, String::len)
            + summary.session_id.as_ref().map_or(0, String::len)
            + summary.provider.len()
            + summary.model.len()
            + summary.api_dialect.len()
            + content_digest_len
            + record
                .raw_request
                .as_ref()
                .map_or(0, |p| 64 + p.sha256.len())
            + record
                .raw_response
                .as_ref()
                .map_or(0, |p| 64 + p.sha256.len());
        Self {
            summary,
            raw_request: record.raw_request.clone(),
            raw_response: record.raw_response.clone(),
            approx_bytes,
        }
    }
}

struct RecentIndex {
    capacity: usize,
    max_bytes: usize,
    current_bytes: usize,
    order: VecDeque<String>,
    entries: HashMap<String, RecentEntry>,
    by_source_key: HashMap<(String, String, String), (String, String)>,
    manifests: HashMap<String, (PayloadManifest, usize)>,
    manifest_order: VecDeque<String>,
    manifest_refcount: HashMap<String, usize>,
    manifest_capacity: usize,
    manifest_max_bytes: usize,
    manifest_bytes: usize,
    logical_raw_bytes: u64,
    total_inserted: u64,
    stored_chunk_bytes: u64,
}

impl RecentIndex {
    fn new(capacity: usize, max_bytes: usize) -> Self {
        let cap = capacity.max(1);
        let max_b = max_bytes.max(1024);
        Self {
            capacity: cap,
            max_bytes: max_b,
            current_bytes: 0,
            order: VecDeque::new(),
            entries: HashMap::new(),
            by_source_key: HashMap::new(),
            manifests: HashMap::new(),
            manifest_order: VecDeque::new(),
            manifest_refcount: HashMap::new(),
            manifest_capacity: cap.saturating_mul(2),
            manifest_max_bytes: (max_b / 4).max(1024),
            manifest_bytes: 0,
            logical_raw_bytes: 0,
            total_inserted: 0,
            stored_chunk_bytes: 0,
        }
    }

    fn insert_manifest(&mut self, manifest: PayloadManifest) {
        let sha = manifest.sha256.clone();
        *self.manifest_refcount.entry(sha.clone()).or_insert(0) += 1;
        if self.manifests.contains_key(&sha) {
            return;
        }
        let approx = estimate_manifest_bytes(&manifest);
        self.manifest_bytes = self.manifest_bytes.saturating_add(approx);
        self.manifests.insert(sha.clone(), (manifest, approx));
        self.manifest_order.push_back(sha);
        self.evict_manifests_over_budget();
    }

    fn release_manifest_ref(&mut self, sha: &str) {
        let remove = if let Some(count) = self.manifest_refcount.get_mut(sha) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove {
            self.manifest_refcount.remove(sha);
            if let Some((_, approx)) = self.manifests.remove(sha) {
                self.manifest_bytes = self.manifest_bytes.saturating_sub(approx);
            }
            self.compact_manifest_order();
        }
    }

    fn compact_manifest_order(&mut self) {
        if self.manifests.is_empty() {
            self.manifest_order.clear();
        } else if self.manifest_order.len() > self.manifests.len().saturating_mul(2).max(64) {
            self.manifest_order
                .retain(|sha| self.manifests.contains_key(sha));
        }
    }

    fn evict_manifests_over_budget(&mut self) {
        while self.manifests.len() > self.manifest_capacity
            || self.manifest_bytes > self.manifest_max_bytes
        {
            let Some(old_sha) = self.manifest_order.pop_front() else {
                break;
            };
            if let Some((_, approx)) = self.manifests.remove(&old_sha) {
                self.manifest_bytes = self.manifest_bytes.saturating_sub(approx);
            }
        }
    }

    /// Inserts a durable record summary and its manifests into the bounded recent index.
    fn insert_durable(
        &mut self,
        record: &TranscriptRecord,
        content_digest: String,
        req_manifest: Option<PayloadManifest>,
        resp_manifest: Option<PayloadManifest>,
    ) {
        let id = record.id.clone();
        if self.entries.contains_key(&id) {
            return;
        }
        let req_b = record
            .raw_request
            .as_ref()
            .map_or(0, |p| p.raw_bytes.max(0) as u64);
        let resp_b = record
            .raw_response
            .as_ref()
            .map_or(0, |p| p.raw_bytes.max(0) as u64);
        self.logical_raw_bytes = self
            .logical_raw_bytes
            .saturating_add(req_b)
            .saturating_add(resp_b);
        self.total_inserted = self.total_inserted.saturating_add(1);

        if let Some(m) = req_manifest {
            self.insert_manifest(m);
        }
        if let Some(m) = resp_manifest {
            self.insert_manifest(m);
        }
        let entry = RecentEntry::from_record(record, content_digest.len());
        self.current_bytes = self.current_bytes.saturating_add(entry.approx_bytes);
        let source_key = (
            entry.summary.app_id.clone(),
            entry.summary.source_gateway.clone(),
            entry.summary.source_record_id.clone(),
        );
        self.by_source_key
            .insert(source_key, (id.clone(), content_digest));
        self.entries.insert(id.clone(), entry);
        self.order.push_back(id);

        while self.order.len() > self.capacity || self.current_bytes > self.max_bytes {
            let Some(old_id) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&old_id) {
                self.current_bytes = self.current_bytes.saturating_sub(old.approx_bytes);
                let old_key = (
                    old.summary.app_id,
                    old.summary.source_gateway,
                    old.summary.source_record_id,
                );
                if self.by_source_key.get(&old_key).map(|(k, _)| k.as_str())
                    == Some(old_id.as_str())
                {
                    self.by_source_key.remove(&old_key);
                }
                if let Some(ref req) = old.raw_request {
                    self.release_manifest_ref(&req.sha256);
                }
                if let Some(ref resp) = old.raw_response {
                    self.release_manifest_ref(&resp.sha256);
                }
            }
        }
    }
}

#[derive(Default)]
struct Buffers {
    transcripts: Vec<TranscriptParquetRow>,
    transcript_bytes: usize,
    /// Tracks `(app_id, source_gateway, source_record_id) -> (id, content_digest)` for buffered rows.
    buffered_by_source_key: HashMap<(String, String, String), (String, String)>,
    /// Tracks `(app_id, source_gateway, source_record_id) -> (id, content_digest)` for in-flight uploads.
    inflight_by_source_key: HashMap<(String, String, String), (String, String)>,
    /// Active in-flight transcript batches keyed by monotonic batch ID so shutdown can spill them
    /// atomically if S3 stalls past the shutdown deadline.
    inflight_transcript_batches: HashMap<u64, Vec<TranscriptParquetRow>>,
    usage: Vec<UsageParquetRecord>,
    usage_bytes: usize,
    /// Active in-flight usage batches keyed by monotonic batch ID so shutdown can spill them.
    inflight_usage_batches: HashMap<u64, Vec<UsageParquetRecord>>,
    next_batch_id: u64,
}

impl Buffers {
    fn next_id(&mut self) -> u64 {
        self.next_batch_id = self.next_batch_id.wrapping_add(1);
        self.next_batch_id
    }

    fn clear_inflight_transcript_keys(&mut self, rows: &[TranscriptParquetRow]) {
        for row in rows {
            let key = (
                row.record.app_id.clone(),
                row.record.source_gateway.clone(),
                row.record.source_record_id.clone(),
            );
            if self
                .inflight_by_source_key
                .get(&key)
                .map(|(id, _)| id.as_str())
                == Some(row.record.id.as_str())
            {
                self.inflight_by_source_key.remove(&key);
            }
        }
    }

    fn clear_buffered_transcript_keys(&mut self, row: &TranscriptParquetRow) {
        let key = (
            row.record.app_id.clone(),
            row.record.source_gateway.clone(),
            row.record.source_record_id.clone(),
        );
        if self
            .buffered_by_source_key
            .get(&key)
            .map(|(id, _)| id.as_str())
            == Some(row.record.id.as_str())
        {
            self.buffered_by_source_key.remove(&key);
        }
    }
}

#[derive(Default)]
struct S3Counters {
    parquet_flushes_total: AtomicU64,
    parquet_flush_errors_total: AtomicU64,
    parquet_dropped_rows_total: AtomicU64,
    mirror_dropped_total: AtomicU64,
    chunks_uploaded_total: AtomicU64,
    chunks_deduped_total: AtomicU64,
}

struct S3StoreInner {
    client: S3Client,
    config: ParquetBufferConfig,
    chunk_cache: Mutex<ChunkHashCache>,
    buffers: Mutex<Buffers>,
    flush_lock: AsyncMutex<()>,
    recent: RwLock<RecentIndex>,
    counters: S3Counters,
}

impl S3StoreInner {
    fn max_retry_rows(&self) -> usize {
        self.config.max_buffer_rows.max(1).saturating_mul(4)
    }

    fn max_retry_bytes(&self) -> usize {
        self.config.max_buffer_bytes.max(1024).saturating_mul(4)
    }

    /// Re-queues failed transcript rows up to hard caps without duplicating already-buffered
    /// `(source_gateway, source_record_id)` keys; increments drop counter only for evicted rows.
    fn requeue_transcript_rows(&self, failed: Vec<TranscriptParquetRow>) {
        if failed.is_empty() {
            return;
        }
        let max_rows = self.max_retry_rows();
        let max_bytes = self.max_retry_bytes();
        let mut buf = self
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut deduped = Vec::with_capacity(failed.len());
        let mut deduped_bytes = 0usize;
        for row in failed {
            let key = (
                row.record.app_id.clone(),
                row.record.source_gateway.clone(),
                row.record.source_record_id.clone(),
            );
            if buf.buffered_by_source_key.contains_key(&key) {
                continue;
            }
            let digest = record_content_digest(&row.record);
            buf.buffered_by_source_key
                .insert(key, (row.record.id.clone(), digest));
            deduped_bytes = deduped_bytes.saturating_add(row.estimate_bytes());
            deduped.push(row);
        }
        // Keep failed rows ahead of newer rows so ordering stays roughly chronological.
        deduped.append(&mut buf.transcripts);
        buf.transcripts = deduped;
        buf.transcript_bytes = buf.transcript_bytes.saturating_add(deduped_bytes);

        let mut dropped = 0u64;
        while buf.transcripts.len() > max_rows || buf.transcript_bytes > max_bytes {
            if buf.transcripts.is_empty() {
                break;
            }
            let evicted = buf.transcripts.remove(0);
            buf.transcript_bytes = buf
                .transcript_bytes
                .saturating_sub(evicted.estimate_bytes());
            buf.clear_buffered_transcript_keys(&evicted);
            dropped = dropped.saturating_add(1);
        }
        drop(buf);
        if dropped > 0 {
            self.counters
                .parquet_dropped_rows_total
                .fetch_add(dropped, Ordering::Relaxed);
            error!(
                dropped,
                "evicted transcript Parquet rows beyond hard retry buffer cap"
            );
        }
    }

    /// Re-queues failed usage rows up to hard caps; increments drop counter only for evicted rows.
    fn requeue_usage_rows(&self, mut failed: Vec<UsageParquetRecord>) {
        if failed.is_empty() {
            return;
        }
        let max_rows = self.max_retry_rows();
        let max_bytes = self.max_retry_bytes();
        let mut buf = self
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let failed_bytes: usize = failed.iter().map(UsageParquetRecord::estimate_bytes).sum();
        failed.append(&mut buf.usage);
        buf.usage = failed;
        buf.usage_bytes = buf.usage_bytes.saturating_add(failed_bytes);

        let mut dropped = 0u64;
        while buf.usage.len() > max_rows || buf.usage_bytes > max_bytes {
            if buf.usage.is_empty() {
                break;
            }
            let evicted = buf.usage.remove(0);
            buf.usage_bytes = buf.usage_bytes.saturating_sub(evicted.estimate_bytes());
            dropped = dropped.saturating_add(1);
        }
        drop(buf);
        if dropped > 0 {
            self.counters
                .parquet_dropped_rows_total
                .fetch_add(dropped, Ordering::Relaxed);
            error!(
                dropped,
                "evicted usage Parquet rows beyond hard retry buffer cap"
            );
        }
    }

    fn mark_transcript_rows_durable(&self, rows: &[TranscriptParquetRow]) {
        let mut recent = self
            .recent
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for row in rows {
            let digest = record_content_digest(&row.record);
            let req_manifest = row
                .raw_request_manifest_json
                .as_deref()
                .and_then(|j| serde_json::from_str::<PayloadManifest>(j).ok());
            let resp_manifest = row
                .raw_response_manifest_json
                .as_deref()
                .and_then(|j| serde_json::from_str::<PayloadManifest>(j).ok());
            recent.insert_durable(&row.record, digest, req_manifest, resp_manifest);
        }
    }

    async fn spill_parquet_async(
        &self,
        kind: &str,
        dt: &str,
        app: &str,
        part_name: &str,
        bytes: Vec<u8>,
    ) -> bool {
        let Some(ref dir) = self.config.spool_dir else {
            return false;
        };
        let spool_root = dir.join("parquet");
        let target_dir = spool_root
            .join(kind)
            .join(format!("dt={dt}"))
            .join(format!("app={app}"));
        let max_spill_bytes = self.config.max_spill_bytes;
        let name = part_name.to_string();
        let kind_owned = kind.to_string();
        let dt_owned = dt.to_string();
        let app_owned = app.to_string();
        let res = tokio::task::spawn_blocking(move || {
            write_spill_file_bounded(&spool_root, &target_dir, &name, &bytes, max_spill_bytes)
        })
        .await;
        match res {
            Ok(Ok(())) => {
                warn!(
                    kind = %kind_owned,
                    dt = %dt_owned,
                    app = %app_owned,
                    part_name,
                    "spilled Parquet batch to local spool directory after S3 failure"
                );
                true
            }
            Ok(Err(err)) => {
                error!(
                    %err,
                    kind = %kind_owned,
                    dt = %dt_owned,
                    app = %app_owned,
                    "failed to spill Parquet batch to local spool directory"
                );
                false
            }
            Err(err) => {
                error!(
                    %err,
                    kind = %kind_owned,
                    dt = %dt_owned,
                    app = %app_owned,
                    "spill blocking task panicked"
                );
                false
            }
        }
    }

    async fn flush_transcripts_inner(
        &self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(), TranscriptError> {
        let _guard = match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, self.flush_lock.lock()).await {
                Ok(g) => g,
                Err(_) => {
                    // Another flush is stuck in flight past the shutdown deadline:
                    // atomically claim and spill both in-flight and buffered rows.
                    self.spill_all_unflushed_transcripts().await;
                    return Err(TranscriptError::Store(
                        "transcript flush lock timed out at shutdown; spilled remaining rows"
                            .to_string(),
                    ));
                }
            },
            None => self.flush_lock.lock().await,
        };
        let batches: Vec<(u64, String, String, Vec<TranscriptParquetRow>)> = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if buf.transcripts.is_empty() {
                return Ok(());
            }
            buf.transcript_bytes = 0;
            let taken = std::mem::take(&mut buf.transcripts);
            let mut partitions: BTreeMap<(String, String), Vec<TranscriptParquetRow>> =
                BTreeMap::new();
            for row in taken {
                let key = (
                    row.record.app_id.clone(),
                    row.record.source_gateway.clone(),
                    row.record.source_record_id.clone(),
                );
                if let Some(entry) = buf.buffered_by_source_key.remove(&key) {
                    buf.inflight_by_source_key.insert(key, entry);
                } else {
                    let digest = record_content_digest(&row.record);
                    buf.inflight_by_source_key
                        .insert(key, (row.record.id.clone(), digest));
                }
                let dt = row.record.recorded_at.format("%Y-%m-%d").to_string();
                let app = sanitize_partition_value(&row.record.app_id);
                partitions.entry((dt, app)).or_default().push(row);
            }
            // Register ALL partition batches as in-flight atomically under the same lock that
            // drained `buf.transcripts` so a concurrent shutdown spill sees every waiting group.
            let mut registered = Vec::with_capacity(partitions.len());
            for ((dt, app), group) in partitions {
                let id = buf.next_id();
                buf.inflight_transcript_batches.insert(id, group.clone());
                registered.push((id, dt, app, group));
            }
            registered
        };

        let mut first_err: Option<TranscriptError> = None;
        for (batch_id, dt, app, group) in batches {
            {
                let buf = self
                    .buffers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !buf.inflight_transcript_batches.contains_key(&batch_id) {
                    // Already claimed and spilled by a concurrent shutdown timeout handler.
                    continue;
                }
            }

            let group_for_encode = group.clone();
            let bytes = match tokio::task::spawn_blocking(move || {
                encode_transcript_parquet(&group_for_encode)
            })
            .await
            {
                Ok(Ok(b)) => b,
                Ok(Err(e)) => {
                    self.take_inflight_transcript_batch(batch_id);
                    self.counters
                        .parquet_flush_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .parquet_dropped_rows_total
                        .fetch_add(group.len() as u64, Ordering::Relaxed);
                    first_err.get_or_insert(e);
                    continue;
                }
                Err(e) => {
                    self.take_inflight_transcript_batch(batch_id);
                    self.counters
                        .parquet_flush_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .parquet_dropped_rows_total
                        .fetch_add(group.len() as u64, Ordering::Relaxed);
                    first_err.get_or_insert(TranscriptError::Store(format!(
                        "transcript parquet encode task failed: {e}"
                    )));
                    continue;
                }
            };

            let part_name = new_part_filename();
            let key = self
                .client
                .config()
                .transcript_parquet_key_sanitized(&dt, &app, &part_name);

            let put_result = match deadline {
                Some(dl) if tokio::time::Instant::now() >= dl => Err(TranscriptError::Store(
                    "S3 transcript flush deadline reached before upload".to_string(),
                )),
                Some(dl) => match tokio::time::timeout_at(
                    dl,
                    self.client.put_object(
                        &key,
                        bytes.clone(),
                        "application/vnd.apache.parquet",
                        &[],
                    ),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(TranscriptError::Store(
                        "S3 transcript upload timed out at shutdown deadline".to_string(),
                    )),
                },
                None => {
                    self.client
                        .put_object(&key, bytes.clone(), "application/vnd.apache.parquet", &[])
                        .await
                }
            };

            let Some(owned_group) = self.take_inflight_transcript_batch(batch_id) else {
                // Already claimed and spilled by a concurrent shutdown timeout handler.
                continue;
            };

            if let Err(err) = put_result {
                self.counters
                    .parquet_flush_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                let spilled = self
                    .spill_parquet_async("transcripts", &dt, &app, &part_name, bytes)
                    .await;
                if spilled {
                    self.mark_transcript_rows_durable(&owned_group);
                } else if deadline.is_some() {
                    self.counters
                        .parquet_dropped_rows_total
                        .fetch_add(owned_group.len() as u64, Ordering::Relaxed);
                    error!(
                        dropped = owned_group.len(),
                        "transcript Parquet batch could neither upload nor spill before shutdown"
                    );
                } else {
                    self.requeue_transcript_rows(owned_group);
                }
                first_err.get_or_insert(err);
            } else {
                self.counters
                    .parquet_flushes_total
                    .fetch_add(1, Ordering::Relaxed);
                self.mark_transcript_rows_durable(&owned_group);
            }
        }

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    fn take_inflight_transcript_batch(&self, batch_id: u64) -> Option<Vec<TranscriptParquetRow>> {
        let mut buf = self
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let batch = buf.inflight_transcript_batches.remove(&batch_id)?;
        buf.clear_inflight_transcript_keys(&batch);
        Some(batch)
    }

    fn take_inflight_usage_batch(&self, batch_id: u64) -> Option<Vec<UsageParquetRecord>> {
        let mut buf = self
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        buf.inflight_usage_batches.remove(&batch_id)
    }

    async fn spill_all_unflushed_transcripts(&self) {
        let rows = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut all = Vec::new();
            buf.inflight_by_source_key.clear();
            for (_, batch) in buf.inflight_transcript_batches.drain() {
                all.extend(batch);
            }
            if !buf.transcripts.is_empty() {
                buf.transcript_bytes = 0;
                buf.buffered_by_source_key.clear();
                all.extend(std::mem::take(&mut buf.transcripts));
            }
            all
        };
        if rows.is_empty() {
            return;
        }
        let mut partitions: BTreeMap<(String, String), Vec<TranscriptParquetRow>> = BTreeMap::new();
        for row in rows {
            let dt = row.record.recorded_at.format("%Y-%m-%d").to_string();
            let app = sanitize_partition_value(&row.record.app_id);
            partitions.entry((dt, app)).or_default().push(row);
        }
        for ((dt, app), group) in partitions {
            let group_for_encode = group.clone();
            let bytes = match tokio::task::spawn_blocking(move || {
                encode_transcript_parquet(&group_for_encode)
            })
            .await
            {
                Ok(Ok(b)) => b,
                _ => {
                    self.counters
                        .parquet_flush_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .parquet_dropped_rows_total
                        .fetch_add(group.len() as u64, Ordering::Relaxed);
                    continue;
                }
            };
            let part_name = new_part_filename();
            if self
                .spill_parquet_async("transcripts", &dt, &app, &part_name, bytes)
                .await
            {
                self.mark_transcript_rows_durable(&group);
            } else {
                self.counters
                    .parquet_dropped_rows_total
                    .fetch_add(group.len() as u64, Ordering::Relaxed);
                error!(
                    dropped = group.len(),
                    "failed to spill unflushed/in-flight transcript rows at shutdown"
                );
            }
        }
    }

    async fn spill_all_unflushed_usage(&self) {
        let rows = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut all = Vec::new();
            for (_, batch) in buf.inflight_usage_batches.drain() {
                all.extend(batch);
            }
            if !buf.usage.is_empty() {
                buf.usage_bytes = 0;
                all.extend(std::mem::take(&mut buf.usage));
            }
            all
        };
        if rows.is_empty() {
            return;
        }
        let mut partitions: BTreeMap<(String, String), Vec<UsageParquetRecord>> = BTreeMap::new();
        for row in rows {
            let dt = row.recorded_at.format("%Y-%m-%d").to_string();
            let app = sanitize_partition_value(&row.app_id);
            partitions.entry((dt, app)).or_default().push(row);
        }
        for ((dt, app), group) in partitions {
            let group_for_encode = group.clone();
            let bytes =
                match tokio::task::spawn_blocking(move || encode_usage_parquet(&group_for_encode))
                    .await
                {
                    Ok(Ok(b)) => b,
                    _ => {
                        self.counters
                            .parquet_flush_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .parquet_dropped_rows_total
                            .fetch_add(group.len() as u64, Ordering::Relaxed);
                        continue;
                    }
                };
            let part_name = new_part_filename();
            if !self
                .spill_parquet_async("usage", &dt, &app, &part_name, bytes)
                .await
            {
                self.counters
                    .parquet_dropped_rows_total
                    .fetch_add(group.len() as u64, Ordering::Relaxed);
                error!(
                    dropped = group.len(),
                    "failed to spill unflushed/in-flight usage rows at shutdown"
                );
            }
        }
    }

    async fn flush_usage_inner(
        &self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(), TranscriptError> {
        let _guard = match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, self.flush_lock.lock()).await {
                Ok(g) => g,
                Err(_) => {
                    self.spill_all_unflushed_usage().await;
                    return Err(TranscriptError::Store(
                        "usage flush lock timed out at shutdown; spilled remaining rows"
                            .to_string(),
                    ));
                }
            },
            None => self.flush_lock.lock().await,
        };
        let batches: Vec<(u64, String, String, Vec<UsageParquetRecord>)> = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if buf.usage.is_empty() {
                return Ok(());
            }
            buf.usage_bytes = 0;
            let taken = std::mem::take(&mut buf.usage);
            let mut partitions: BTreeMap<(String, String), Vec<UsageParquetRecord>> =
                BTreeMap::new();
            for row in taken {
                let dt = row.recorded_at.format("%Y-%m-%d").to_string();
                let app = sanitize_partition_value(&row.app_id);
                partitions.entry((dt, app)).or_default().push(row);
            }
            // Register ALL partition batches as in-flight atomically under the same lock that
            // drained `buf.usage` so a concurrent shutdown spill sees every waiting group.
            let mut registered = Vec::with_capacity(partitions.len());
            for ((dt, app), group) in partitions {
                let id = buf.next_id();
                buf.inflight_usage_batches.insert(id, group.clone());
                registered.push((id, dt, app, group));
            }
            registered
        };

        let mut first_err: Option<TranscriptError> = None;
        for (batch_id, dt, app, group) in batches {
            {
                let buf = self
                    .buffers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !buf.inflight_usage_batches.contains_key(&batch_id) {
                    // Already claimed and spilled by a concurrent shutdown timeout handler.
                    continue;
                }
            }

            let group_for_encode = group.clone();
            let bytes =
                match tokio::task::spawn_blocking(move || encode_usage_parquet(&group_for_encode))
                    .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        self.take_inflight_usage_batch(batch_id);
                        self.counters
                            .parquet_flush_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .parquet_dropped_rows_total
                            .fetch_add(group.len() as u64, Ordering::Relaxed);
                        first_err.get_or_insert(e);
                        continue;
                    }
                    Err(e) => {
                        self.take_inflight_usage_batch(batch_id);
                        self.counters
                            .parquet_flush_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .parquet_dropped_rows_total
                            .fetch_add(group.len() as u64, Ordering::Relaxed);
                        first_err.get_or_insert(TranscriptError::Store(format!(
                            "usage parquet encode task failed: {e}"
                        )));
                        continue;
                    }
                };

            let part_name = new_part_filename();
            let key = self
                .client
                .config()
                .usage_parquet_key_sanitized(&dt, &app, &part_name);
            let put_result = match deadline {
                Some(dl) if tokio::time::Instant::now() >= dl => Err(TranscriptError::Store(
                    "S3 usage flush deadline reached before upload".to_string(),
                )),
                Some(dl) => match tokio::time::timeout_at(
                    dl,
                    self.client.put_object(
                        &key,
                        bytes.clone(),
                        "application/vnd.apache.parquet",
                        &[],
                    ),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(TranscriptError::Store(
                        "S3 usage upload timed out at shutdown deadline".to_string(),
                    )),
                },
                None => {
                    self.client
                        .put_object(&key, bytes.clone(), "application/vnd.apache.parquet", &[])
                        .await
                }
            };

            let Some(owned_group) = self.take_inflight_usage_batch(batch_id) else {
                continue;
            };

            if let Err(err) = put_result {
                self.counters
                    .parquet_flush_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                let spilled = self
                    .spill_parquet_async("usage", &dt, &app, &part_name, bytes)
                    .await;
                if !spilled {
                    if deadline.is_some() {
                        self.counters
                            .parquet_dropped_rows_total
                            .fetch_add(owned_group.len() as u64, Ordering::Relaxed);
                        error!(
                            dropped = owned_group.len(),
                            "usage Parquet batch could neither upload nor spill before shutdown"
                        );
                    } else {
                        self.requeue_usage_rows(owned_group);
                    }
                }
                first_err.get_or_insert(err);
            } else {
                self.counters
                    .parquet_flushes_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }
}

/// Direct-to-S3 buffered Parquet + content-addressed FastCDC chunk transcript store.
pub struct S3TranscriptStore {
    inner: Arc<S3StoreInner>,
}

impl S3TranscriptStore {
    pub fn new(client: S3Client, config: ParquetBufferConfig) -> Self {
        let chunk_cache = ChunkHashCache::new(config.chunk_cache_capacity);
        let recent = RecentIndex::new(config.recent_records_capacity, config.max_recent_bytes);
        Self {
            inner: Arc::new(S3StoreInner {
                client,
                config,
                chunk_cache: Mutex::new(chunk_cache),
                buffers: Mutex::new(Buffers::default()),
                flush_lock: AsyncMutex::new(()),
                recent: RwLock::new(recent),
                counters: S3Counters::default(),
            }),
        }
    }

    pub fn client(&self) -> &S3Client {
        &self.inner.client
    }

    pub fn config(&self) -> &ParquetBufferConfig {
        &self.inner.config
    }

    /// Increments the dropped-rows counter (used when rows exceed retry/spill caps).
    pub fn record_dropped_rows(&self, count: u64) {
        self.inner
            .counters
            .parquet_dropped_rows_total
            .fetch_add(count, Ordering::Relaxed);
    }

    /// Increments the mirror-dropped counter (used by dual-write transcript and usage mirror queues).
    pub fn record_mirror_dropped(&self, count: u64) {
        self.inner
            .counters
            .mirror_dropped_total
            .fetch_add(count, Ordering::Relaxed);
    }

    /// Uploads deduplicated FastCDC chunks and the JSON reconstruction manifest for `payload`.
    async fn upload_payload(
        &self,
        payload: &EncodedPayload,
    ) -> Result<PayloadManifest, TranscriptError> {
        let mut uploaded_bytes = 0u64;
        let mut manifest_chunks = Vec::with_capacity(payload.chunks.len());
        for chunk in &payload.chunks {
            let key = self
                .inner
                .client
                .config()
                .chunk_key_checked(&chunk.sha256)?;
            let cached_codec = {
                let cache = self
                    .inner
                    .chunk_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.get(&chunk.sha256)
            };
            if let Some(existing_codec) = cached_codec {
                self.inner
                    .counters
                    .chunks_deduped_total
                    .fetch_add(1, Ordering::Relaxed);
                manifest_chunks.push(ChunkRef {
                    sha256: chunk.sha256.clone(),
                    codec: existing_codec.as_str().to_string(),
                });
                continue;
            }

            if self.inner.client.config().head_check_enabled {
                let (exists, remote_codec) = self.inner.client.head_object_codec(&key).await?;
                if exists {
                    let resolved_codec = match remote_codec.as_deref() {
                        Some(raw) => CompressionCodec::parse(raw).unwrap_or(chunk.codec),
                        None => chunk.codec,
                    };
                    let mut cache = self
                        .inner
                        .chunk_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    cache.insert(chunk.sha256.clone(), resolved_codec);
                    self.inner
                        .counters
                        .chunks_deduped_total
                        .fetch_add(1, Ordering::Relaxed);
                    manifest_chunks.push(ChunkRef {
                        sha256: chunk.sha256.clone(),
                        codec: resolved_codec.as_str().to_string(),
                    });
                    continue;
                }
            }

            let ct = match chunk.codec {
                CompressionCodec::Gzip => "application/gzip",
                CompressionCodec::None => "application/octet-stream",
            };
            self.inner
                .client
                .put_object(
                    &key,
                    chunk.payload.clone(),
                    ct,
                    &[("x-amz-meta-codec", chunk.codec.as_str())],
                )
                .await?;
            uploaded_bytes = uploaded_bytes.saturating_add(chunk.compressed_bytes as u64);
            let mut cache = self
                .inner
                .chunk_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(chunk.sha256.clone(), chunk.codec);
            self.inner
                .counters
                .chunks_uploaded_total
                .fetch_add(1, Ordering::Relaxed);
            manifest_chunks.push(ChunkRef {
                sha256: chunk.sha256.clone(),
                codec: chunk.codec.as_str().to_string(),
            });
        }

        if uploaded_bytes > 0 {
            let mut recent = self
                .inner
                .recent
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            recent.stored_chunk_bytes = recent.stored_chunk_bytes.saturating_add(uploaded_bytes);
        }

        let manifest = PayloadManifest {
            sha256: payload.sha256.clone(),
            raw_bytes: payload.raw_bytes,
            stored_bytes: payload.stored_bytes,
            content_type: payload.content_type.clone(),
            chunks: manifest_chunks,
        };
        let manifest_key = self
            .inner
            .client
            .config()
            .manifest_key_checked(&payload.sha256)?;
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|e| TranscriptError::Store(format!("serialize payload manifest: {e}")))?;
        self.inner
            .client
            .put_object(&manifest_key, manifest_bytes, "application/json", &[])
            .await?;
        Ok(manifest)
    }

    /// Buffers a settled usage ledger row without triggering an S3 flush (used during shutdown
    /// drain so remaining queued rows move into the buffer for `flush_with_deadline` / spill).
    pub fn buffer_usage(&self, row: UsageParquetRecord) -> bool {
        let mut buf = self
            .inner
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        buf.usage_bytes = buf.usage_bytes.saturating_add(row.estimate_bytes());
        buf.usage.push(row);
        buf.usage.len() >= self.inner.config.max_buffer_rows
            || buf.usage_bytes >= self.inner.config.max_buffer_bytes
    }

    /// Buffers multiple usage ledger rows without triggering an S3 flush.
    pub fn buffer_usage_rows(&self, rows: impl IntoIterator<Item = UsageParquetRecord>) {
        let mut buf = self
            .inner
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for row in rows {
            buf.usage_bytes = buf.usage_bytes.saturating_add(row.estimate_bytes());
            buf.usage.push(row);
        }
    }

    /// Number of usage ledger rows currently sitting in the in-memory Parquet buffer (not yet
    /// in-flight or flushed).
    pub fn buffered_usage_len(&self) -> usize {
        self.inner
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .usage
            .len()
    }

    /// Buffers a settled usage ledger row and flushes if row/byte thresholds are reached.
    pub async fn record_usage(&self, row: UsageParquetRecord) -> Result<(), TranscriptError> {
        let should_flush = self.buffer_usage(row);
        if should_flush {
            self.flush_usage().await?;
        }
        Ok(())
    }

    /// Flushes all buffered transcript rows inside a detached task so caller cancellation cannot
    /// drop a batch mid-flight.
    pub async fn flush_transcripts(&self) -> Result<(), TranscriptError> {
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move { inner.flush_transcripts_inner(None).await })
            .await
            .map_err(|e| {
                TranscriptError::Store(format!("detached transcript flush panicked: {e}"))
            })?
    }

    /// Flushes all buffered usage ledger rows inside a detached task so caller cancellation cannot
    /// drop a batch mid-flight.
    pub async fn flush_usage(&self) -> Result<(), TranscriptError> {
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move { inner.flush_usage_inner(None).await })
            .await
            .map_err(|e| TranscriptError::Store(format!("detached usage flush panicked: {e}")))?
    }

    /// Flushes buffered transcript and usage rows before `deadline`. Any in-flight or buffered
    /// rows that cannot complete upload before `deadline` are spilled atomically to the local
    /// spool directory (`0600`) or counted in `parquet_dropped_rows_total` if spill fails or is
    /// not configured.
    pub async fn flush_with_deadline(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), TranscriptError> {
        let t_res = self.inner.flush_transcripts_inner(Some(deadline)).await;
        let u_res = self.inner.flush_usage_inner(Some(deadline)).await;
        t_res.and(u_res)
    }

    /// Spawns a periodic background task that flushes buffered Parquet rows every `flush_interval`
    /// until `cancel` is triggered. Callers that run an explicit [`TranscriptStore::shutdown`]
    /// should use this so the final flush runs strictly after mirror queues drain.
    pub fn spawn_flush_loop(
        self: &Arc<Self>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(self);
        let interval_dur = store.inner.config.flush_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = store.flush().await {
                            warn!(%err, "periodic S3 Parquet flush failed");
                        }
                    }
                }
            }
        })
    }

    async fn fetch_record_from_s3(
        &self,
        id: &str,
    ) -> Result<Option<TranscriptRecord>, TranscriptError> {
        let key = self.inner.client.config().record_key(id);
        let Some(bytes) = self.inner.client.get_object(&key).await? else {
            return Ok(None);
        };
        let record = serde_json::from_slice::<TranscriptRecord>(&bytes)
            .map_err(|e| TranscriptError::Integrity(format!("corrupt S3 record metadata: {e}")))?;
        Ok(Some(record))
    }

    fn check_existing_source_key(
        &self,
        source_key: &(String, String, String),
        new_digest: &str,
    ) -> Result<Option<IngestOutcome>, TranscriptError> {
        let recent = self
            .inner
            .recent
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let buf = self
            .inner
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((existing_id, existing_digest)) = recent
            .by_source_key
            .get(source_key)
            .or_else(|| buf.buffered_by_source_key.get(source_key))
            .or_else(|| buf.inflight_by_source_key.get(source_key))
        {
            if existing_digest != new_digest {
                return Err(TranscriptError::Conflict(format!(
                    "transcript key ({}, {}, {}) already exists with different content",
                    source_key.0, source_key.1, source_key.2
                )));
            }
            return Ok(Some(IngestOutcome {
                id: existing_id.clone(),
                inserted: false,
            }));
        }
        Ok(None)
    }

    fn find_buffered_record(
        &self,
        id: &str,
    ) -> Option<(
        TranscriptRecord,
        Option<PayloadManifest>,
        Option<PayloadManifest>,
    )> {
        let buf = self
            .inner
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        buf.transcripts
            .iter()
            .rev()
            .find(|row| row.record.id == id)
            .map(|row| {
                let req_m = row
                    .raw_request_manifest_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<PayloadManifest>(j).ok());
                let resp_m = row
                    .raw_response_manifest_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<PayloadManifest>(j).ok());
                (row.record.clone(), req_m, resp_m)
            })
    }
}

fn dir_size_bytes(root: &Path) -> std::io::Result<u64> {
    if !root.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn create_dir_all_private(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn open_private_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_spill_file_bounded(
    spool_root: &Path,
    dir: &Path,
    name: &str,
    bytes: &[u8],
    max_spill_bytes: u64,
) -> std::io::Result<()> {
    let current = dir_size_bytes(spool_root)?;
    if current.saturating_add(bytes.len() as u64) > max_spill_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            format!(
                "local Parquet spill cap exceeded ({} + {} > {max_spill_bytes} bytes)",
                current,
                bytes.len()
            ),
        ));
    }
    create_dir_all_private(dir)?;
    let mut rand = [0u8; 8];
    let _ = getrandom::getrandom(&mut rand);
    let tmp_name = format!(".{name}.tmp.{}", hex::encode(rand));
    let tmp_path = dir.join(tmp_name);
    let final_path = dir.join(name);
    let write_res = (|| -> std::io::Result<()> {
        let mut file = open_private_new_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_data()?;
        drop(file);
        std::fs::rename(&tmp_path, &final_path)
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn new_part_filename() -> String {
    let epoch_ms = Utc::now().timestamp_millis();
    let mut rand = [0u8; 16];
    getrandom::getrandom(&mut rand).expect("OS CSPRNG unavailable");
    format!("part-{epoch_ms}-{}.parquet", hex::encode(rand))
}

impl S3TranscriptStore {
    /// Inserts a transcript and reports whether an error occurred *after* the row was already
    /// buffered (in which case the flush path re-queues, spills, or counts the row separately).
    /// When `on_buffered` is provided, it is invoked synchronously under the buffer lock right
    /// after pushing the row into `buf.transcripts` (before any `flush_transcripts().await`), so
    /// shutdown aborts never double-count an already-buffered in-flight mirror item.
    async fn insert_with_flush_status(
        &self,
        item: StorableTranscript,
        on_buffered: Option<&(dyn Fn() + Sync)>,
    ) -> Result<IngestOutcome, (TranscriptError, bool)> {
        let source_key = (
            item.record.app_id.clone(),
            item.record.source_gateway.clone(),
            item.record.source_record_id.clone(),
        );
        let new_digest = record_content_digest(&item.record);

        // Idempotency and conflict check against durable recent index, buffered, and in-flight rows.
        if let Some(outcome) = self
            .check_existing_source_key(&source_key, &new_digest)
            .map_err(|e| (e, false))?
        {
            return Ok(outcome);
        }

        let req_manifest = if let Some(ref p) = item.raw_request {
            Some(self.upload_payload(p).await.map_err(|e| (e, false))?)
        } else {
            None
        };
        let resp_manifest = if let Some(ref p) = item.raw_response {
            Some(self.upload_payload(p).await.map_err(|e| (e, false))?)
        } else {
            None
        };
        if let Some(ref p) = item.system_prompt_payload {
            let _ = self.upload_payload(p).await.map_err(|e| (e, false))?;
        }
        if let Some(ref p) = item.tools_payload {
            let _ = self.upload_payload(p).await.map_err(|e| (e, false))?;
        }

        let mut record = item.record;
        record.storage_tier = StorageTier::ColdArchive;
        record.archive_ref = Some(format!(
            "s3://{}/{}",
            self.inner.client.config().bucket,
            self.inner.client.config().prefix
        ));
        let mut id = record.id.clone();

        // Cross-replica and post-restart idempotency / 409 Conflict enforcement via conditional
        // S3 PUT (`If-None-Match: *`) on `<prefix>/keys/<sha256(app_id + "\0" + source_key)>.json`.
        // The marker acts as a reservation, not proof the record and Parquet row are stored.
        // Persist lightweight record metadata JSON to S3 (unless an identical duplicate already
        // wrote it) so `get` and `get_raw_payload` survive restarts and cache evictions with zero
        // Postgres `BYTEA`.
        let mut inserted = true;
        let mut skip_record_put = false;
        if !record.source_record_id.is_empty() {
            let marker_source_key =
                format!("{}\0{}", record.source_gateway, record.source_record_id);
            let marker_key = self
                .inner
                .client
                .config()
                .source_key_marker_key(&record.app_id, &marker_source_key);
            let manifest_key = resp_manifest
                .as_ref()
                .or(req_manifest.as_ref())
                .map(|m| self.inner.client.config().manifest_key(&m.sha256));
            let marker = SourceKeyMarker {
                transcript_id: id.clone(),
                content_sha256: new_digest.clone(),
                manifest_key,
            };
            let marker_bytes = serde_json::to_vec(&marker).map_err(|e| {
                (
                    TranscriptError::Store(format!("serialize source key marker: {e}")),
                    false,
                )
            })?;
            match self
                .inner
                .client
                .put_object_if_none_match(&marker_key, marker_bytes, "application/json", &[])
                .await
                .map_err(|e| (e, false))?
            {
                PutIfNoneMatchOutcome::Created => {}
                PutIfNoneMatchOutcome::AlreadyExists => {
                    let existing_bytes = self
                        .inner
                        .client
                        .get_object(&marker_key)
                        .await
                        .map_err(|e| (e, false))?
                        .ok_or_else(|| {
                            (
                                TranscriptError::Store(
                                    "S3 source key marker reported AlreadyExists but GET returned missing"
                                        .to_string(),
                                ),
                                false,
                            )
                        })?;
                    let existing = serde_json::from_slice::<SourceKeyMarker>(&existing_bytes)
                        .map_err(|e| {
                            (
                                TranscriptError::Integrity(format!(
                                    "corrupt S3 source key marker: {e}"
                                )),
                                false,
                            )
                        })?;
                    if existing.content_sha256 != new_digest {
                        return Err((
                            TranscriptError::Conflict(format!(
                                "transcript key ({}, {}, {}) already exists with different content",
                                source_key.0, source_key.1, source_key.2
                            )),
                            false,
                        ));
                    }
                    if existing.transcript_id != id {
                        let existing_record_key = self
                            .inner
                            .client
                            .config()
                            .record_key(&existing.transcript_id);
                        let existing_record_bytes = self
                            .inner
                            .client
                            .get_object(&existing_record_key)
                            .await
                            .map_err(|e| (e, false))?;
                        id = existing.transcript_id;
                        record.id = id.clone();
                        if let Some(bytes) = existing_record_bytes {
                            // `records/<id>.json` is written before the Parquet row is buffered, so
                            // its existence does not prove the row reached Parquet (e.g. ambiguous
                            // 503 after record commit or replica crash before flush). Repair by
                            // buffering the Parquet row from the stored record metadata under
                            // `existing.transcript_id` if this replica does not already hold it
                            // locally, then return `inserted: false`. Paired with
                            // `transcript_records_deduped`.
                            record = serde_json::from_slice::<TranscriptRecord>(&bytes).map_err(
                                |e| {
                                    (
                                        TranscriptError::Integrity(format!(
                                            "corrupt stored transcript record metadata: {e}"
                                        )),
                                        false,
                                    )
                                },
                            )?;
                            record.id = id.clone();
                            skip_record_put = true;
                            inserted = false;
                        }
                        // Otherwise marker existed from an interrupted insert whose record was
                        // never written; finish persisting under the reserved `transcript_id`.
                    }
                    // If `existing.transcript_id == id`, this is a retry of our own reservation:
                    // continue writing `records/<id>.json` and buffering the Parquet row.
                }
            }
        }

        if !skip_record_put {
            let record_key = self.inner.client.config().record_key(&id);
            let record_bytes = serde_json::to_vec(&record).map_err(|e| {
                (
                    TranscriptError::Store(format!("serialize transcript record: {e}")),
                    false,
                )
            })?;
            self.inner
                .client
                .put_object(&record_key, record_bytes, "application/json", &[])
                .await
                .map_err(|e| (e, false))?;
        }

        let row =
            TranscriptParquetRow::from_item(record, req_manifest.as_ref(), resp_manifest.as_ref())
                .map_err(|e| (e, false))?;
        let should_flush = {
            let recent = self
                .inner
                .recent
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut buf = self
                .inner
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((existing_id, existing_digest)) = recent
                .by_source_key
                .get(&source_key)
                .or_else(|| buf.buffered_by_source_key.get(&source_key))
                .or_else(|| buf.inflight_by_source_key.get(&source_key))
            {
                if existing_digest != &new_digest {
                    return Err((
                        TranscriptError::Conflict(format!(
                            "transcript key ({}, {}, {}) already exists with different content",
                            source_key.0, source_key.1, source_key.2
                        )),
                        false,
                    ));
                }
                return Ok(IngestOutcome {
                    id: existing_id.clone(),
                    inserted: false,
                });
            }
            buf.buffered_by_source_key
                .insert(source_key, (id.clone(), new_digest));
            buf.transcript_bytes = buf.transcript_bytes.saturating_add(row.estimate_bytes());
            buf.transcripts.push(row);
            if let Some(cb) = on_buffered {
                cb();
            }
            buf.transcripts.len() >= self.inner.config.max_buffer_rows
                || buf.transcript_bytes >= self.inner.config.max_buffer_bytes
        };

        if should_flush {
            self.flush_transcripts().await.map_err(|e| (e, true))?;
        }

        Ok(IngestOutcome { id, inserted })
    }
}

#[async_trait]
impl TranscriptStore for S3TranscriptStore {
    async fn insert(&self, item: StorableTranscript) -> Result<IngestOutcome, TranscriptError> {
        self.insert_with_flush_status(item, None)
            .await
            .map_err(|(err, _buffered)| err)
    }

    async fn list(&self, filter: &TranscriptFilter) -> Result<TranscriptPage, TranscriptError> {
        let recent = self
            .inner
            .recent
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut matched: Vec<&TranscriptSummary> = recent
            .entries
            .values()
            .map(|e| &e.summary)
            .filter(|r| {
                filter.app_id.as_deref().is_none_or(|v| r.app_id == v)
                    && filter
                        .session_id
                        .as_deref()
                        .is_none_or(|v| r.session_id.as_deref() == Some(v))
                    && filter
                        .project
                        .as_deref()
                        .is_none_or(|v| r.project.as_deref() == Some(v))
                    && filter
                        .issue_id
                        .as_deref()
                        .is_none_or(|v| r.issue_id.as_deref() == Some(v))
                    && filter.provider.as_deref().is_none_or(|v| r.provider == v)
                    && filter.model.as_deref().is_none_or(|v| r.model == v)
                    && filter.modality.is_none_or(|v| r.modality == v)
                    && filter
                        .source_gateway
                        .as_deref()
                        .is_none_or(|v| r.source_gateway == v)
                    && filter.from.is_none_or(|v| r.recorded_at >= v)
                    && filter.to.is_none_or(|v| r.recorded_at <= v)
            })
            .collect();
        matched.sort_by(|a, b| {
            b.recorded_at
                .cmp(&a.recorded_at)
                .then_with(|| b.id.cmp(&a.id))
        });

        let total = matched.len() as u64;
        if let (Some(cursor_at), Some(cursor_id)) =
            (filter.cursor_before_at, filter.cursor_before_id.as_deref())
        {
            matched.retain(|r| (r.recorded_at, r.id.as_str()) < (cursor_at, cursor_id));
        }

        let limit = if filter.limit == 0 {
            50
        } else {
            filter.limit.min(500)
        };
        let skip = if filter.cursor_before_at.is_some() {
            0
        } else {
            filter.offset
        };
        let mut items: Vec<TranscriptSummary> = matched
            .into_iter()
            .skip(skip)
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let next_cursor = if has_more {
            items.last().map(|r| encode_cursor(r.recorded_at, &r.id))
        } else {
            None
        };
        Ok(TranscriptPage {
            items,
            total,
            next_cursor,
        })
    }

    async fn get(&self, id: &str) -> Result<Option<TranscriptRecord>, TranscriptError> {
        if let Some((record, _, _)) = self.find_buffered_record(id) {
            return Ok(Some(record));
        }
        self.fetch_record_from_s3(id).await
    }

    async fn get_raw_payload(
        &self,
        id: &str,
        direction: RawPayloadDirection,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, TranscriptError> {
        let lookup = {
            let recent = self
                .inner
                .recent
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            recent.entries.get(id).map(|entry| {
                let desc = match direction {
                    RawPayloadDirection::Request => entry.raw_request.clone(),
                    RawPayloadDirection::Response => entry.raw_response.clone(),
                };
                let manifest = desc
                    .as_ref()
                    .and_then(|d| recent.manifests.get(&d.sha256))
                    .map(|(m, _)| m.clone());
                (desc, manifest)
            })
        };

        let (desc, cached_manifest) = match lookup {
            Some((Some(desc), manifest)) => (desc, manifest),
            Some((None, _)) => return Ok(None),
            None => {
                // Check un-flushed buffer, then fall back to S3 record metadata for restart-safe reads.
                if let Some((rec, req_m, resp_m)) = self.find_buffered_record(id) {
                    let (desc, m) = match direction {
                        RawPayloadDirection::Request => (rec.raw_request, req_m),
                        RawPayloadDirection::Response => (rec.raw_response, resp_m),
                    };
                    match desc {
                        Some(d) => (d, m),
                        None => return Ok(None),
                    }
                } else {
                    let Some(rec) = self.fetch_record_from_s3(id).await? else {
                        return Err(TranscriptError::NotFound(id.to_string()));
                    };
                    let desc = match direction {
                        RawPayloadDirection::Request => rec.raw_request,
                        RawPayloadDirection::Response => rec.raw_response,
                    };
                    match desc {
                        Some(d) => (d, None),
                        None => return Ok(None),
                    }
                }
            }
        };

        let manifest = match cached_manifest {
            Some(m) => m,
            None => {
                let key = self
                    .inner
                    .client
                    .config()
                    .manifest_key_checked(&desc.sha256)?;
                let bytes = self.inner.client.get_object(&key).await?.ok_or_else(|| {
                    TranscriptError::Integrity(format!(
                        "missing S3 payload manifest {}",
                        desc.sha256
                    ))
                })?;
                serde_json::from_slice::<PayloadManifest>(&bytes).map_err(|e| {
                    TranscriptError::Integrity(format!("corrupt S3 payload manifest: {e}"))
                })?
            }
        };

        let mut chunk_bytes = Vec::with_capacity(manifest.chunks.len());
        for cref in &manifest.chunks {
            if !is_valid_sha256_hex(&cref.sha256) {
                return Err(TranscriptError::Integrity(format!(
                    "invalid chunk sha256 in manifest: len={}",
                    cref.sha256.len()
                )));
            }
            let codec = CompressionCodec::parse(&cref.codec)?;
            let key = self.inner.client.config().chunk_key_checked(&cref.sha256)?;
            let data = self.inner.client.get_object(&key).await?.ok_or_else(|| {
                TranscriptError::Integrity(format!("missing S3 chunk {}", cref.sha256))
            })?;
            chunk_bytes.push((cref.sha256.clone(), codec, data));
        }

        let reconstructed = reconstruct_payload(
            &desc.sha256,
            chunk_bytes
                .iter()
                .map(|(h, c, b)| (h.as_str(), *c, b.as_slice())),
        )?;
        let ct = desc.content_type.or(manifest.content_type);
        Ok(Some((reconstructed, ct)))
    }

    async fn stats(&self) -> Result<TranscriptStorageStats, TranscriptError> {
        let recent = self
            .inner
            .recent
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut by_source: BTreeMap<String, SourceGatewayStats> = BTreeMap::new();
        for entry in recent.entries.values() {
            let rec = &entry.summary;
            let req_b = rec.raw_request_bytes.max(0) as u64;
            let resp_b = rec.raw_response_bytes.max(0) as u64;
            let stats_entry = by_source
                .entry(rec.source_gateway.clone())
                .or_insert_with(|| SourceGatewayStats {
                    source_gateway: rec.source_gateway.clone(),
                    ..SourceGatewayStats::default()
                });
            stats_entry.record_count += 1;
            stats_entry.raw_request_bytes = stats_entry.raw_request_bytes.saturating_add(req_b);
            stats_entry.raw_response_bytes = stats_entry.raw_response_bytes.saturating_add(resp_b);
        }
        let stored = recent.stored_chunk_bytes;
        let logical = recent.logical_raw_bytes;
        let ratio = if stored > 0 {
            logical as f64 / stored as f64
        } else {
            1.0
        };
        Ok(TranscriptStorageStats {
            total_records: recent.total_inserted,
            unique_payloads: recent.manifests.len() as u64,
            unique_blobs: self
                .inner
                .counters
                .chunks_uploaded_total
                .load(Ordering::Relaxed),
            logical_raw_bytes: logical,
            unique_uncompressed_bytes: logical,
            stored_compressed_bytes: stored,
            deduplication_ratio: ratio,
            hot_blob_count: 0,
            cold_blob_count: self
                .inner
                .counters
                .chunks_uploaded_total
                .load(Ordering::Relaxed),
            by_source_gateway: by_source.into_values().collect(),
        })
    }

    async fn flush(&self) -> Result<(), TranscriptError> {
        let t_res = self.flush_transcripts().await;
        let u_res = self.flush_usage().await;
        t_res.and(u_res)
    }

    async fn shutdown(&self, deadline: tokio::time::Instant) -> Result<(), TranscriptError> {
        self.flush_with_deadline(deadline).await
    }

    fn s3_metrics(&self) -> S3MetricsSnapshot {
        S3MetricsSnapshot {
            parquet_flushes_total: self
                .inner
                .counters
                .parquet_flushes_total
                .load(Ordering::Relaxed),
            parquet_flush_errors_total: self
                .inner
                .counters
                .parquet_flush_errors_total
                .load(Ordering::Relaxed),
            parquet_dropped_rows_total: self
                .inner
                .counters
                .parquet_dropped_rows_total
                .load(Ordering::Relaxed),
            mirror_dropped_total: self
                .inner
                .counters
                .mirror_dropped_total
                .load(Ordering::Relaxed),
            chunks_uploaded_total: self
                .inner
                .counters
                .chunks_uploaded_total
                .load(Ordering::Relaxed),
            chunks_deduped_total: self
                .inner
                .counters
                .chunks_deduped_total
                .load(Ordering::Relaxed),
        }
    }
}

fn estimate_storable_bytes(item: &StorableTranscript) -> usize {
    let req_b = item
        .raw_request
        .as_ref()
        .map_or(0, |p| p.stored_bytes.saturating_add(p.raw_bytes));
    let resp_b = item
        .raw_response
        .as_ref()
        .map_or(0, |p| p.stored_bytes.saturating_add(p.raw_bytes));
    let sys_b = item
        .system_prompt_payload
        .as_ref()
        .map_or(0, |p| p.stored_bytes);
    let tools_b = item.tools_payload.as_ref().map_or(0, |p| p.stored_bytes);
    512usize
        .saturating_add(req_b)
        .saturating_add(resp_b)
        .saturating_add(sys_b)
        .saturating_add(tools_b)
}

struct MirrorItem {
    item: StorableTranscript,
    bytes: usize,
}

/// Dual-write store for zero-downtime cutover: persists to Postgres synchronously and mirrors to
/// S3 via a bounded, byte-budgeted non-blocking background queue so slow/hung S3 never stalls
/// primary writes or exhausts memory.
pub struct DualTranscriptStore {
    primary: Arc<dyn TranscriptStore>,
    s3: Arc<S3TranscriptStore>,
    mirror_tx: mpsc::Sender<MirrorItem>,
    queued_bytes: Arc<AtomicUsize>,
    queued_count: Arc<AtomicUsize>,
    max_queued_bytes: usize,
    closing: Arc<AtomicBool>,
    worker_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    drain_notify: Arc<tokio::sync::Notify>,
}

impl DualTranscriptStore {
    pub fn new(primary: Arc<dyn TranscriptStore>, s3: Arc<S3TranscriptStore>) -> Self {
        let max_queued_bytes = s3.config().max_mirror_queued_bytes.max(1024);
        let (mirror_tx, mut mirror_rx) = mpsc::channel::<MirrorItem>(DUAL_MIRROR_QUEUE_CAPACITY);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let queued_count = Arc::new(AtomicUsize::new(0));
        let closing = Arc::new(AtomicBool::new(false));
        let drain_notify = Arc::new(tokio::sync::Notify::new());

        let worker_s3 = Arc::clone(&s3);
        let worker_bytes = Arc::clone(&queued_bytes);
        let worker_count = Arc::clone(&queued_count);
        let worker_closing = Arc::clone(&closing);
        let worker_notify = Arc::clone(&drain_notify);
        let handle = tokio::spawn(async move {
            loop {
                let maybe_item = if worker_closing.load(Ordering::Acquire) {
                    match mirror_rx.try_recv() {
                        Ok(item) => Some(item),
                        Err(mpsc::error::TryRecvError::Empty)
                        | Err(mpsc::error::TryRecvError::Disconnected) => None,
                    }
                } else {
                    tokio::select! {
                        biased;
                        () = worker_notify.notified() => {
                            mirror_rx.try_recv().ok()
                        }
                        item = mirror_rx.recv() => item,
                    }
                };
                let Some(entry) = maybe_item else {
                    break;
                };
                // Decrement `queued_count` synchronously the moment this item enters the Parquet
                // buffer so a `drain_mirror` timeout abort never double-counts an in-flight row
                // that `flush_with_deadline` will subsequently upload, spill, or count as a
                // Parquet drop.
                let buffered_counted = AtomicBool::new(false);
                let on_buffered = || {
                    if !buffered_counted.swap(true, Ordering::AcqRel) {
                        worker_count.fetch_sub(1, Ordering::AcqRel);
                    }
                };
                if let Err((err, already_buffered)) = worker_s3
                    .insert_with_flush_status(entry.item, Some(&on_buffered))
                    .await
                {
                    if !already_buffered {
                        worker_s3.record_mirror_dropped(1);
                    }
                    warn!(%err, already_buffered, "dual-write mirror to S3 Parquet store failed (primary Postgres write succeeded)");
                }
                // Release byte budget only AFTER the mirror write completes (N1).
                worker_bytes.fetch_sub(entry.bytes, Ordering::AcqRel);
                if !buffered_counted.swap(true, Ordering::AcqRel) {
                    worker_count.fetch_sub(1, Ordering::AcqRel);
                }
            }
            // Account for any items left unread in the channel if the worker exits early.
            while let Ok(rem) = mirror_rx.try_recv() {
                worker_s3.record_mirror_dropped(1);
                worker_bytes.fetch_sub(rem.bytes, Ordering::AcqRel);
                worker_count.fetch_sub(1, Ordering::AcqRel);
            }
        });
        Self {
            primary,
            s3,
            mirror_tx,
            queued_bytes,
            queued_count,
            max_queued_bytes,
            closing,
            worker_handle: Mutex::new(Some(handle)),
            drain_notify,
        }
    }

    fn try_reserve_mirror_bytes(&self, bytes: usize) -> bool {
        let mut current = self.queued_bytes.load(Ordering::Acquire);
        loop {
            let next = current.saturating_add(bytes);
            if next > self.max_queued_bytes {
                return false;
            }
            match self.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// Current bytes held by queued and in-flight dual-write mirror items.
    pub fn mirror_queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Drains the background mirror queue until `deadline`, counting any undrained items as
    /// `mirror_dropped_total`. Callers may follow this with `s3.flush_with_deadline(deadline)`
    /// (or use [`Self::drain_and_flush`] to run both).
    pub async fn drain_mirror(&self, deadline: tokio::time::Instant) {
        self.closing.store(true, Ordering::Release);
        self.drain_notify.notify_waiters();
        let handle = self
            .worker_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut h) = handle {
            if tokio::time::timeout_at(deadline, &mut h).await.is_err() {
                h.abort();
                let _ = h.await;
                let remaining = self.queued_count.swap(0, Ordering::AcqRel);
                let remaining_bytes = self.queued_bytes.swap(0, Ordering::AcqRel);
                if remaining > 0 {
                    self.s3.record_mirror_dropped(remaining as u64);
                }
                warn!(
                    remaining,
                    remaining_bytes,
                    "dual-write S3 mirror drain timed out on shutdown; dropped undrained items"
                );
            }
        }
    }

    /// Drains the background mirror queue until `deadline`, counting any undrained items as
    /// `mirror_dropped_total`, and then flushes the underlying S3 store with the same `deadline`.
    pub async fn drain_and_flush(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), TranscriptError> {
        self.drain_mirror(deadline).await;
        self.s3.flush_with_deadline(deadline).await
    }
}

#[async_trait]
impl TranscriptStore for DualTranscriptStore {
    async fn insert(&self, item: StorableTranscript) -> Result<IngestOutcome, TranscriptError> {
        let out = self.primary.insert(item.clone()).await?;
        let bytes = estimate_storable_bytes(&item);
        if self.closing.load(Ordering::Acquire) || !self.try_reserve_mirror_bytes(bytes) {
            self.s3.record_mirror_dropped(1);
            warn!(
                bytes,
                queued_bytes = self.mirror_queued_bytes(),
                max_queued_bytes = self.max_queued_bytes,
                "dual-write S3 mirror byte budget full or closing; dropped mirrored transcript (primary Postgres write succeeded)"
            );
            return Ok(out);
        }
        self.queued_count.fetch_add(1, Ordering::AcqRel);
        if let Err(err) = self.mirror_tx.try_send(MirrorItem { item, bytes }) {
            self.queued_count.fetch_sub(1, Ordering::AcqRel);
            self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
            self.s3.record_mirror_dropped(1);
            warn!(
                reason = ?err,
                "dual-write S3 mirror queue full or closed; dropped mirrored transcript (primary Postgres write succeeded)"
            );
        }
        Ok(out)
    }

    async fn list(&self, filter: &TranscriptFilter) -> Result<TranscriptPage, TranscriptError> {
        self.primary.list(filter).await
    }

    async fn get(&self, id: &str) -> Result<Option<TranscriptRecord>, TranscriptError> {
        self.primary.get(id).await
    }

    async fn get_raw_payload(
        &self,
        id: &str,
        direction: RawPayloadDirection,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, TranscriptError> {
        self.primary.get_raw_payload(id, direction).await
    }

    async fn stats(&self) -> Result<TranscriptStorageStats, TranscriptError> {
        self.primary.stats().await
    }

    async fn flush(&self) -> Result<(), TranscriptError> {
        self.s3.flush().await
    }

    async fn shutdown(&self, deadline: tokio::time::Instant) -> Result<(), TranscriptError> {
        self.drain_and_flush(deadline).await
    }

    fn s3_metrics(&self) -> S3MetricsSnapshot {
        self.s3.s3_metrics()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(idx: usize) -> PayloadManifest {
        PayloadManifest {
            sha256: format!("{idx:064x}"),
            raw_bytes: 10,
            stored_bytes: 10,
            content_type: Some("application/json".to_string()),
            chunks: Vec::new(),
        }
    }

    #[test]
    fn recent_index_manifest_order_stays_bounded_after_many_cycles() {
        let mut idx = RecentIndex::new(100, 1024 * 1024);
        for i in 0..6_000usize {
            let m = sample_manifest(i);
            let sha = m.sha256.clone();
            idx.insert_manifest(m);
            idx.release_manifest_ref(&sha);
        }
        assert!(idx.manifests.is_empty());
        assert!(idx.manifest_order.is_empty());
    }
}
