//! Direct-to-S3 buffered Hive-partitioned Parquet writer and content-addressed FastCDC chunk store.
//!
//! Writes:
//! - Content-addressed chunks: `<prefix>/chunks/<sha256[0..2]>/<sha256>.gz`
//! - Payload manifests: `<prefix>/manifests/<sha256[0..2]>/<sha256>.json`
//! - Transcript Parquet parts: `<prefix>/transcripts/dt=YYYY-MM-DD/app=<app>/part-<epoch_ms>-<hex>.parquet`
//! - Usage ledger Parquet parts: `<prefix>/usage/dt=YYYY-MM-DD/app=<app>/part-<epoch_ms>-<hex>.parquet`

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
use tokio::sync::Mutex as AsyncMutex;
use tracing::{error, warn};

use crate::codec::{reconstruct_payload, CompressionCodec, EncodedPayload};
use crate::model::{
    encode_cursor, IngestOutcome, RawPayloadDirection, SourceGatewayStats, StorageTier,
    TranscriptError, TranscriptFilter, TranscriptPage, TranscriptRecord, TranscriptStorageStats,
    TranscriptSummary,
};
use crate::s3::{sanitize_partition_value, S3Client};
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

/// Buffering, deduplication cache, and spill configuration for [`S3TranscriptStore`].
#[derive(Debug, Clone)]
pub struct ParquetBufferConfig {
    pub max_buffer_rows: usize,
    pub max_buffer_bytes: usize,
    pub flush_interval: Duration,
    pub chunk_cache_capacity: usize,
    pub recent_records_capacity: usize,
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
        Ok(cfg)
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
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl ChunkHashCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, hash: &str) -> bool {
        self.set.contains(hash)
    }

    fn insert(&mut self, hash: String) {
        if self.set.contains(&hash) {
            return;
        }
        if self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.set.insert(hash.clone());
        self.order.push_back(hash);
    }
}

struct RecentIndex {
    capacity: usize,
    order: VecDeque<String>,
    records: HashMap<String, TranscriptRecord>,
    by_source_key: HashMap<(String, String), String>,
    manifests: HashMap<String, PayloadManifest>,
    logical_raw_bytes: u64,
    total_inserted: u64,
    stored_chunk_bytes: u64,
}

impl RecentIndex {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            records: HashMap::new(),
            by_source_key: HashMap::new(),
            manifests: HashMap::new(),
            logical_raw_bytes: 0,
            total_inserted: 0,
            stored_chunk_bytes: 0,
        }
    }

    fn insert(
        &mut self,
        record: TranscriptRecord,
        req_manifest: Option<PayloadManifest>,
        resp_manifest: Option<PayloadManifest>,
    ) {
        let id = record.id.clone();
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
            self.manifests.entry(m.sha256.clone()).or_insert(m);
        }
        if let Some(m) = resp_manifest {
            self.manifests.entry(m.sha256.clone()).or_insert(m);
        }
        let source_key = (
            record.source_gateway.clone(),
            record.source_record_id.clone(),
        );
        self.by_source_key.insert(source_key, id.clone());
        self.records.insert(id.clone(), record);
        self.order.push_back(id);

        while self.order.len() > self.capacity {
            if let Some(old_id) = self.order.pop_front() {
                if let Some(old) = self.records.remove(&old_id) {
                    let old_key = (old.source_gateway, old.source_record_id);
                    if self.by_source_key.get(&old_key).map(String::as_str) == Some(old_id.as_str())
                    {
                        self.by_source_key.remove(&old_key);
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct Buffers {
    transcripts: Vec<TranscriptParquetRow>,
    transcript_bytes: usize,
    usage: Vec<UsageParquetRecord>,
    usage_bytes: usize,
}

#[derive(Default)]
struct S3Counters {
    parquet_flushes_total: AtomicU64,
    parquet_flush_errors_total: AtomicU64,
    chunks_uploaded_total: AtomicU64,
    chunks_deduped_total: AtomicU64,
}

/// Direct-to-S3 buffered Parquet + content-addressed FastCDC chunk transcript store.
pub struct S3TranscriptStore {
    client: S3Client,
    config: ParquetBufferConfig,
    chunk_cache: Mutex<ChunkHashCache>,
    buffers: Mutex<Buffers>,
    flush_lock: AsyncMutex<()>,
    recent: RwLock<RecentIndex>,
    counters: S3Counters,
}

impl S3TranscriptStore {
    pub fn new(client: S3Client, config: ParquetBufferConfig) -> Self {
        let chunk_cache = ChunkHashCache::new(config.chunk_cache_capacity);
        let recent = RecentIndex::new(config.recent_records_capacity);
        Self {
            client,
            config,
            chunk_cache: Mutex::new(chunk_cache),
            buffers: Mutex::new(Buffers::default()),
            flush_lock: AsyncMutex::new(()),
            recent: RwLock::new(recent),
            counters: S3Counters::default(),
        }
    }

    pub fn client(&self) -> &S3Client {
        &self.client
    }

    pub fn config(&self) -> &ParquetBufferConfig {
        &self.config
    }

    /// Uploads deduplicated FastCDC chunks and the JSON reconstruction manifest for `payload`.
    async fn upload_payload(
        &self,
        payload: &EncodedPayload,
    ) -> Result<PayloadManifest, TranscriptError> {
        let mut uploaded_bytes = 0u64;
        for chunk in &payload.chunks {
            let cached = {
                let cache = self
                    .chunk_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.contains(&chunk.sha256)
            };
            if cached {
                self.counters
                    .chunks_deduped_total
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let key = self.client.config().chunk_key(&chunk.sha256);
            if self.client.config().head_check_enabled && self.client.head_object(&key).await? {
                let mut cache = self
                    .chunk_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.insert(chunk.sha256.clone());
                self.counters
                    .chunks_deduped_total
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let ct = match chunk.codec {
                CompressionCodec::Gzip => "application/gzip",
                CompressionCodec::None => "application/octet-stream",
            };
            self.client
                .put_object(
                    &key,
                    chunk.payload.clone(),
                    ct,
                    &[("x-amz-meta-codec", chunk.codec.as_str())],
                )
                .await?;
            uploaded_bytes = uploaded_bytes.saturating_add(chunk.compressed_bytes as u64);
            let mut cache = self
                .chunk_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(chunk.sha256.clone());
            self.counters
                .chunks_uploaded_total
                .fetch_add(1, Ordering::Relaxed);
        }

        if uploaded_bytes > 0 {
            let mut recent = self
                .recent
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            recent.stored_chunk_bytes = recent.stored_chunk_bytes.saturating_add(uploaded_bytes);
        }

        let manifest = PayloadManifest::from_encoded(payload);
        let manifest_key = self.client.config().manifest_key(&payload.sha256);
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|e| TranscriptError::Store(format!("serialize payload manifest: {e}")))?;
        self.client
            .put_object(&manifest_key, manifest_bytes, "application/json", &[])
            .await?;
        Ok(manifest)
    }

    /// Buffers a settled usage ledger row and flushes if row/byte thresholds are reached.
    pub async fn record_usage(&self, row: UsageParquetRecord) -> Result<(), TranscriptError> {
        let should_flush = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.usage_bytes = buf.usage_bytes.saturating_add(row.estimate_bytes());
            buf.usage.push(row);
            buf.usage.len() >= self.config.max_buffer_rows
                || buf.usage_bytes >= self.config.max_buffer_bytes
        };
        if should_flush {
            self.flush_usage().await?;
        }
        Ok(())
    }

    /// Flushes all buffered transcript rows into Hive-partitioned Parquet objects in S3.
    pub async fn flush_transcripts(&self) -> Result<(), TranscriptError> {
        let _guard = self.flush_lock.lock().await;
        let rows = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if buf.transcripts.is_empty() {
                return Ok(());
            }
            buf.transcript_bytes = 0;
            std::mem::take(&mut buf.transcripts)
        };

        let mut partitions: BTreeMap<(String, String), Vec<TranscriptParquetRow>> = BTreeMap::new();
        for row in rows {
            let dt = row.record.recorded_at.format("%Y-%m-%d").to_string();
            let app = sanitize_partition_value(&row.record.app_id);
            partitions.entry((dt, app)).or_default().push(row);
        }

        let mut first_err: Option<TranscriptError> = None;
        for ((dt, app), group) in partitions {
            let bytes = match tokio::task::spawn_blocking(move || encode_transcript_parquet(&group))
                .await
            {
                Ok(Ok(b)) => b,
                Ok(Err(e)) => {
                    self.counters
                        .parquet_flush_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    first_err.get_or_insert(e);
                    continue;
                }
                Err(e) => {
                    self.counters
                        .parquet_flush_errors_total
                        .fetch_add(1, Ordering::Relaxed);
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
                .transcript_parquet_key(&dt, &app, &part_name);
            if let Err(err) = self
                .client
                .put_object(&key, bytes.clone(), "application/vnd.apache.parquet", &[])
                .await
            {
                self.counters
                    .parquet_flush_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                self.spill_parquet("transcripts", &dt, &app, &part_name, &bytes);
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

    /// Flushes all buffered usage ledger rows into Hive-partitioned Parquet objects in S3.
    pub async fn flush_usage(&self) -> Result<(), TranscriptError> {
        let _guard = self.flush_lock.lock().await;
        let rows = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if buf.usage.is_empty() {
                return Ok(());
            }
            buf.usage_bytes = 0;
            std::mem::take(&mut buf.usage)
        };

        let mut partitions: BTreeMap<(String, String), Vec<UsageParquetRecord>> = BTreeMap::new();
        for row in rows {
            let dt = row.recorded_at.format("%Y-%m-%d").to_string();
            let app = sanitize_partition_value(&row.app_id);
            partitions.entry((dt, app)).or_default().push(row);
        }

        let mut first_err: Option<TranscriptError> = None;
        for ((dt, app), group) in partitions {
            let bytes =
                match tokio::task::spawn_blocking(move || encode_usage_parquet(&group)).await {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        self.counters
                            .parquet_flush_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        first_err.get_or_insert(e);
                        continue;
                    }
                    Err(e) => {
                        self.counters
                            .parquet_flush_errors_total
                            .fetch_add(1, Ordering::Relaxed);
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
                .usage_parquet_key(&dt, &app, &part_name);
            if let Err(err) = self
                .client
                .put_object(&key, bytes.clone(), "application/vnd.apache.parquet", &[])
                .await
            {
                self.counters
                    .parquet_flush_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                self.spill_parquet("usage", &dt, &app, &part_name, &bytes);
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

    fn spill_parquet(&self, kind: &str, dt: &str, app: &str, part_name: &str, bytes: &[u8]) {
        let Some(ref dir) = self.config.spool_dir else {
            return;
        };
        let target_dir = dir
            .join("parquet")
            .join(kind)
            .join(format!("dt={dt}"))
            .join(format!("app={app}"));
        if let Err(err) = write_spill_file(&target_dir, part_name, bytes) {
            error!(%err, kind, dt, app, "failed to spill Parquet batch to local spool directory");
        } else {
            warn!(
                kind,
                dt,
                app,
                part_name,
                "spilled Parquet batch to local spool directory after S3 failure"
            );
        }
    }

    /// Spawns a periodic background task that flushes buffered Parquet rows every `flush_interval`
    /// until `cancel` is triggered, then performs a final flush.
    pub fn spawn_flush_loop(
        self: &Arc<Self>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(self);
        let interval_dur = store.config.flush_interval;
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
            if let Err(err) = store.flush().await {
                warn!(%err, "final S3 Parquet flush on cancellation failed");
            }
        })
    }
}

fn write_spill_file(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(name);
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_data()
}

fn new_part_filename() -> String {
    let epoch_ms = Utc::now().timestamp_millis();
    let mut rand = [0u8; 16];
    getrandom::getrandom(&mut rand).expect("OS CSPRNG unavailable");
    format!("part-{epoch_ms}-{}.parquet", hex::encode(rand))
}

#[async_trait]
impl TranscriptStore for S3TranscriptStore {
    async fn insert(&self, item: StorableTranscript) -> Result<IngestOutcome, TranscriptError> {
        // Idempotency check against bounded recent index.
        let source_key = (
            item.record.source_gateway.clone(),
            item.record.source_record_id.clone(),
        );
        {
            let recent = self
                .recent
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing_id) = recent.by_source_key.get(&source_key) {
                return Ok(IngestOutcome {
                    id: existing_id.clone(),
                    inserted: false,
                });
            }
        }

        let req_manifest = if let Some(ref p) = item.raw_request {
            Some(self.upload_payload(p).await?)
        } else {
            None
        };
        let resp_manifest = if let Some(ref p) = item.raw_response {
            Some(self.upload_payload(p).await?)
        } else {
            None
        };
        if let Some(ref p) = item.system_prompt_payload {
            let _ = self.upload_payload(p).await?;
        }
        if let Some(ref p) = item.tools_payload {
            let _ = self.upload_payload(p).await?;
        }

        let mut record = item.record;
        record.storage_tier = StorageTier::ColdArchive;
        record.archive_ref = Some(format!(
            "s3://{}/{}",
            self.client.config().bucket,
            self.client.config().prefix
        ));
        let id = record.id.clone();

        let row = TranscriptParquetRow::from_item(
            record.clone(),
            req_manifest.as_ref(),
            resp_manifest.as_ref(),
        )?;
        let should_flush = {
            let mut buf = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.transcript_bytes = buf.transcript_bytes.saturating_add(row.estimate_bytes());
            buf.transcripts.push(row);
            buf.transcripts.len() >= self.config.max_buffer_rows
                || buf.transcript_bytes >= self.config.max_buffer_bytes
        };

        {
            let mut recent = self
                .recent
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            recent.insert(record, req_manifest, resp_manifest);
        }

        if should_flush {
            self.flush_transcripts().await?;
        }

        Ok(IngestOutcome { id, inserted: true })
    }

    async fn list(&self, filter: &TranscriptFilter) -> Result<TranscriptPage, TranscriptError> {
        let recent = self
            .recent
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut matched: Vec<&TranscriptRecord> = recent
            .records
            .values()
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
            .map(TranscriptSummary::from)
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
        let recent = self
            .recent
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(recent.records.get(id).cloned())
    }

    async fn get_raw_payload(
        &self,
        id: &str,
        direction: RawPayloadDirection,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, TranscriptError> {
        let (desc, cached_manifest) = {
            let recent = self
                .recent
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = recent.records.get(id) else {
                return Err(TranscriptError::NotFound(id.to_string()));
            };
            let desc = match direction {
                RawPayloadDirection::Request => rec.raw_request.clone(),
                RawPayloadDirection::Response => rec.raw_response.clone(),
            };
            let Some(desc) = desc else {
                return Ok(None);
            };
            let manifest = recent.manifests.get(&desc.sha256).cloned();
            (desc, manifest)
        };

        let manifest = match cached_manifest {
            Some(m) => m,
            None => {
                let key = self.client.config().manifest_key(&desc.sha256);
                let bytes = self.client.get_object(&key).await?.ok_or_else(|| {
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
            let codec = CompressionCodec::parse(&cref.codec)?;
            let key = self.client.config().chunk_key(&cref.sha256);
            let data = self.client.get_object(&key).await?.ok_or_else(|| {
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
            .recent
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut by_source: BTreeMap<String, SourceGatewayStats> = BTreeMap::new();
        for rec in recent.records.values() {
            let req_b = rec
                .raw_request
                .as_ref()
                .map_or(0, |p| p.raw_bytes.max(0) as u64);
            let resp_b = rec
                .raw_response
                .as_ref()
                .map_or(0, |p| p.raw_bytes.max(0) as u64);
            let entry = by_source
                .entry(rec.source_gateway.clone())
                .or_insert_with(|| SourceGatewayStats {
                    source_gateway: rec.source_gateway.clone(),
                    ..SourceGatewayStats::default()
                });
            entry.record_count += 1;
            entry.raw_request_bytes = entry.raw_request_bytes.saturating_add(req_b);
            entry.raw_response_bytes = entry.raw_response_bytes.saturating_add(resp_b);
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
            unique_blobs: self.counters.chunks_uploaded_total.load(Ordering::Relaxed),
            logical_raw_bytes: logical,
            unique_uncompressed_bytes: logical,
            stored_compressed_bytes: stored,
            deduplication_ratio: ratio,
            hot_blob_count: 0,
            cold_blob_count: self.counters.chunks_uploaded_total.load(Ordering::Relaxed),
            by_source_gateway: by_source.into_values().collect(),
        })
    }

    async fn flush(&self) -> Result<(), TranscriptError> {
        let t_res = self.flush_transcripts().await;
        let u_res = self.flush_usage().await;
        t_res.and(u_res)
    }

    fn s3_metrics(&self) -> S3MetricsSnapshot {
        S3MetricsSnapshot {
            parquet_flushes_total: self.counters.parquet_flushes_total.load(Ordering::Relaxed),
            parquet_flush_errors_total: self
                .counters
                .parquet_flush_errors_total
                .load(Ordering::Relaxed),
            chunks_uploaded_total: self.counters.chunks_uploaded_total.load(Ordering::Relaxed),
            chunks_deduped_total: self.counters.chunks_deduped_total.load(Ordering::Relaxed),
        }
    }
}

/// Dual-write store for zero-downtime cutover: persists to both Postgres and S3 while reading from
/// Postgres.
pub struct DualTranscriptStore {
    primary: Arc<dyn TranscriptStore>,
    s3: Arc<S3TranscriptStore>,
}

impl DualTranscriptStore {
    pub fn new(primary: Arc<dyn TranscriptStore>, s3: Arc<S3TranscriptStore>) -> Self {
        Self { primary, s3 }
    }
}

#[async_trait]
impl TranscriptStore for DualTranscriptStore {
    async fn insert(&self, item: StorableTranscript) -> Result<IngestOutcome, TranscriptError> {
        let out = self.primary.insert(item.clone()).await?;
        if let Err(err) = self.s3.insert(item).await {
            warn!(%err, "dual-write to S3 Parquet store failed (primary Postgres write succeeded)");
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

    fn s3_metrics(&self) -> S3MetricsSnapshot {
        self.s3.s3_metrics()
    }
}
