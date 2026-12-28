use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use utoipa::ToSchema;

/// Default `source_gateway` tag for records captured natively by `agent-gateway`.
pub const DEFAULT_SOURCE_GATEWAY: &str = "agent-gateway";

/// Current schema version of [`NormalisedTranscript`].
pub const NORMALISED_SCHEMA_VERSION: i32 = 1;

#[derive(Debug, Error)]
pub enum TranscriptError {
    #[error("transcript store error: {0}")]
    Store(String),

    #[error("transcript not found: {0}")]
    NotFound(String),

    #[error("invalid transcript input: {0}")]
    InvalidInput(String),

    #[error("transcript integrity error: {0}")]
    Integrity(String),

    #[error("transcript conflict: {0}")]
    Conflict(String),

    #[error("payload is archived in cold storage ({archive_ref}) and not locally readable")]
    ColdArchived { archive_ref: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptModality {
    Text,
    Tts,
    Stt,
    Realtime,
    VoiceDesign,
    Runner,
}

impl TranscriptModality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Tts => "tts",
            Self::Stt => "stt",
            Self::Realtime => "realtime",
            Self::VoiceDesign => "voice_design",
            Self::Runner => "runner",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, TranscriptError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "tts" => Ok(Self::Tts),
            "stt" => Ok(Self::Stt),
            "realtime" => Ok(Self::Realtime),
            "voice_design" => Ok(Self::VoiceDesign),
            "runner" => Ok(Self::Runner),
            other => Err(TranscriptError::InvalidInput(format!(
                "unknown transcript modality '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StorageTier {
    HotPg,
    ColdArchive,
}

impl StorageTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HotPg => "hot_pg",
            Self::ColdArchive => "cold_archive",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, TranscriptError> {
        match raw {
            "hot_pg" => Ok(Self::HotPg),
            "cold_archive" => Ok(Self::ColdArchive),
            other => Err(TranscriptError::Integrity(format!(
                "unknown storage tier '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RawPayloadDirection {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TranscriptUsage {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub tts_characters: i64,
    pub audio_input_ms: i64,
    pub audio_output_ms: i64,
    pub cost_usd_micros: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NormalisedRole {
    System,
    Developer,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NormalisedContentPart {
    Text {
        text: String,
    },
    Thinking {
        text: String,
    },
    ToolCall {
        id: Option<String>,
        name: String,
        arguments: Value,
    },
    ToolResult {
        tool_call_id: Option<String>,
        name: Option<String>,
        content: Value,
        is_error: bool,
    },
    Audio {
        media_type: Option<String>,
        transcript: Option<String>,
        bytes: Option<u64>,
        duration_ms: Option<u64>,
    },
    Image {
        media_type: Option<String>,
        detail: Option<String>,
        bytes: Option<u64>,
    },
    File {
        name: Option<String>,
        media_type: Option<String>,
        bytes: Option<u64>,
    },
    Other {
        kind: String,
        data: Value,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct NormalisedMessage {
    pub role: NormalisedRole,
    pub parts: Vec<NormalisedContentPart>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct NormalisedOutput {
    pub parts: Vec<NormalisedContentPart>,
    pub finish_reason: Option<String>,
    pub error: Option<String>,
}

/// Provider-agnostic unified transcript representation stored alongside exact raw payloads.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct NormalisedTranscript {
    pub schema_version: i32,
    pub dialect: String,
    /// Full system prompt text (also content-addressed in `system_prompt_sha256` for grouping/dedup).
    pub system_prompt: Option<String>,
    /// Tool names declared on the request (full tool schemas are content-addressed in `tools_sha256`).
    pub tool_names: Vec<String>,
    /// Normalised input conversation / request messages.
    pub messages: Vec<NormalisedMessage>,
    /// Normalised model/voice/runner output.
    pub output: NormalisedOutput,
    /// Provider-neutral metadata (temperature, max_tokens, voice name, audio format, etc.).
    pub metadata: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PayloadDescriptor {
    pub sha256: String,
    pub raw_bytes: i64,
    pub content_type: Option<String>,
}

/// Complete stored transcript record returned by `GET /v1/admin/transcripts/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TranscriptRecord {
    pub id: String,
    pub source_gateway: String,
    pub source_record_id: String,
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
    pub api_dialect: String,

    pub http_method: Option<String>,
    pub request_path: Option<String>,
    pub status_code: Option<i32>,
    pub latency_ms: Option<i64>,
    pub streaming: bool,
    pub finish_reason: Option<String>,

    pub usage: TranscriptUsage,

    pub raw_request_headers: BTreeMap<String, Vec<String>>,
    pub raw_response_headers: BTreeMap<String, Vec<String>>,
    pub raw_request: Option<PayloadDescriptor>,
    pub raw_response: Option<PayloadDescriptor>,

    pub system_prompt_sha256: Option<String>,
    pub tools_sha256: Option<String>,
    pub normalised: NormalisedTranscript,

    pub redaction_applied: bool,
    pub storage_tier: StorageTier,
    pub archive_ref: Option<String>,
}

/// Lightweight list row returned by `GET /v1/admin/transcripts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TranscriptSummary {
    pub id: String,
    pub source_gateway: String,
    pub source_record_id: String,
    pub recorded_at: DateTime<Utc>,
    pub app_id: String,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub model: String,
    pub modality: TranscriptModality,
    pub track: String,
    pub api_dialect: String,
    pub status_code: Option<i32>,
    pub latency_ms: Option<i64>,
    pub streaming: bool,
    pub finish_reason: Option<String>,
    pub usage: TranscriptUsage,
    pub raw_request_bytes: i64,
    pub raw_response_bytes: i64,
    pub storage_tier: StorageTier,
}

impl From<&TranscriptRecord> for TranscriptSummary {
    fn from(r: &TranscriptRecord) -> Self {
        Self {
            id: r.id.clone(),
            source_gateway: r.source_gateway.clone(),
            source_record_id: r.source_record_id.clone(),
            recorded_at: r.recorded_at,
            app_id: r.app_id.clone(),
            project: r.project.clone(),
            issue_id: r.issue_id.clone(),
            agent_id: r.agent_id.clone(),
            session_id: r.session_id.clone(),
            provider: r.provider.clone(),
            model: r.model.clone(),
            modality: r.modality,
            track: r.track.clone(),
            api_dialect: r.api_dialect.clone(),
            status_code: r.status_code,
            latency_ms: r.latency_ms,
            streaming: r.streaming,
            finish_reason: r.finish_reason.clone(),
            usage: r.usage,
            raw_request_bytes: r.raw_request.as_ref().map_or(0, |p| p.raw_bytes),
            raw_response_bytes: r.raw_response.as_ref().map_or(0, |p| p.raw_bytes),
            storage_tier: r.storage_tier,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptFilter {
    pub app_id: Option<String>,
    pub session_id: Option<String>,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub modality: Option<TranscriptModality>,
    pub source_gateway: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    /// Keyset cursor `(recorded_at, id)` for stable pagination/export without OFFSET drift.
    pub cursor_before_at: Option<DateTime<Utc>>,
    pub cursor_before_id: Option<String>,
    /// When true, skips the `COUNT(*)` query (used by streaming export for O(1) page cost).
    #[serde(default)]
    pub skip_count: bool,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TranscriptPage {
    pub items: Vec<TranscriptSummary>,
    pub total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SourceGatewayStats {
    pub source_gateway: String,
    pub record_count: u64,
    pub raw_request_bytes: u64,
    pub raw_response_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TranscriptStorageStats {
    pub total_records: u64,
    pub unique_payloads: u64,
    pub unique_blobs: u64,
    pub logical_raw_bytes: u64,
    pub unique_uncompressed_bytes: u64,
    pub stored_compressed_bytes: u64,
    pub deduplication_ratio: f64,
    pub hot_blob_count: u64,
    pub cold_blob_count: u64,
    pub by_source_gateway: Vec<SourceGatewayStats>,
}

/// Request body for `POST /v1/admin/transcripts/ingest` used during dual-track cutover with
/// legacy `ergon-gateway` (or external transcript shippers).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ExternalTranscriptIngest {
    #[serde(default)]
    pub source_gateway: String,
    pub source_record_id: String,
    #[serde(default)]
    pub usage_ledger_v2_id: Option<i64>,
    pub recorded_at: DateTime<Utc>,
    #[serde(default)]
    pub completed_at: Option<DateTime<Utc>>,

    pub app_id: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub issue_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub provider: String,
    #[serde(default)]
    pub account_id: Option<String>,
    pub model: String,
    #[serde(default)]
    pub requested_model: Option<String>,
    pub modality: TranscriptModality,
    #[serde(default = "default_legacy_track")]
    pub track: String,
    #[serde(default = "default_unknown_dialect")]
    pub api_dialect: String,

    #[serde(default)]
    pub http_method: Option<String>,
    #[serde(default)]
    pub request_path: Option<String>,
    #[serde(default)]
    pub status_code: Option<i32>,
    #[serde(default)]
    pub latency_ms: Option<i64>,
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub finish_reason: Option<String>,

    #[serde(default)]
    pub usage: TranscriptUsage,

    #[serde(default)]
    pub raw_request_headers: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub raw_response_headers: BTreeMap<String, Vec<String>>,
    /// Base64-encoded exact raw request payload bytes.
    #[serde(default)]
    pub raw_request_base64: Option<String>,
    #[serde(default)]
    pub raw_request_content_type: Option<String>,
    /// Base64-encoded exact raw response payload bytes.
    #[serde(default)]
    pub raw_response_base64: Option<String>,
    #[serde(default)]
    pub raw_response_content_type: Option<String>,
    /// Optional pre-normalised record. When omitted, the gateway normalises from the raw payloads.
    #[serde(default)]
    pub normalised: Option<NormalisedTranscript>,
}

fn default_legacy_track() -> String {
    "legacy_import".to_string()
}

fn default_unknown_dialect() -> String {
    "unknown".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IngestOutcome {
    pub id: String,
    pub inserted: bool,
}

/// Export item emitted by `GET /v1/admin/transcripts/export` (NDJSON lines).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TranscriptExportItem {
    pub record: TranscriptRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_request_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_response_base64: Option<String>,
}

/// Generates a random 128-bit hex transcript ID (`tr_<32 hex chars>`).
pub fn new_transcript_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG unavailable");
    format!("tr_{}", hex::encode(bytes))
}

/// Replaces NUL bytes (`\0`) with U+FFFD so PostgreSQL `TEXT` and `JSONB` columns never reject
/// a transcript record while raw payload bytes remain byte-exact.
pub fn sanitize_pg_text(input: &str) -> String {
    if input.contains('\0') {
        input.replace('\0', "\u{FFFD}")
    } else {
        input.to_string()
    }
}

/// Recursively strips NUL bytes from a `serde_json::Value` tree before JSONB persistence.
pub fn sanitize_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            if s.contains('\0') {
                *s = s.replace('\0', "\u{FFFD}");
            }
        }
        Value::Array(arr) => {
            for item in arr {
                sanitize_json_value(item);
            }
        }
        Value::Object(map) => {
            let needs_key_fix = map.keys().any(|k| k.contains('\0'));
            if needs_key_fix {
                let old = std::mem::take(map);
                for (k, mut v) in old {
                    sanitize_json_value(&mut v);
                    map.insert(sanitize_pg_text(&k), v);
                }
            } else {
                for v in map.values_mut() {
                    sanitize_json_value(v);
                }
            }
        }
        _ => {}
    }
}

/// Encodes a keyset pagination cursor `(recorded_at, id)` using UTC `Z` format (no `+` char).
pub fn encode_cursor(recorded_at: DateTime<Utc>, id: &str) -> String {
    format!(
        "{}|{id}",
        recorded_at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    )
}

/// Decodes a keyset pagination cursor produced by [`encode_cursor`].
pub fn decode_cursor(cursor: &str) -> Result<(DateTime<Utc>, String), TranscriptError> {
    let Some((ts, id)) = cursor.split_once('|') else {
        return Err(TranscriptError::InvalidInput(
            "invalid cursor format; expected '<rfc3339>|<id>'".to_string(),
        ));
    };
    if id.is_empty() || id.len() > 256 {
        return Err(TranscriptError::InvalidInput(
            "invalid cursor id".to_string(),
        ));
    }
    let dt = DateTime::parse_from_rfc3339(ts)
        .map_err(|_| TranscriptError::InvalidInput("invalid cursor timestamp".to_string()))?
        .with_timezone(&Utc);
    Ok((dt, id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_cursor_uses_z_suffix_without_plus_and_round_trips() {
        let ts = DateTime::parse_from_rfc3339("2026-12-28T10:11:12.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        let cursor = encode_cursor(ts, "tr_0123456789abcdef");
        assert!(
            !cursor.contains('+'),
            "cursor must not contain '+' for query string safety: {cursor}"
        );
        assert!(cursor.contains("Z|tr_0123456789abcdef"));
        let (decoded_ts, decoded_id) = decode_cursor(&cursor).expect("decode cursor");
        assert_eq!(decoded_ts, ts);
        assert_eq!(decoded_id, "tr_0123456789abcdef");
    }
}
