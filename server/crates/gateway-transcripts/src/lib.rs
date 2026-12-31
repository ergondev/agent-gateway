#![forbid(unsafe_code)]

//! Forever raw + unified normalised transcript storage for `agent-gateway`.
//!
//! Design goals:
//! - **Full fidelity:** Every gateway turn (HTTP proxy, voice/speech, runner CLI, or dual-track
//!   legacy import) stores both the exact raw provider request/response payloads and a unified
//!   normalised transcript record.
//! - **Forever retention:** No destructive pruning or TTL deletes transcript rows or blobs.
//! - **Space efficiency:** Raw payloads are split with deterministic content-defined chunking
//!   (Gear-hash FastCDC), compressed with gzip (or stored uncompressed when already compressed),
//!   and deduplicated globally by SHA-256. System prompts and tool schemas are also content-addressed
//!   so repeated agent context prefixes are stored once.
//! - **Dual-track cutover:** Every record carries `(source_gateway, source_record_id)` with a
//!   unique constraint so side-by-side operation with legacy `ergon-gateway` captures every turn
//!   idempotently with zero blind spots or double-counting.

pub mod codec;
pub mod model;
pub mod normalize;
pub mod postgres;
pub mod recorder;
pub mod redact;
pub mod s3;
pub mod s3_store;
pub mod store;

pub use codec::{
    chunk_and_compress, decompress_chunk, reconstruct_payload, sha256_hex, ChunkBlob,
    CompressionCodec, EncodedPayload,
};
pub use model::{
    decode_cursor, encode_cursor, new_transcript_id, sanitize_json_value, sanitize_pg_text,
    ExternalTranscriptIngest, IngestOutcome, NormalisedContentPart, NormalisedMessage,
    NormalisedOutput, NormalisedRole, NormalisedTranscript, PayloadDescriptor, RawPayloadDirection,
    SourceGatewayStats, StorageTier, TranscriptError, TranscriptExportItem, TranscriptFilter,
    TranscriptModality, TranscriptPage, TranscriptRecord, TranscriptStorageStats,
    TranscriptSummary, TranscriptUsage, DEFAULT_SOURCE_GATEWAY, NORMALISED_SCHEMA_VERSION,
};
pub use normalize::{normalize_turn, NormaliseOutput, TranscriptDialect};
pub use postgres::{PostgresTranscriptStore, TRANSCRIPT_SCHEMA_SQL};
pub use recorder::{
    validate_external_ingest, RawCapture, TranscriptRecorder, TranscriptRecorderConfig,
    TranscriptRecorderMetrics,
};
pub use redact::{redact_header_map, redact_headers_btree, redact_path_query};
pub use s3::{
    normalize_prefix, sanitize_partition_value, PutIfNoneMatchOutcome, S3Client, S3Config,
};
pub use s3_store::{
    encode_transcript_parquet, encode_usage_parquet, transcript_parquet_schema,
    usage_parquet_schema, ChunkRef, DualTranscriptStore, ParquetBufferConfig, PayloadManifest,
    S3TranscriptStore, TranscriptParquetRow, TranscriptStoreMode, UsageParquetRecord,
};
pub use store::{InMemoryTranscriptStore, S3MetricsSnapshot, TranscriptStore};
