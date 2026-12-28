use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Row, Transaction};

use crate::codec::{reconstruct_payload, CompressionCodec, EncodedPayload};
use crate::model::{
    IngestOutcome, NormalisedTranscript, PayloadDescriptor, RawPayloadDirection,
    SourceGatewayStats, StorageTier, TranscriptError, TranscriptFilter, TranscriptModality,
    TranscriptPage, TranscriptRecord, TranscriptStorageStats, TranscriptSummary, TranscriptUsage,
};
use crate::store::{StorableTranscript, TranscriptStore};

/// Idempotent SQL migration creating `transcript_blobs`, `transcript_payloads`, and
/// `transcript_records`.
pub const TRANSCRIPT_SCHEMA_SQL: &str =
    include_str!("../../../migrations/0006_transcript_storage.sql");

/// Shared migration advisory lock matching `gateway-store`, `gateway-pools`, `gateway-runner`,
/// and `gateway-metering`.
const MIGRATION_LOCK_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtext('agent-gateway:migrations'))";

pub struct PostgresTranscriptStore {
    pool: Pool,
}

impl PostgresTranscriptStore {
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool }
    }

    pub async fn run_migrations(&self) -> Result<(), TranscriptError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| TranscriptError::Store(format!("postgres pool error: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| TranscriptError::Store(format!("begin migration tx failed: {e}")))?;
        tx.batch_execute(MIGRATION_LOCK_SQL)
            .await
            .map_err(|e| TranscriptError::Store(format!("migration lock failed: {e}")))?;
        tx.batch_execute(TRANSCRIPT_SCHEMA_SQL).await.map_err(|e| {
            TranscriptError::Store(format!("transcript migration 0006 failed: {e}"))
        })?;
        tx.commit()
            .await
            .map_err(|e| TranscriptError::Store(format!("commit migration tx failed: {e}")))?;
        Ok(())
    }

    async fn upsert_payload(
        tx: &Transaction<'_>,
        payload: &EncodedPayload,
    ) -> Result<(), TranscriptError> {
        for chunk in &payload.chunks {
            tx.execute(
                "INSERT INTO transcript_blobs \
                 (sha256, codec, raw_bytes, compressed_bytes, payload, storage_tier) \
                 VALUES ($1, $2, $3, $4, $5, 'hot_pg') \
                 ON CONFLICT (sha256) DO NOTHING",
                &[
                    &chunk.sha256,
                    &chunk.codec.as_str(),
                    &(chunk.raw_bytes as i64),
                    &(chunk.compressed_bytes as i64),
                    &chunk.payload,
                ],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("insert transcript_blobs failed: {e}")))?;
        }
        tx.execute(
            "INSERT INTO transcript_payloads \
             (sha256, raw_bytes, stored_bytes, chunk_hashes, content_type) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                &payload.sha256,
                &(payload.raw_bytes as i64),
                &(payload.stored_bytes as i64),
                &payload.chunk_hashes,
                &payload.content_type,
            ],
        )
        .await
        .map_err(|e| TranscriptError::Store(format!("insert transcript_payloads failed: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl TranscriptStore for PostgresTranscriptStore {
    async fn insert(&self, item: StorableTranscript) -> Result<IngestOutcome, TranscriptError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| TranscriptError::Store(format!("postgres pool error: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| TranscriptError::Store(format!("begin tx failed: {e}")))?;

        if let Some(ref p) = item.raw_request {
            Self::upsert_payload(&tx, p).await?;
        }
        if let Some(ref p) = item.raw_response {
            Self::upsert_payload(&tx, p).await?;
        }
        if let Some(ref p) = item.system_prompt_payload {
            Self::upsert_payload(&tx, p).await?;
        }
        if let Some(ref p) = item.tools_payload {
            Self::upsert_payload(&tx, p).await?;
        }

        let r = &item.record;
        let raw_req_headers_json = serde_json::to_string(&r.raw_request_headers)
            .map_err(|e| TranscriptError::Store(format!("serialize req headers failed: {e}")))?;
        let raw_resp_headers_json = serde_json::to_string(&r.raw_response_headers)
            .map_err(|e| TranscriptError::Store(format!("serialize resp headers failed: {e}")))?;
        let normalised_json = serde_json::to_string(&r.normalised)
            .map_err(|e| TranscriptError::Store(format!("serialize normalised failed: {e}")))?;

        let raw_req_sha = r.raw_request.as_ref().map(|p| p.sha256.as_str());
        let raw_req_bytes = r.raw_request.as_ref().map_or(0, |p| p.raw_bytes);
        let raw_req_ct = r
            .raw_request
            .as_ref()
            .and_then(|p| p.content_type.as_deref());
        let raw_resp_sha = r.raw_response.as_ref().map(|p| p.sha256.as_str());
        let raw_resp_bytes = r.raw_response.as_ref().map_or(0, |p| p.raw_bytes);
        let raw_resp_ct = r
            .raw_response
            .as_ref()
            .and_then(|p| p.content_type.as_deref());

        let inserted_row = tx
            .query_opt(
                "INSERT INTO transcript_records ( \
                     id, source_gateway, source_record_id, usage_ledger_v2_id, recorded_at, completed_at, \
                     app_id, project, issue_id, agent_id, session_id, provider, account_id, model, requested_model, \
                     modality, track, api_dialect, http_method, request_path, status_code, latency_ms, streaming, finish_reason, \
                     input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, \
                     tts_characters, audio_input_ms, audio_output_ms, cost_usd_micros, \
                     raw_request_headers, raw_response_headers, raw_request_sha256, raw_request_bytes, \
                     raw_response_sha256, raw_response_bytes, raw_request_content_type, raw_response_content_type, \
                     normalised_schema_version, system_prompt_sha256, tools_sha256, normalised_record, \
                     redaction_applied, storage_tier, archive_ref \
                 ) VALUES ( \
                     $1, $2, $3, $4, $5, $6, \
                     $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                     $16, $17, $18, $19, $20, $21, $22, $23, $24, \
                     $25, $26, $27, $28, $29, \
                     $30, $31, $32, $33, \
                     $34::text::jsonb, $35::text::jsonb, $36, $37, \
                     $38, $39, $40, $41, \
                     $42, $43, $44, $45::text::jsonb, \
                     $46, $47, $48 \
                 ) ON CONFLICT (source_gateway, source_record_id) DO NOTHING \
                 RETURNING id",
                &[
                    &r.id,
                    &r.source_gateway,
                    &r.source_record_id,
                    &r.usage_ledger_v2_id,
                    &r.recorded_at,
                    &r.completed_at,
                    &r.app_id,
                    &r.project,
                    &r.issue_id,
                    &r.agent_id,
                    &r.session_id,
                    &r.provider,
                    &r.account_id,
                    &r.model,
                    &r.requested_model,
                    &r.modality.as_str(),
                    &r.track,
                    &r.api_dialect,
                    &r.http_method,
                    &r.request_path,
                    &r.status_code,
                    &r.latency_ms,
                    &r.streaming,
                    &r.finish_reason,
                    &r.usage.input_tokens,
                    &r.usage.output_tokens,
                    &r.usage.cache_read_tokens,
                    &r.usage.cache_write_tokens,
                    &r.usage.reasoning_tokens,
                    &r.usage.tts_characters,
                    &r.usage.audio_input_ms,
                    &r.usage.audio_output_ms,
                    &r.usage.cost_usd_micros,
                    &raw_req_headers_json,
                    &raw_resp_headers_json,
                    &raw_req_sha,
                    &raw_req_bytes,
                    &raw_resp_sha,
                    &raw_resp_bytes,
                    &raw_req_ct,
                    &raw_resp_ct,
                    &r.normalised.schema_version,
                    &r.system_prompt_sha256,
                    &r.tools_sha256,
                    &normalised_json,
                    &r.redaction_applied,
                    &r.storage_tier.as_str(),
                    &r.archive_ref,
                ],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("insert transcript_records failed: {e}")))?;

        let outcome = if let Some(row) = inserted_row {
            IngestOutcome {
                id: row.get(0),
                inserted: true,
            }
        } else {
            let existing = tx
                .query_one(
                    "SELECT id FROM transcript_records WHERE source_gateway = $1 AND source_record_id = $2",
                    &[&r.source_gateway, &r.source_record_id],
                )
                .await
                .map_err(|e| TranscriptError::Store(format!("lookup existing transcript failed: {e}")))?;
            IngestOutcome {
                id: existing.get(0),
                inserted: false,
            }
        };

        tx.commit()
            .await
            .map_err(|e| TranscriptError::Store(format!("commit transcript tx failed: {e}")))?;
        Ok(outcome)
    }

    async fn list(&self, filter: &TranscriptFilter) -> Result<TranscriptPage, TranscriptError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| TranscriptError::Store(format!("postgres pool error: {e}")))?;

        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<Box<dyn ToSql + Sync + Send>> = Vec::new();
        let mut push_param = |clause_prefix: &str, val: Box<dyn ToSql + Sync + Send>| {
            params.push(val);
            clauses.push(format!("{clause_prefix} ${}", params.len()));
        };

        if let Some(ref v) = filter.app_id {
            push_param("app_id =", Box::new(v.clone()));
        }
        if let Some(ref v) = filter.session_id {
            push_param("session_id =", Box::new(v.clone()));
        }
        if let Some(ref v) = filter.project {
            push_param("project =", Box::new(v.clone()));
        }
        if let Some(ref v) = filter.issue_id {
            push_param("issue_id =", Box::new(v.clone()));
        }
        if let Some(ref v) = filter.provider {
            push_param("provider =", Box::new(v.clone()));
        }
        if let Some(ref v) = filter.model {
            push_param("model =", Box::new(v.clone()));
        }
        if let Some(v) = filter.modality {
            push_param("modality =", Box::new(v.as_str().to_string()));
        }
        if let Some(ref v) = filter.source_gateway {
            push_param("source_gateway =", Box::new(v.clone()));
        }
        if let Some(v) = filter.from {
            push_param("recorded_at >=", Box::new(v));
        }
        if let Some(v) = filter.to {
            push_param("recorded_at <=", Box::new(v));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*)::bigint FROM transcript_records {where_sql}");
        let param_refs: Vec<&(dyn ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn ToSql + Sync))
            .collect();
        let total: i64 = client
            .query_one(&count_sql, &param_refs)
            .await
            .map_err(|e| TranscriptError::Store(format!("count transcripts failed: {e}")))?
            .get(0);

        let limit = if filter.limit == 0 {
            50i64
        } else {
            filter.limit.min(500) as i64
        };
        let offset = filter.offset as i64;
        params.push(Box::new(limit));
        let limit_idx = params.len();
        params.push(Box::new(offset));
        let offset_idx = params.len();

        let query_sql = format!(
            "SELECT id, source_gateway, source_record_id, recorded_at, app_id, project, issue_id, \
                    agent_id, session_id, provider, model, modality, track, api_dialect, \
                    status_code, latency_ms, streaming, finish_reason, \
                    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, \
                    reasoning_tokens, tts_characters, audio_input_ms, audio_output_ms, cost_usd_micros, \
                    raw_request_bytes, raw_response_bytes, storage_tier \
             FROM transcript_records {where_sql} \
             ORDER BY recorded_at DESC, id DESC \
             LIMIT ${limit_idx} OFFSET ${offset_idx}"
        );
        let param_refs: Vec<&(dyn ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn ToSql + Sync))
            .collect();
        let rows = client
            .query(&query_sql, &param_refs)
            .await
            .map_err(|e| TranscriptError::Store(format!("list transcripts failed: {e}")))?;

        let items = rows
            .iter()
            .map(row_to_summary)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(TranscriptPage {
            items,
            total: total.max(0) as u64,
        })
    }

    async fn get(&self, id: &str) -> Result<Option<TranscriptRecord>, TranscriptError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| TranscriptError::Store(format!("postgres pool error: {e}")))?;
        let row = client
            .query_opt(
                "SELECT id, source_gateway, source_record_id, usage_ledger_v2_id, recorded_at, completed_at, \
                        app_id, project, issue_id, agent_id, session_id, provider, account_id, model, requested_model, \
                        modality, track, api_dialect, http_method, request_path, status_code, latency_ms, streaming, finish_reason, \
                        input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, \
                        tts_characters, audio_input_ms, audio_output_ms, cost_usd_micros, \
                        raw_request_headers::text, raw_response_headers::text, \
                        raw_request_sha256, raw_request_bytes, raw_request_content_type, \
                        raw_response_sha256, raw_response_bytes, raw_response_content_type, \
                        system_prompt_sha256, tools_sha256, normalised_record::text, \
                        redaction_applied, storage_tier, archive_ref \
                 FROM transcript_records WHERE id = $1",
                &[&id],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("get transcript failed: {e}")))?;
        row.as_ref().map(row_to_record).transpose()
    }

    async fn get_raw_payload(
        &self,
        id: &str,
        direction: RawPayloadDirection,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, TranscriptError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| TranscriptError::Store(format!("postgres pool error: {e}")))?;
        let col = match direction {
            RawPayloadDirection::Request => "raw_request_sha256",
            RawPayloadDirection::Response => "raw_response_sha256",
        };
        let row = client
            .query_opt(
                &format!("SELECT {col} FROM transcript_records WHERE id = $1"),
                &[&id],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("lookup raw sha256 failed: {e}")))?;
        let Some(row) = row else {
            return Err(TranscriptError::NotFound(id.to_string()));
        };
        let Some(payload_sha256): Option<String> = row.get(0) else {
            return Ok(None);
        };

        let manifest = client
            .query_opt(
                "SELECT chunk_hashes, content_type FROM transcript_payloads WHERE sha256 = $1",
                &[&payload_sha256],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("lookup payload manifest failed: {e}")))?
            .ok_or_else(|| {
                TranscriptError::Integrity(format!("missing payload manifest {payload_sha256}"))
            })?;
        let chunk_hashes: Vec<String> = manifest.get(0);
        let content_type: Option<String> = manifest.get(1);

        let blob_rows = client
            .query(
                "SELECT sha256, codec, payload, storage_tier, archive_ref \
                 FROM transcript_blobs WHERE sha256 = ANY($1)",
                &[&chunk_hashes],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("fetch transcript blobs failed: {e}")))?;

        let mut blobs: HashMap<String, (CompressionCodec, Vec<u8>, StorageTier, Option<String>)> =
            HashMap::with_capacity(blob_rows.len());
        for brow in blob_rows {
            let sha: String = brow.get(0);
            let codec = CompressionCodec::parse(brow.get(1))?;
            let bytes: Vec<u8> = brow.get(2);
            let tier = StorageTier::parse(brow.get(3))?;
            let archive_ref: Option<String> = brow.get(4);
            blobs.insert(sha, (codec, bytes, tier, archive_ref));
        }

        let mut ordered = Vec::with_capacity(chunk_hashes.len());
        for h in &chunk_hashes {
            let (codec, bytes, tier, archive_ref) = blobs
                .get(h)
                .ok_or_else(|| TranscriptError::Integrity(format!("missing chunk blob {h}")))?;
            if *tier == StorageTier::ColdArchive && bytes.is_empty() {
                return Err(TranscriptError::ColdArchived {
                    archive_ref: archive_ref.clone().unwrap_or_else(|| h.clone()),
                });
            }
            ordered.push((h.as_str(), *codec, bytes.as_slice()));
        }

        let raw = reconstruct_payload(&payload_sha256, ordered)?;
        Ok(Some((raw, content_type)))
    }

    async fn stats(&self) -> Result<TranscriptStorageStats, TranscriptError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| TranscriptError::Store(format!("postgres pool error: {e}")))?;

        let rec_row = client
            .query_one(
                "SELECT COUNT(*)::bigint, \
                        COALESCE(SUM(raw_request_bytes + raw_response_bytes), 0)::bigint \
                 FROM transcript_records",
                &[],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("record stats failed: {e}")))?;
        let total_records = rec_row.get::<_, i64>(0).max(0) as u64;
        let logical_raw_bytes = rec_row.get::<_, i64>(1).max(0) as u64;

        let unique_payloads: u64 = client
            .query_one("SELECT COUNT(*)::bigint FROM transcript_payloads", &[])
            .await
            .map_err(|e| TranscriptError::Store(format!("payload stats failed: {e}")))?
            .get::<_, i64>(0)
            .max(0) as u64;

        let blob_row = client
            .query_one(
                "SELECT COUNT(*)::bigint, \
                        COALESCE(SUM(raw_bytes), 0)::bigint, \
                        COALESCE(SUM(compressed_bytes), 0)::bigint, \
                        COUNT(*) FILTER (WHERE storage_tier = 'hot_pg')::bigint, \
                        COUNT(*) FILTER (WHERE storage_tier = 'cold_archive')::bigint \
                 FROM transcript_blobs",
                &[],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("blob stats failed: {e}")))?;
        let unique_blobs = blob_row.get::<_, i64>(0).max(0) as u64;
        let unique_uncompressed_bytes = blob_row.get::<_, i64>(1).max(0) as u64;
        let stored_compressed_bytes = blob_row.get::<_, i64>(2).max(0) as u64;
        let hot_blob_count = blob_row.get::<_, i64>(3).max(0) as u64;
        let cold_blob_count = blob_row.get::<_, i64>(4).max(0) as u64;

        let src_rows = client
            .query(
                "SELECT source_gateway, COUNT(*)::bigint, \
                        COALESCE(SUM(raw_request_bytes), 0)::bigint, \
                        COALESCE(SUM(raw_response_bytes), 0)::bigint \
                 FROM transcript_records \
                 GROUP BY source_gateway \
                 ORDER BY source_gateway ASC",
                &[],
            )
            .await
            .map_err(|e| TranscriptError::Store(format!("source stats failed: {e}")))?;
        let by_source_gateway = src_rows
            .into_iter()
            .map(|r| SourceGatewayStats {
                source_gateway: r.get(0),
                record_count: r.get::<_, i64>(1).max(0) as u64,
                raw_request_bytes: r.get::<_, i64>(2).max(0) as u64,
                raw_response_bytes: r.get::<_, i64>(3).max(0) as u64,
            })
            .collect();

        let deduplication_ratio = if stored_compressed_bytes > 0 {
            logical_raw_bytes as f64 / stored_compressed_bytes as f64
        } else {
            1.0
        };

        Ok(TranscriptStorageStats {
            total_records,
            unique_payloads,
            unique_blobs,
            logical_raw_bytes,
            unique_uncompressed_bytes,
            stored_compressed_bytes,
            deduplication_ratio,
            hot_blob_count,
            cold_blob_count,
            by_source_gateway,
        })
    }
}

fn row_to_summary(row: &Row) -> Result<TranscriptSummary, TranscriptError> {
    Ok(TranscriptSummary {
        id: row.get(0),
        source_gateway: row.get(1),
        source_record_id: row.get(2),
        recorded_at: row.get::<_, DateTime<Utc>>(3),
        app_id: row.get(4),
        project: row.get(5),
        issue_id: row.get(6),
        agent_id: row.get(7),
        session_id: row.get(8),
        provider: row.get(9),
        model: row.get(10),
        modality: TranscriptModality::parse(row.get(11))?,
        track: row.get(12),
        api_dialect: row.get(13),
        status_code: row.get(14),
        latency_ms: row.get(15),
        streaming: row.get(16),
        finish_reason: row.get(17),
        usage: TranscriptUsage {
            input_tokens: row.get(18),
            output_tokens: row.get(19),
            cache_read_tokens: row.get(20),
            cache_write_tokens: row.get(21),
            reasoning_tokens: row.get(22),
            tts_characters: row.get(23),
            audio_input_ms: row.get(24),
            audio_output_ms: row.get(25),
            cost_usd_micros: row.get(26),
        },
        raw_request_bytes: row.get(27),
        raw_response_bytes: row.get(28),
        storage_tier: StorageTier::parse(row.get(29))?,
    })
}

fn row_to_record(row: &Row) -> Result<TranscriptRecord, TranscriptError> {
    let raw_req_headers: BTreeMap<String, Vec<String>> = serde_json::from_str(row.get(33))
        .map_err(|e| TranscriptError::Integrity(format!("invalid req headers json: {e}")))?;
    let raw_resp_headers: BTreeMap<String, Vec<String>> = serde_json::from_str(row.get(34))
        .map_err(|e| TranscriptError::Integrity(format!("invalid resp headers json: {e}")))?;
    let raw_request = row
        .get::<_, Option<String>>(35)
        .map(|sha256| PayloadDescriptor {
            sha256,
            raw_bytes: row.get(36),
            content_type: row.get(37),
        });
    let raw_response = row
        .get::<_, Option<String>>(38)
        .map(|sha256| PayloadDescriptor {
            sha256,
            raw_bytes: row.get(39),
            content_type: row.get(40),
        });
    let normalised: NormalisedTranscript = serde_json::from_str(row.get(43))
        .map_err(|e| TranscriptError::Integrity(format!("invalid normalised json: {e}")))?;

    Ok(TranscriptRecord {
        id: row.get(0),
        source_gateway: row.get(1),
        source_record_id: row.get(2),
        usage_ledger_v2_id: row.get(3),
        recorded_at: row.get(4),
        completed_at: row.get(5),
        app_id: row.get(6),
        project: row.get(7),
        issue_id: row.get(8),
        agent_id: row.get(9),
        session_id: row.get(10),
        provider: row.get(11),
        account_id: row.get(12),
        model: row.get(13),
        requested_model: row.get(14),
        modality: TranscriptModality::parse(row.get(15))?,
        track: row.get(16),
        api_dialect: row.get(17),
        http_method: row.get(18),
        request_path: row.get(19),
        status_code: row.get(20),
        latency_ms: row.get(21),
        streaming: row.get(22),
        finish_reason: row.get(23),
        usage: TranscriptUsage {
            input_tokens: row.get(24),
            output_tokens: row.get(25),
            cache_read_tokens: row.get(26),
            cache_write_tokens: row.get(27),
            reasoning_tokens: row.get(28),
            tts_characters: row.get(29),
            audio_input_ms: row.get(30),
            audio_output_ms: row.get(31),
            cost_usd_micros: row.get(32),
        },
        raw_request_headers: raw_req_headers,
        raw_response_headers: raw_resp_headers,
        raw_request,
        raw_response,
        system_prompt_sha256: row.get(41),
        tools_sha256: row.get(42),
        normalised,
        redaction_applied: row.get(44),
        storage_tier: StorageTier::parse(row.get(45))?,
        archive_ref: row.get(46),
    })
}
