use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

use async_trait::async_trait;

use crate::codec::{reconstruct_payload, ChunkBlob, EncodedPayload};
use crate::model::{
    encode_cursor, IngestOutcome, RawPayloadDirection, SourceGatewayStats, StorageTier,
    TranscriptError, TranscriptFilter, TranscriptPage, TranscriptRecord, TranscriptStorageStats,
    TranscriptSummary,
};

/// Bundle of a transcript record and its pre-chunked, compressed payloads ready for atomic storage.
#[derive(Debug, Clone)]
pub struct StorableTranscript {
    pub record: TranscriptRecord,
    pub raw_request: Option<EncodedPayload>,
    pub raw_response: Option<EncodedPayload>,
    pub system_prompt_payload: Option<EncodedPayload>,
    pub tools_payload: Option<EncodedPayload>,
}

/// Snapshot of S3 Parquet writer and chunk deduplication metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct S3MetricsSnapshot {
    pub parquet_flushes_total: u64,
    pub parquet_flush_errors_total: u64,
    pub parquet_dropped_rows_total: u64,
    pub mirror_dropped_total: u64,
    pub chunks_uploaded_total: u64,
    pub chunks_deduped_total: u64,
}

/// Forever-retention transcript store.
///
/// Intentionally exposes NO destructive delete or TTL pruning methods.
#[async_trait]
pub trait TranscriptStore: Send + Sync {
    /// Stores a transcript record and its deduplicated chunks idempotently on
    /// `(source_gateway, source_record_id)`.
    async fn insert(&self, item: StorableTranscript) -> Result<IngestOutcome, TranscriptError>;

    /// Lists transcript summaries matching `filter`, ordered newest first.
    async fn list(&self, filter: &TranscriptFilter) -> Result<TranscriptPage, TranscriptError>;

    /// Fetches a full normalised transcript record by its primary `id`.
    async fn get(&self, id: &str) -> Result<Option<TranscriptRecord>, TranscriptError>;

    /// Reconstructs the exact raw request or response bytes for transcript `id`, verified by SHA-256.
    async fn get_raw_payload(
        &self,
        id: &str,
        direction: RawPayloadDirection,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, TranscriptError>;

    /// Returns forever-storage and deduplication statistics.
    async fn stats(&self) -> Result<TranscriptStorageStats, TranscriptError>;

    /// Flushes any buffered records to durable storage (no-op for synchronous stores).
    async fn flush(&self) -> Result<(), TranscriptError> {
        Ok(())
    }

    /// Drains any background mirror queues and flushes buffered records before `deadline`.
    async fn shutdown(&self, deadline: tokio::time::Instant) -> Result<(), TranscriptError> {
        let _ = deadline;
        self.flush().await
    }

    /// Returns S3 Parquet/chunk counters for Prometheus scraping (zeros for non-S3 stores).
    fn s3_metrics(&self) -> S3MetricsSnapshot {
        S3MetricsSnapshot::default()
    }
}

#[derive(Default)]
struct MemoryInner {
    blobs: HashMap<String, ChunkBlob>,
    payloads: HashMap<String, (Vec<String>, Option<String>, usize, usize)>,
    records: HashMap<String, TranscriptRecord>,
    by_source_key: HashMap<(String, String), String>,
}

/// Thread-safe in-memory transcript store for unit/integration tests and memory-only mode.
#[derive(Default)]
pub struct InMemoryTranscriptStore {
    inner: RwLock<MemoryInner>,
}

impl InMemoryTranscriptStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn store_payload(inner: &mut MemoryInner, payload: &EncodedPayload) {
        for chunk in &payload.chunks {
            inner
                .blobs
                .entry(chunk.sha256.clone())
                .or_insert_with(|| chunk.clone());
        }
        inner
            .payloads
            .entry(payload.sha256.clone())
            .or_insert_with(|| {
                (
                    payload.chunk_hashes.clone(),
                    payload.content_type.clone(),
                    payload.raw_bytes,
                    payload.stored_bytes,
                )
            });
    }
}

#[async_trait]
impl TranscriptStore for InMemoryTranscriptStore {
    async fn insert(&self, item: StorableTranscript) -> Result<IngestOutcome, TranscriptError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| TranscriptError::Store("memory lock poisoned".to_string()))?;

        let source_key = (
            item.record.source_gateway.clone(),
            item.record.source_record_id.clone(),
        );
        if let Some(existing_id) = inner.by_source_key.get(&source_key) {
            if let Some(existing) = inner.records.get(existing_id) {
                let req_same = existing.raw_request.as_ref().map(|p| p.sha256.as_str())
                    == item.record.raw_request.as_ref().map(|p| p.sha256.as_str());
                let resp_same = existing.raw_response.as_ref().map(|p| p.sha256.as_str())
                    == item.record.raw_response.as_ref().map(|p| p.sha256.as_str());
                if !req_same || !resp_same || existing.app_id != item.record.app_id {
                    return Err(TranscriptError::Conflict(format!(
                        "transcript key ({}, {}) already exists with different content",
                        item.record.source_gateway, item.record.source_record_id
                    )));
                }
            }
            return Ok(IngestOutcome {
                id: existing_id.clone(),
                inserted: false,
            });
        }

        if let Some(ref p) = item.raw_request {
            Self::store_payload(&mut inner, p);
        }
        if let Some(ref p) = item.raw_response {
            Self::store_payload(&mut inner, p);
        }
        if let Some(ref p) = item.system_prompt_payload {
            Self::store_payload(&mut inner, p);
        }
        if let Some(ref p) = item.tools_payload {
            Self::store_payload(&mut inner, p);
        }

        let id = item.record.id.clone();
        inner.by_source_key.insert(source_key, id.clone());
        inner.records.insert(id.clone(), item.record);
        Ok(IngestOutcome { id, inserted: true })
    }

    async fn list(&self, filter: &TranscriptFilter) -> Result<TranscriptPage, TranscriptError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| TranscriptError::Store("memory lock poisoned".to_string()))?;

        let mut matched: Vec<&TranscriptRecord> = inner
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
        let inner = self
            .inner
            .read()
            .map_err(|_| TranscriptError::Store("memory lock poisoned".to_string()))?;
        Ok(inner.records.get(id).cloned())
    }

    async fn get_raw_payload(
        &self,
        id: &str,
        direction: RawPayloadDirection,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, TranscriptError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| TranscriptError::Store("memory lock poisoned".to_string()))?;
        let Some(rec) = inner.records.get(id) else {
            return Err(TranscriptError::NotFound(id.to_string()));
        };
        let desc = match direction {
            RawPayloadDirection::Request => rec.raw_request.as_ref(),
            RawPayloadDirection::Response => rec.raw_response.as_ref(),
        };
        let Some(desc) = desc else {
            return Ok(None);
        };
        let Some((chunk_hashes, content_type, _, _)) = inner.payloads.get(&desc.sha256) else {
            return Err(TranscriptError::Integrity(format!(
                "missing payload manifest {}",
                desc.sha256
            )));
        };
        let mut chunks = Vec::with_capacity(chunk_hashes.len());
        for h in chunk_hashes {
            let blob = inner
                .blobs
                .get(h)
                .ok_or_else(|| TranscriptError::Integrity(format!("missing chunk blob {h}")))?;
            chunks.push((blob.sha256.as_str(), blob.codec, blob.payload.as_slice()));
        }
        let raw = reconstruct_payload(&desc.sha256, chunks)?;
        let effective_ct = desc.content_type.clone().or_else(|| content_type.clone());
        Ok(Some((raw, effective_ct)))
    }

    async fn stats(&self) -> Result<TranscriptStorageStats, TranscriptError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| TranscriptError::Store("memory lock poisoned".to_string()))?;

        let mut logical_raw_bytes = 0u64;
        let mut by_source: BTreeMap<String, SourceGatewayStats> = BTreeMap::new();
        for rec in inner.records.values() {
            let req_b = rec
                .raw_request
                .as_ref()
                .map_or(0, |p| p.raw_bytes.max(0) as u64);
            let resp_b = rec
                .raw_response
                .as_ref()
                .map_or(0, |p| p.raw_bytes.max(0) as u64);
            logical_raw_bytes = logical_raw_bytes
                .saturating_add(req_b)
                .saturating_add(resp_b);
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

        let unique_uncompressed_bytes: u64 = inner.blobs.values().map(|b| b.raw_bytes as u64).sum();
        let stored_compressed_bytes: u64 = inner
            .blobs
            .values()
            .map(|b| b.compressed_bytes as u64)
            .sum();
        let deduplication_ratio = if stored_compressed_bytes > 0 {
            logical_raw_bytes as f64 / stored_compressed_bytes as f64
        } else {
            1.0
        };

        let hot_blob_count = inner.blobs.len() as u64;
        let _ = StorageTier::HotPg;

        Ok(TranscriptStorageStats {
            total_records: inner.records.len() as u64,
            unique_payloads: inner.payloads.len() as u64,
            unique_blobs: hot_blob_count,
            logical_raw_bytes,
            unique_uncompressed_bytes,
            stored_compressed_bytes,
            deduplication_ratio,
            hot_blob_count,
            cold_blob_count: 0,
            by_source_gateway: by_source.into_values().collect(),
        })
    }
}
