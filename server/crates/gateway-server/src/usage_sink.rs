//! Bridges settled `gateway-metering` ledger rows to the S3 Hive-partitioned Parquet sink.
//!
//! Postgres continues to hold hot operational state (admissions, reservations, daily caps, and
//! runaway circuit breaker state), while settled usage rows are buffered and flushed to
//! `<prefix>/usage/dt=YYYY-MM-DD/app=<app>/part-*.parquet`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::Track;
use gateway_metering::{
    Caps, Charge, DailyUsage, IctDay, LedgerCursor, LedgerRow, LedgerStore, NewTurn, Receipt,
    UsageFilter, UsageQuery, UsageRollup,
};
use gateway_store::StoreError;
use gateway_transcripts::{S3TranscriptStore, UsageParquetRecord};
use tokio::sync::mpsc;
use tracing::warn;

const MAX_PENDING_TURNS: usize = 50_000;
const PENDING_EVICT_BATCH: usize = MAX_PENDING_TURNS / 10;
const USAGE_MIRROR_QUEUE_CAPACITY: usize = 4_096;

struct PendingMeta {
    admitted_at: DateTime<Utc>,
    app_id: String,
    project: Option<String>,
    issue_id: Option<String>,
    agent_id: Option<String>,
    session_id: Option<String>,
    modality: String,
    track: String,
}

#[derive(Default)]
struct PendingTurns {
    map: HashMap<i64, PendingMeta>,
    order: VecDeque<i64>,
}

impl PendingTurns {
    fn insert(&mut self, id: i64, meta: PendingMeta) {
        if self.map.len() >= MAX_PENDING_TURNS {
            let mut evicted = 0usize;
            while evicted < PENDING_EVICT_BATCH
                && self.map.len() > MAX_PENDING_TURNS - PENDING_EVICT_BATCH
            {
                let Some(oldest_id) = self.order.pop_front() else {
                    break;
                };
                if self.map.remove(&oldest_id).is_some() {
                    evicted += 1;
                }
            }
        }
        self.map.insert(id, meta);
        self.order.push_back(id);
    }

    fn remove(&mut self, id: i64) -> Option<PendingMeta> {
        self.map.remove(&id)
    }

    fn drain_older_than(&mut self, older_than: DateTime<Utc>) -> Vec<(i64, PendingMeta)> {
        let mut reaped = Vec::new();
        let stale_ids: Vec<i64> = self
            .map
            .iter()
            .filter_map(|(&id, m)| (m.admitted_at < older_than).then_some(id))
            .collect();
        for id in stale_ids {
            if let Some(meta) = self.map.remove(&id) {
                reaped.push((id, meta));
            }
        }
        if !reaped.is_empty() {
            self.order.retain(|id| self.map.contains_key(id));
        }
        reaped
    }
}

/// Wraps an operational [`LedgerStore`] and mirrors every settled (or reaped) row into an
/// [`S3TranscriptStore`] Parquet buffer via a bounded non-blocking channel so slow/hung S3 never
/// stalls `settle` or starves Postgres write permits.
pub struct ParquetSinkLedgerStore<S> {
    inner: Arc<S>,
    s3: Arc<S3TranscriptStore>,
    pending: Mutex<PendingTurns>,
    tx: mpsc::Sender<UsageParquetRecord>,
}

impl<S> ParquetSinkLedgerStore<S> {
    pub fn new(inner: Arc<S>, s3: Arc<S3TranscriptStore>) -> Self {
        let (tx, mut rx) = mpsc::channel::<UsageParquetRecord>(USAGE_MIRROR_QUEUE_CAPACITY);
        let worker_s3 = Arc::clone(&s3);
        tokio::spawn(async move {
            while let Some(row) = rx.recv().await {
                if let Err(err) = worker_s3.record_usage(row).await {
                    warn!(%err, "failed to buffer usage row for S3 Parquet sink");
                }
            }
        });
        Self {
            inner,
            s3,
            pending: Mutex::new(PendingTurns::default()),
            tx,
        }
    }

    pub fn inner(&self) -> &Arc<S> {
        &self.inner
    }

    fn enqueue_usage(&self, row: UsageParquetRecord) {
        let ledger_id = row.ledger_id;
        if let Err(err) = self.tx.try_send(row) {
            self.s3.record_dropped_rows(1);
            warn!(
                reason = ?err,
                ledger_id,
                "S3 usage Parquet mirror queue full or closed; dropped usage row"
            );
        }
    }
}

fn track_str(track: Track) -> &'static str {
    match track {
        Track::DirectHttp => "direct_http",
        Track::OAuthOfficialSdkCli => "oauth_official_sdk_cli",
    }
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[async_trait]
impl<S: LedgerStore + 'static> LedgerStore for ParquetSinkLedgerStore<S> {
    async fn reserve(&self, turn: &NewTurn, caps: &Caps) -> Result<Option<i64>, StoreError> {
        let maybe_id = self.inner.reserve(turn, caps).await?;
        if let Some(id) = maybe_id {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.insert(
                id,
                PendingMeta {
                    admitted_at: turn.admitted_at,
                    app_id: turn.attribution.app_id.clone(),
                    project: turn.attribution.project.clone(),
                    issue_id: turn.attribution.issue_id.clone(),
                    agent_id: turn.attribution.agent_id.clone(),
                    session_id: turn.attribution.session_id.clone(),
                    modality: turn.attribution.modality.as_str().to_string(),
                    track: track_str(turn.attribution.track).to_string(),
                },
            );
        }
        Ok(maybe_id)
    }

    async fn raise(
        &self,
        app_id: &str,
        id: i64,
        reserved: Charge,
        caps: &Caps,
    ) -> Result<bool, StoreError> {
        self.inner.raise(app_id, id, reserved, caps).await
    }

    async fn settle(&self, app_id: &str, id: i64, receipt: &Receipt) -> Result<bool, StoreError> {
        let settled = self.inner.settle(app_id, id, receipt).await?;
        if settled {
            let meta = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(id);
            let row = UsageParquetRecord {
                recorded_at: receipt.settled_at,
                admitted_at: meta.as_ref().map(|m| m.admitted_at),
                ledger_id: id,
                app_id: meta
                    .as_ref()
                    .map(|m| m.app_id.clone())
                    .unwrap_or_else(|| app_id.to_string()),
                project: meta.as_ref().and_then(|m| m.project.clone()),
                issue_id: meta.as_ref().and_then(|m| m.issue_id.clone()),
                agent_id: meta.as_ref().and_then(|m| m.agent_id.clone()),
                session_id: meta.as_ref().and_then(|m| m.session_id.clone()),
                provider: receipt.provider.as_str().to_string(),
                account_id: receipt.account_id.clone(),
                model: receipt.model.clone(),
                modality: meta
                    .as_ref()
                    .map(|m| m.modality.clone())
                    .unwrap_or_else(|| "unknown".to_string()),
                track: meta
                    .as_ref()
                    .map(|m| m.track.clone())
                    .unwrap_or_else(|| "unknown".to_string()),
                status_code: receipt.status_code.map(i32::from),
                input_tokens: u64_to_i64(receipt.usage.input_tokens),
                output_tokens: u64_to_i64(receipt.usage.output_tokens),
                cache_read_tokens: u64_to_i64(receipt.usage.cache_read_tokens),
                cache_write_tokens: u64_to_i64(receipt.usage.cache_write_tokens),
                reasoning_tokens: u64_to_i64(receipt.usage.reasoning_tokens),
                tts_characters: u64_to_i64(receipt.usage.tts_characters),
                audio_input_ms: u64_to_i64(receipt.usage.audio_input_ms),
                audio_output_ms: u64_to_i64(receipt.usage.audio_output_ms),
                cost_usd_micros: receipt.cost_usd_micros,
                charged_tokens: receipt.charged_tokens,
                unpriced: receipt.unpriced,
                estimated: receipt.estimated,
            };
            self.enqueue_usage(row);
        }
        Ok(settled)
    }

    async fn daily_usage(&self, app_id: &str, day: IctDay) -> Result<DailyUsage, StoreError> {
        self.inner.daily_usage(app_id, day).await
    }

    async fn rollup(&self, query: &UsageQuery) -> Result<Vec<UsageRollup>, StoreError> {
        self.inner.rollup(query).await
    }

    async fn rows(
        &self,
        filter: &UsageFilter,
        after: Option<LedgerCursor>,
        limit: u32,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        self.inner.rows(filter, after, limit).await
    }

    async fn reap_abandoned(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        let count = self.inner.reap_abandoned(older_than, now).await?;
        if count > 0 {
            let reaped = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain_older_than(older_than);
            for (id, meta) in reaped {
                self.enqueue_usage(UsageParquetRecord {
                    recorded_at: now,
                    admitted_at: Some(meta.admitted_at),
                    ledger_id: id,
                    app_id: meta.app_id,
                    project: meta.project,
                    issue_id: meta.issue_id,
                    agent_id: meta.agent_id,
                    session_id: meta.session_id,
                    provider: "unknown".to_string(),
                    account_id: None,
                    model: "unknown".to_string(),
                    modality: meta.modality,
                    track: meta.track,
                    status_code: None,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                    reasoning_tokens: 0,
                    tts_characters: 0,
                    audio_input_ms: 0,
                    audio_output_ms: 0,
                    cost_usd_micros: None,
                    charged_tokens: 0,
                    unpriced: true,
                    estimated: true,
                });
            }
        }
        Ok(count)
    }
}
