//! Bridges settled `gateway-metering` ledger rows to the S3 Hive-partitioned Parquet sink.
//!
//! Postgres continues to hold hot operational state (admissions, reservations, daily caps, and
//! runaway circuit breaker state), while settled usage rows are buffered and flushed to
//! `<prefix>/usage/dt=YYYY-MM-DD/app=<app>/part-*.parquet`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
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
        if self.map.insert(id, meta).is_none() {
            self.order.push_back(id);
        }
    }

    fn remove(&mut self, id: i64) -> Option<PendingMeta> {
        let removed = self.map.remove(&id);
        if removed.is_some() {
            self.compact_order();
        }
        removed
    }

    fn compact_order(&mut self) {
        if self.map.is_empty() {
            self.order.clear();
        } else if self.order.len() > self.map.len().saturating_mul(2).max(64) {
            self.order.retain(|id| self.map.contains_key(id));
        }
    }
}

/// Bounded queue of recently reaped `ledger_id`s so a late `settle` arriving after
/// `reap_abandoned` does not double-mirror the same row into S3.
struct ReapedIds {
    cap: usize,
    set: HashSet<i64>,
    order: VecDeque<i64>,
}

impl ReapedIds {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn record(&mut self, id: i64) {
        if !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }

    fn take(&mut self, id: i64) -> bool {
        self.set.remove(&id)
    }
}

/// Wraps an operational [`LedgerStore`] and mirrors every settled (or reaped) row into an
/// [`S3TranscriptStore`] Parquet buffer via a bounded non-blocking channel so slow/hung S3 never
/// stalls `settle` or starves Postgres write permits.
pub struct ParquetSinkLedgerStore<S> {
    inner: Arc<S>,
    s3: Arc<S3TranscriptStore>,
    pending: Mutex<PendingTurns>,
    reaped_ids: Mutex<ReapedIds>,
    tx: mpsc::Sender<UsageParquetRecord>,
    closing: Arc<AtomicBool>,
    worker_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    drain_notify: Arc<tokio::sync::Notify>,
}

impl<S> ParquetSinkLedgerStore<S> {
    pub fn new(inner: Arc<S>, s3: Arc<S3TranscriptStore>) -> Self {
        let (tx, mut rx) = mpsc::channel::<UsageParquetRecord>(USAGE_MIRROR_QUEUE_CAPACITY);
        let closing = Arc::new(AtomicBool::new(false));
        let drain_notify = Arc::new(tokio::sync::Notify::new());

        let worker_s3 = Arc::clone(&s3);
        let worker_closing = Arc::clone(&closing);
        let worker_notify = Arc::clone(&drain_notify);
        let handle = tokio::spawn(async move {
            loop {
                let maybe_row = if worker_closing.load(Ordering::Acquire) {
                    match rx.try_recv() {
                        Ok(row) => Some(row),
                        Err(mpsc::error::TryRecvError::Empty)
                        | Err(mpsc::error::TryRecvError::Disconnected) => None,
                    }
                } else {
                    tokio::select! {
                        biased;
                        () = worker_notify.notified() => {
                            rx.try_recv().ok()
                        }
                        row = rx.recv() => row,
                    }
                };
                let Some(row) = maybe_row else {
                    break;
                };
                if let Err(err) = worker_s3.record_usage(row).await {
                    worker_s3.record_mirror_dropped(1);
                    warn!(%err, "failed to buffer usage row for S3 Parquet sink");
                }
            }
            while let Ok(_rem) = rx.try_recv() {
                worker_s3.record_mirror_dropped(1);
            }
        });
        Self {
            inner,
            s3,
            pending: Mutex::new(PendingTurns::default()),
            reaped_ids: Mutex::new(ReapedIds::new(MAX_PENDING_TURNS)),
            tx,
            closing,
            worker_handle: Mutex::new(Some(handle)),
            drain_notify,
        }
    }

    pub fn inner(&self) -> &Arc<S> {
        &self.inner
    }

    /// Drains queued usage mirror rows into the backing [`S3TranscriptStore`] before `deadline`.
    pub async fn drain(&self, deadline: tokio::time::Instant) {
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
                self.s3.record_mirror_dropped(1);
                warn!("S3 usage Parquet mirror drain timed out on shutdown");
            }
        }
    }

    fn enqueue_usage(&self, row: UsageParquetRecord) {
        let ledger_id = row.ledger_id;
        if self.closing.load(Ordering::Acquire) {
            self.s3.record_mirror_dropped(1);
            warn!(
                ledger_id,
                "S3 usage Parquet mirror queue closing; dropped usage row"
            );
            return;
        }
        if let Err(err) = self.tx.try_send(row) {
            self.s3.record_mirror_dropped(1);
            warn!(
                reason = ?err,
                ledger_id,
                "S3 usage Parquet mirror queue full or closed; dropped usage row"
            );
        }
    }
}

/// Type-erased shutdown drain hook for [`ParquetSinkLedgerStore`].
#[async_trait]
pub trait UsageSinkDrain: Send + Sync {
    async fn drain(&self, deadline: tokio::time::Instant);
}

#[async_trait]
impl<S: Send + Sync + 'static> UsageSinkDrain for ParquetSinkLedgerStore<S> {
    async fn drain(&self, deadline: tokio::time::Instant) {
        ParquetSinkLedgerStore::drain(self, deadline).await;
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
            let already_reaped = self
                .reaped_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(id);
            if already_reaped {
                return Ok(true);
            }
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
        let rows = self.reap_abandoned_rows(older_than, now).await?;
        Ok(rows.len() as u64)
    }

    async fn reap_abandoned_rows(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        let rows = self.inner.reap_abandoned_rows(older_than, now).await?;
        if !rows.is_empty() {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut reaped_ids = self
                .reaped_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for row in &rows {
                let _ = pending.remove(row.id);
                reaped_ids.record(row.id);
            }
            drop(reaped_ids);
            drop(pending);

            for row in &rows {
                self.enqueue_usage(UsageParquetRecord {
                    recorded_at: row.settled_at.unwrap_or(now),
                    admitted_at: Some(row.admitted_at),
                    ledger_id: row.id,
                    app_id: row.app_id.clone(),
                    project: row.project.clone(),
                    issue_id: row.issue_id.clone(),
                    agent_id: row.agent_id.clone(),
                    session_id: row.session_id.clone(),
                    provider: row.provider.clone(),
                    account_id: row.account_id.clone(),
                    model: row.model.clone(),
                    modality: row.modality.clone(),
                    track: row.track.clone(),
                    status_code: row.status_code,
                    input_tokens: u64_to_i64(row.usage.input_tokens),
                    output_tokens: u64_to_i64(row.usage.output_tokens),
                    cache_read_tokens: u64_to_i64(row.usage.cache_read_tokens),
                    cache_write_tokens: u64_to_i64(row.usage.cache_write_tokens),
                    reasoning_tokens: u64_to_i64(row.usage.reasoning_tokens),
                    tts_characters: u64_to_i64(row.usage.tts_characters),
                    audio_input_ms: u64_to_i64(row.usage.audio_input_ms),
                    audio_output_ms: u64_to_i64(row.usage.audio_output_ms),
                    cost_usd_micros: row.cost_usd_micros,
                    charged_tokens: row.charged_tokens,
                    unpriced: row.unpriced,
                    estimated: row.estimated,
                });
            }
        }
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(admitted_at: DateTime<Utc>) -> PendingMeta {
        PendingMeta {
            admitted_at,
            app_id: "app".to_string(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            modality: "chat".to_string(),
            track: "direct_http".to_string(),
        }
    }

    #[test]
    fn pending_turns_order_stays_bounded_after_many_insert_remove_cycles() {
        let mut pending = PendingTurns::default();
        let now = Utc::now();
        for i in 0..6_000i64 {
            pending.insert(i, meta(now));
            assert!(pending.remove(i).is_some());
        }
        assert!(pending.map.is_empty());
        assert!(pending.order.is_empty());
    }

    #[test]
    fn reaped_ids_dedupes_late_settle() {
        let mut reaped = ReapedIds::new(10);
        reaped.record(42);
        assert!(reaped.take(42));
        assert!(!reaped.take(42));
    }
}
