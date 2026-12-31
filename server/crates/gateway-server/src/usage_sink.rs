//! Bridges settled `gateway-metering` ledger rows to the S3 Hive-partitioned Parquet sink.
//!
//! Postgres continues to hold hot operational state (admissions, reservations, daily caps, and
//! runaway circuit breaker state), while settled usage rows are buffered and flushed to
//! `<prefix>/usage/dt=YYYY-MM-DD/app=<app>/part-*.parquet`.

use std::collections::{HashMap, VecDeque};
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

/// Wraps an operational [`LedgerStore`] and mirrors every settled (or reaped) row into an
/// [`S3TranscriptStore`] Parquet buffer via a bounded non-blocking queue so slow/hung S3 never
/// stalls `settle` or starves Postgres write permits.
///
/// On shutdown, remaining queued rows are moved into the S3 Parquet buffer (never silently
/// dropped) so `flush_with_deadline` can upload or spill them to `spool_dir`.
pub struct ParquetSinkLedgerStore<S> {
    inner: Arc<S>,
    s3: Arc<S3TranscriptStore>,
    pending: Mutex<PendingTurns>,
    queue: Arc<Mutex<VecDeque<UsageParquetRecord>>>,
    closing: Arc<AtomicBool>,
    worker_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    wake_notify: Arc<tokio::sync::Notify>,
}

impl<S> ParquetSinkLedgerStore<S> {
    pub fn new(inner: Arc<S>, s3: Arc<S3TranscriptStore>) -> Self {
        let queue = Arc::new(Mutex::new(VecDeque::<UsageParquetRecord>::new()));
        let closing = Arc::new(AtomicBool::new(false));
        let wake_notify = Arc::new(tokio::sync::Notify::new());

        let worker_s3 = Arc::clone(&s3);
        let worker_queue = Arc::clone(&queue);
        let worker_closing = Arc::clone(&closing);
        let worker_notify = Arc::clone(&wake_notify);
        let handle = tokio::spawn(async move {
            loop {
                // Register the notification listener BEFORE inspecting the queue and `closing`
                // flag so a concurrent `notify_one()` / `notify_waiters()` cannot be missed.
                let notified = worker_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let maybe_row = {
                    let mut q = worker_queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    q.pop_front()
                };
                let Some(row) = maybe_row else {
                    if worker_closing.load(Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                    continue;
                };
                if worker_closing.load(Ordering::Acquire) {
                    // During shutdown, buffer synchronously without triggering a blocking S3 flush
                    // so every queued row reaches the buffer for `flush_with_deadline` / spill.
                    worker_s3.buffer_usage(row);
                    continue;
                }
                if let Err(err) = worker_s3.record_usage(row).await {
                    // `record_usage` buffers the row before flushing; failed flushes re-queue,
                    // spill, or increment `parquet_dropped_rows_total` themselves.
                    warn!(%err, "S3 usage Parquet threshold flush failed after buffering row");
                }
            }
        });
        Self {
            inner,
            s3,
            pending: Mutex::new(PendingTurns::default()),
            queue,
            closing,
            worker_handle: Mutex::new(Some(handle)),
            wake_notify,
        }
    }

    pub fn inner(&self) -> &Arc<S> {
        &self.inner
    }

    /// Drains queued usage mirror rows into the backing [`S3TranscriptStore`] buffer before
    /// `deadline`. If the background worker is stuck in an S3 flush past `deadline`, it is
    /// aborted and all remaining queued rows are moved straight into the S3 Parquet buffer so
    /// `flush_with_deadline` can spill them to `spool_dir`.
    pub async fn drain(&self, deadline: tokio::time::Instant) {
        {
            let _q = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.closing.store(true, Ordering::Release);
        }
        self.wake_notify.notify_waiters();
        let handle = self
            .worker_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut h) = handle {
            if tokio::time::timeout_at(deadline, &mut h).await.is_err() {
                h.abort();
                let remaining: Vec<UsageParquetRecord> = {
                    let mut q = self
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    q.drain(..).collect()
                };
                let rescued = remaining.len();
                if rescued > 0 {
                    self.s3.buffer_usage_rows(remaining);
                }
                warn!(
                    rescued,
                    "S3 usage Parquet mirror drain timed out on shutdown; moved remaining queued rows to Parquet buffer"
                );
            }
        }
    }

    fn enqueue_usage(&self, row: UsageParquetRecord) {
        let ledger_id = row.ledger_id;
        enum EnqueueResult {
            Pushed,
            Closing,
            Full,
        }
        let outcome = {
            let mut q = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.closing.load(Ordering::Acquire) {
                EnqueueResult::Closing
            } else if q.len() >= USAGE_MIRROR_QUEUE_CAPACITY {
                EnqueueResult::Full
            } else {
                q.push_back(row);
                EnqueueResult::Pushed
            }
        };
        match outcome {
            EnqueueResult::Pushed => {
                self.wake_notify.notify_one();
            }
            EnqueueResult::Closing => {
                self.s3.record_mirror_dropped(1);
                warn!(
                    ledger_id,
                    "S3 usage Parquet mirror queue closing; dropped usage row"
                );
            }
            EnqueueResult::Full => {
                self.s3.record_mirror_dropped(1);
                warn!(
                    ledger_id,
                    "S3 usage Parquet mirror queue full; dropped usage row"
                );
            }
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
            // Keep `pending` metadata entries when reaping (bounded by MAX_PENDING_TURNS) so a
            // late `settle` arriving on this replica still preserves attribution fields in the
            // authoritative Parquet row that wins in `usage_ledger_deduped`.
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

    fn r3_store(endpoint: String, spool: &std::path::Path, rows: usize) -> Arc<S3TranscriptStore> {
        use gateway_transcripts::{ParquetBufferConfig, S3Client, S3Config};
        Arc::new(S3TranscriptStore::new(
            S3Client::new(S3Config {
                endpoint,
                region: "us-east-1".into(),
                bucket: "b".into(),
                prefix: "p".into(),
                force_path_style: true,
                access_key_id: "a".into(),
                secret_access_key: "s".into(),
                session_token: None,
                head_check_enabled: true,
                request_timeout: std::time::Duration::from_secs(30),
            })
            .unwrap(),
            ParquetBufferConfig {
                max_buffer_rows: rows,
                spool_dir: Some(spool.to_path_buf()),
                ..Default::default()
            },
        ))
    }

    fn r3_files(root: &std::path::Path) -> usize {
        let mut n = 0;
        let mut st = vec![root.to_path_buf()];
        while let Some(d) = st.pop() {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    st.push(p);
                } else {
                    n += 1;
                }
            }
        }
        n
    }

    fn r3_row(id: i64) -> UsageParquetRecord {
        UsageParquetRecord {
            recorded_at: Utc::now(),
            admitted_at: None,
            ledger_id: id,
            app_id: "a".into(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "p".into(),
            account_id: None,
            model: "m".into(),
            modality: "text".into(),
            track: "direct_http".into(),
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
            unpriced: false,
            estimated: true,
        }
    }

    #[tokio::test]
    async fn r3_usage_drain_preserves_or_counts_all_rows() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let mut v = vec![];
            while let Ok((s, _)) = l.accept().await {
                v.push(s);
            }
        });
        let tmp = tempfile::tempdir().unwrap();
        let s3 = r3_store(ep, tmp.path(), 1);
        let sink = ParquetSinkLedgerStore::new(
            Arc::new(gateway_metering::InMemoryMeteringStore::new()),
            s3.clone(),
        );
        for i in 0..50 {
            sink.enqueue_usage(r3_row(i));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let dl = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
        sink.drain(dl).await;
        // All 49 queued rows (everything not already in the stuck flush) must have been moved
        // straight into S3's Parquet buffer rather than silently dropped on abort.
        let buffered_after_drain = s3.buffered_usage_len();
        assert!(
            buffered_after_drain >= 49,
            "expected >=49 queued usage rows rescued into S3 buffer, got {buffered_after_drain}"
        );
        let _ = s3.flush_with_deadline(dl).await;
        let m = gateway_transcripts::TranscriptStore::s3_metrics(s3.as_ref());
        let spilled_files = r3_files(tmp.path());
        assert_eq!(
            m.mirror_dropped_total + m.parquet_dropped_rows_total,
            0,
            "expected zero dropped usage rows (spilled_files={spilled_files})"
        );
        assert!(
            spilled_files >= 1,
            "expected rescued usage rows to spill to disk"
        );
    }

    #[tokio::test]
    async fn r3_late_settle_after_reap_reaches_s3() {
        use arrow_array::{Array, BooleanArray, StringArray};
        use gateway_core::ProviderKind;
        use gateway_metering::{Attribution, InMemoryMeteringStore, Modality, Usage};
        use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

        let tmp = tempfile::tempdir().unwrap();
        // Closed port: each flush fails fast and spills one file per flush.
        let s3 = r3_store("http://127.0.0.1:1".into(), tmp.path(), 500);
        let pg = Arc::new(InMemoryMeteringStore::new());
        let sink = ParquetSinkLedgerStore::new(pg.clone(), s3.clone());
        let t0 = Utc::now() - chrono::TimeDelta::hours(1);
        let turn = NewTurn {
            attribution: Attribution {
                app_id: "a".into(),
                project: Some("proj".into()),
                issue_id: Some("mo-yrood0".into()),
                agent_id: Some("worker-1".into()),
                session_id: Some("sess-1".into()),
                provider: ProviderKind::Anthropic,
                account_id: None,
                model: "m".into(),
                modality: Modality::Text,
                track: Track::DirectHttp,
            },
            admitted_at: t0,
            reserved: Charge {
                usd_micros: 900,
                tokens: 900,
            },
        };
        let id = sink
            .reserve(&turn, &Caps::default())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            sink.reap_abandoned(Utc::now(), Utc::now()).await.unwrap(),
            1
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = s3.flush_usage().await;
        let after_reap = r3_files(tmp.path());
        let ok = sink
            .settle(
                "a",
                id,
                &Receipt {
                    settled_at: Utc::now(),
                    provider: ProviderKind::Anthropic,
                    account_id: None,
                    model: "m".into(),
                    usage: Usage {
                        input_tokens: 10,
                        ..Default::default()
                    },
                    cost_usd_micros: Some(5),
                    charged_tokens: 10,
                    unpriced: false,
                    estimated: false,
                    status_code: Some(200),
                },
            )
            .await
            .unwrap();
        assert!(ok);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = s3.flush_usage().await;
        let day = pg.daily_usage("a", IctDay::of(t0)).await.unwrap();
        assert_eq!(day.settled.usd_micros, 5);
        assert_eq!(
            r3_files(tmp.path()),
            after_reap + 1,
            "authoritative settle after reap must be mirrored to S3"
        );

        // Read all spilled Parquet files and assert the authoritative settled row
        // (`estimated == false`) preserved full attribution metadata.
        let mut found_settled = false;
        let mut stack = vec![tmp.path().to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|s| s.to_str()) == Some("parquet") {
                    let data = bytes::Bytes::from(std::fs::read(&p).unwrap());
                    let reader = ParquetRecordBatchReaderBuilder::try_new(data)
                        .unwrap()
                        .build()
                        .unwrap();
                    for batch in reader {
                        let batch = batch.unwrap();
                        let estimated = batch
                            .column_by_name("estimated")
                            .unwrap()
                            .as_any()
                            .downcast_ref::<BooleanArray>()
                            .unwrap();
                        let project = batch
                            .column_by_name("project")
                            .unwrap()
                            .as_any()
                            .downcast_ref::<StringArray>()
                            .unwrap();
                        let issue_id = batch
                            .column_by_name("issue_id")
                            .unwrap()
                            .as_any()
                            .downcast_ref::<StringArray>()
                            .unwrap();
                        let agent_id = batch
                            .column_by_name("agent_id")
                            .unwrap()
                            .as_any()
                            .downcast_ref::<StringArray>()
                            .unwrap();
                        let session_id = batch
                            .column_by_name("session_id")
                            .unwrap()
                            .as_any()
                            .downcast_ref::<StringArray>()
                            .unwrap();
                        let modality = batch
                            .column_by_name("modality")
                            .unwrap()
                            .as_any()
                            .downcast_ref::<StringArray>()
                            .unwrap();
                        let track = batch
                            .column_by_name("track")
                            .unwrap()
                            .as_any()
                            .downcast_ref::<StringArray>()
                            .unwrap();
                        for i in 0..batch.num_rows() {
                            if !estimated.value(i) {
                                assert_eq!(project.value(i), "proj");
                                assert_eq!(issue_id.value(i), "mo-yrood0");
                                assert_eq!(agent_id.value(i), "worker-1");
                                assert_eq!(session_id.value(i), "sess-1");
                                assert_eq!(modality.value(i), "text");
                                assert_eq!(track.value(i), "direct_http");
                                found_settled = true;
                            }
                        }
                    }
                }
            }
        }
        assert!(
            found_settled,
            "expected authoritative settled Parquet row (estimated=false) with attribution"
        );
    }
}
