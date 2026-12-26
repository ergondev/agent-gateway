//! Pool runtime, OAuth token refresher adapter, quota reader adapter, and background maintenance.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::HeaderMap;
use chrono::{DateTime, TimeZone, Utc};
use gateway_admin::PoolsDirectory;
use gateway_core::ProviderKind;
use gateway_pools::{
    Account, AccountRef, AffinityStore, CredentialStore, EnvelopeKeys, InMemoryPoolStore,
    OAuthRefreshManager, OAuthTokens, PoolScheduler, PoolStore, PostgresPoolStore, QuotaReading,
    RefreshConfig, RefreshFailure, SchedulerConfig, Secret, TokenRefresher, UnstoredRefresh,
    WindowKind,
};
use gateway_store::StoreError;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// Default interval between pool background maintenance runs (`refresh_due` and `purge`).
pub const DEFAULT_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// Headroom kept below `shutdown_grace_secs` so shutdown finishes before Kubernetes SIGKILL.
pub const SHUTDOWN_HEADROOM: Duration = Duration::from_secs(5);

/// Default time budget for stopping the background pool maintenance task on shutdown.
pub const DEFAULT_MAINTENANCE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Default time budget for draining in-flight OAuth token refreshes on shutdown.
pub const DEFAULT_REFRESH_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Default time budget for retrying persistence of unstored sealed refresh results on shutdown.
pub const DEFAULT_UNSTORED_PERSIST_TIMEOUT: Duration = Duration::from_secs(1);

/// Optional file path where sealed [`UnstoredRefresh`] records are persisted if the pool store is
/// unreachable during shutdown.
pub const ENV_UNSTORED_REFRESH_PATH: &str = "GATEWAY_UNSTORED_REFRESH_PATH";

/// Dispatches OAuth token refreshes to per-provider official SDK/CLI adapters.
///
/// No raw HTTP calls to OAuth endpoints are made here. When no provider adapters are registered,
/// [`TokenRefresher::is_active`] returns `false` so background maintenance skips active refresh
/// execution without incrementing failure counts or scheduling bogus retries.
#[derive(Default)]
pub struct DelegatedTokenRefresher {
    providers: HashMap<ProviderKind, Arc<dyn TokenRefresher>>,
}

impl DelegatedTokenRefresher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_provider(
        mut self,
        provider: ProviderKind,
        refresher: Arc<dyn TokenRefresher>,
    ) -> Self {
        self.providers.insert(provider, refresher);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    pub fn has_provider(&self, provider: ProviderKind) -> bool {
        self.providers.contains_key(&provider)
    }
}

#[async_trait]
impl TokenRefresher for DelegatedTokenRefresher {
    async fn refresh(
        &self,
        account: &Account,
        refresh_token: &Secret,
    ) -> Result<OAuthTokens, RefreshFailure> {
        let Some(adapter) = self.providers.get(&account.provider) else {
            return Err(RefreshFailure::not_sent(
                "provider_refresher_not_configured",
            ));
        };
        adapter.refresh(account, refresh_token).await
    }

    fn is_active(&self) -> bool {
        !self.providers.is_empty()
    }

    fn supports_provider(&self, provider: ProviderKind) -> bool {
        self.providers.contains_key(&provider)
    }
}

/// Extracts provider-reported quota readings from response headers or provider telemetry.
pub trait QuotaReader: Send + Sync {
    fn read_quota(
        &self,
        headers: &HeaderMap,
        model: Option<&str>,
        now: DateTime<Utc>,
    ) -> Vec<QuotaReading>;
}

/// Reads standard and provider-unified quota headers into [`QuotaReading`] values.
#[derive(Debug, Default, Clone, Copy)]
pub struct HeaderQuotaReader;

impl HeaderQuotaReader {
    pub fn new() -> Self {
        Self
    }
}

impl QuotaReader for HeaderQuotaReader {
    fn read_quota(
        &self,
        headers: &HeaderMap,
        model: Option<&str>,
        _now: DateTime<Utc>,
    ) -> Vec<QuotaReading> {
        let mut readings = Vec::new();
        let pct_specs = [
            (
                WindowKind::FiveHour,
                "x-quota-5h-used-pct",
                "x-quota-5h-resets-at",
            ),
            (
                WindowKind::Daily,
                "x-quota-day-used-pct",
                "x-quota-day-resets-at",
            ),
            (
                WindowKind::Weekly,
                "x-quota-7d-used-pct",
                "x-quota-7d-resets-at",
            ),
            (
                WindowKind::Monthly,
                "x-quota-month-used-pct",
                "x-quota-month-resets-at",
            ),
        ];
        for (kind, pct_header, reset_header) in pct_specs {
            if let Some(pct) = parse_f64_header(headers, pct_header) {
                readings.push(QuotaReading {
                    kind,
                    model: model.map(str::to_string),
                    used_pct: pct.clamp(0.0, 100.0),
                    resets_at: parse_timestamp_header(headers, reset_header),
                });
            }
        }

        // Unified utilization headers (0.0..=1.0 ratio) are account-wide across all models, so
        // store them under `model: None` to hold back the account for every model at 100%.
        let ratio_specs = [
            (
                WindowKind::FiveHour,
                "anthropic-ratelimit-unified-5h-utilization",
                "anthropic-ratelimit-unified-5h-reset",
            ),
            (
                WindowKind::Weekly,
                "anthropic-ratelimit-unified-7d-utilization",
                "anthropic-ratelimit-unified-7d-reset",
            ),
        ];
        for (kind, ratio_header, reset_header) in ratio_specs {
            if readings.iter().any(|r| r.kind == kind && r.model.is_none()) {
                continue;
            }
            if let Some(ratio) = parse_f64_header(headers, ratio_header) {
                readings.push(QuotaReading {
                    kind,
                    model: None,
                    used_pct: (ratio * 100.0).clamp(0.0, 100.0),
                    resets_at: parse_timestamp_header(headers, reset_header),
                });
            }
        }

        readings
    }
}

fn parse_f64_header(headers: &HeaderMap, name: &str) -> Option<f64> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    let val = raw.parse::<f64>().ok()?;
    val.is_finite().then_some(val)
}

fn parse_timestamp_header(headers: &HeaderMap, name: &str) -> Option<DateTime<Utc>> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(secs) = raw.parse::<i64>() {
        return Utc.timestamp_opt(secs, 0).single();
    }
    None
}

/// Extracts quota readings from `headers` using `reader` and reports them to `scheduler`.
pub async fn report_quota_headers(
    scheduler: &PoolScheduler,
    account: &AccountRef,
    reader: &dyn QuotaReader,
    headers: &HeaderMap,
    model: Option<&str>,
    tokens: i64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let readings = reader.read_quota(headers, model, now);
    if readings.is_empty() && tokens <= 0 {
        return Ok(());
    }
    scheduler
        .report_usage(account, model, tokens.max(0), &readings, now)
        .await
}

/// Wired pool subsystem owned by `gateway-server`.
#[derive(Clone)]
pub struct PoolRuntime {
    pool_store: Arc<dyn PoolStore>,
    affinity_store: Arc<dyn AffinityStore>,
    credential_store: Arc<dyn CredentialStore>,
    scheduler: PoolScheduler,
    directory: Arc<PoolsDirectory>,
    refresh_manager: Option<Arc<OAuthRefreshManager>>,
    quota_reader: Arc<dyn QuotaReader>,
}

impl PoolRuntime {
    /// Creates an ephemeral in-memory pool runtime for tests and local development.
    pub fn in_memory(
        replica: impl Into<String>,
        envelope_keys: Option<Arc<EnvelopeKeys>>,
        refresher: Arc<dyn TokenRefresher>,
    ) -> Self {
        let store = Arc::new(InMemoryPoolStore::new());
        Self::from_stores(
            store.clone(),
            store.clone(),
            store,
            replica,
            envelope_keys,
            refresher,
        )
    }

    /// Creates a Postgres-backed pool runtime sharing the server's Postgres connection pool.
    pub fn from_postgres(
        store: Arc<PostgresPoolStore>,
        replica: impl Into<String>,
        envelope_keys: Option<Arc<EnvelopeKeys>>,
        refresher: Arc<dyn TokenRefresher>,
    ) -> Self {
        Self::from_stores(
            store.clone(),
            store.clone(),
            store,
            replica,
            envelope_keys,
            refresher,
        )
    }

    pub fn from_stores(
        pool_store: Arc<dyn PoolStore>,
        affinity_store: Arc<dyn AffinityStore>,
        credential_store: Arc<dyn CredentialStore>,
        replica: impl Into<String>,
        envelope_keys: Option<Arc<EnvelopeKeys>>,
        refresher: Arc<dyn TokenRefresher>,
    ) -> Self {
        let scheduler = PoolScheduler::new(
            pool_store.clone(),
            affinity_store.clone(),
            SchedulerConfig::default(),
        );
        let directory = Arc::new(PoolsDirectory::new(
            pool_store.clone(),
            affinity_store.clone(),
            credential_store.clone(),
            scheduler.clone(),
            envelope_keys.clone(),
        ));
        let refresh_manager = envelope_keys.map(|keys| {
            let config = RefreshConfig {
                replica: replica.into(),
                ..RefreshConfig::default()
            };
            Arc::new(OAuthRefreshManager::with_shared_keys(
                credential_store.clone(),
                refresher,
                keys,
                config,
            ))
        });
        Self {
            pool_store,
            affinity_store,
            credential_store,
            scheduler,
            directory,
            refresh_manager,
            quota_reader: Arc::new(HeaderQuotaReader::new()),
        }
    }

    pub fn with_quota_reader(mut self, quota_reader: Arc<dyn QuotaReader>) -> Self {
        self.quota_reader = quota_reader;
        self
    }

    pub fn pool_store(&self) -> Arc<dyn PoolStore> {
        self.pool_store.clone()
    }

    pub fn affinity_store(&self) -> Arc<dyn AffinityStore> {
        self.affinity_store.clone()
    }

    pub fn credential_store(&self) -> Arc<dyn CredentialStore> {
        self.credential_store.clone()
    }

    pub fn scheduler(&self) -> &PoolScheduler {
        &self.scheduler
    }

    pub fn directory(&self) -> Arc<PoolsDirectory> {
        self.directory.clone()
    }

    pub fn refresh_manager(&self) -> Option<Arc<OAuthRefreshManager>> {
        self.refresh_manager.clone()
    }

    pub fn quota_reader(&self) -> Arc<dyn QuotaReader> {
        self.quota_reader.clone()
    }
}

/// Runs one maintenance cycle: purges expired session affinity bindings and refreshes due OAuth
/// tokens.
pub async fn run_maintenance_cycle(
    affinity: &dyn AffinityStore,
    refresh_manager: Option<&OAuthRefreshManager>,
    now: DateTime<Utc>,
) {
    match affinity.purge(now).await {
        Ok(purged) if purged > 0 => {
            debug!(purged, "purged expired session affinity bindings");
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "failed to purge expired session affinity bindings");
        }
    }

    if let Some(manager) = refresh_manager {
        if let Err(err) = manager.refresh_due(now).await {
            warn!(error = %err, "background OAuth refresh_due cycle failed");
        }
    }
}

/// Bounded phase budgets that keep total shutdown within the pod termination grace period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownBudgets {
    pub total: Duration,
    pub serve: Duration,
    pub maintenance: Duration,
    pub refresh_drain: Duration,
    pub unstored_persist: Duration,
}

/// Computes bounded shutdown phase budgets from `shutdown_grace` so the sum of all phases stays
/// within `shutdown_grace - 5s` (e.g. `<= 25s` for Kubernetes's 30s default grace period).
pub fn compute_shutdown_budgets(shutdown_grace: Duration) -> ShutdownBudgets {
    let total = shutdown_grace
        .saturating_sub(SHUTDOWN_HEADROOM)
        .max(Duration::from_secs(1));
    let post_serve_target = DEFAULT_MAINTENANCE_SHUTDOWN_TIMEOUT
        .saturating_add(DEFAULT_REFRESH_DRAIN_TIMEOUT)
        .saturating_add(DEFAULT_UNSTORED_PERSIST_TIMEOUT);
    if total <= post_serve_target {
        let serve = total / 2;
        let remaining = total.saturating_sub(serve);
        let maintenance = remaining / 3;
        let refresh_drain = remaining / 3;
        let unstored_persist = remaining
            .saturating_sub(maintenance)
            .saturating_sub(refresh_drain);
        return ShutdownBudgets {
            total,
            serve,
            maintenance,
            refresh_drain,
            unstored_persist,
        };
    }
    let serve = total.saturating_sub(post_serve_target);
    ShutdownBudgets {
        total,
        serve,
        maintenance: DEFAULT_MAINTENANCE_SHUTDOWN_TIMEOUT,
        refresh_drain: DEFAULT_REFRESH_DRAIN_TIMEOUT,
        unstored_persist: DEFAULT_UNSTORED_PERSIST_TIMEOUT,
    }
}

/// Outcome of persisting sealed unstored OAuth refresh results during shutdown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnstoredPersistenceReport {
    pub stored_in_pool_store: Vec<String>,
    pub written_to_fallback: Vec<String>,
    pub lost: Vec<String>,
    pub fallback_path: Option<PathBuf>,
}

/// Attempts bounded persistence of [`UnstoredRefresh`] results back to `PoolStore` via
/// [`OAuthRefreshManager::resume`]. Any results that cannot be stored within `retry_budget` are
/// written as envelope-sealed JSON to `fallback_path` when configured.
pub async fn persist_unstored_refreshes(
    manager: &OAuthRefreshManager,
    unstored: &[UnstoredRefresh],
    retry_budget: Duration,
    fallback_path: Option<&Path>,
) -> UnstoredPersistenceReport {
    let mut report = UnstoredPersistenceReport::default();
    if unstored.is_empty() {
        return report;
    }

    let deadline = Instant::now() + retry_budget;
    let mut pending: Vec<UnstoredRefresh> = unstored.to_vec();
    let mut attempt = 0u32;

    while !pending.is_empty() {
        attempt += 1;
        let mut next_pending = Vec::new();
        for entry in pending {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let call_budget = remaining.max(Duration::from_millis(50));
            match tokio::time::timeout(call_budget, manager.resume(&entry, Utc::now())).await {
                Ok(Ok(_)) => {
                    report
                        .stored_in_pool_store
                        .push(entry.ticket.account.id.clone());
                }
                Ok(Err(err)) => {
                    warn!(
                        account = %entry.ticket.account.id,
                        attempt,
                        error = %err,
                        "failed to persist unstored OAuth refresh result to pool store"
                    );
                    next_pending.push(entry);
                }
                Err(_) => {
                    warn!(
                        account = %entry.ticket.account.id,
                        attempt,
                        "timed out persisting unstored OAuth refresh result to pool store"
                    );
                    next_pending.push(entry);
                }
            }
        }
        pending = next_pending;
        if pending.is_empty() || Instant::now() >= deadline {
            break;
        }
        let sleep_for =
            Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }

    if pending.is_empty() {
        info!(
            stored_count = report.stored_in_pool_store.len(),
            "persisted all unstored OAuth refresh results to pool store during shutdown"
        );
        return report;
    }

    if let Some(path) = fallback_path {
        match write_sealed_fallback(path, &pending) {
            Ok(()) => {
                report.written_to_fallback = pending
                    .iter()
                    .map(|entry| entry.ticket.account.id.clone())
                    .collect();
                report.fallback_path = Some(path.to_path_buf());
                warn!(
                    fallback_path = %path.display(),
                    accounts = ?report.written_to_fallback,
                    "pool store unreachable during shutdown; wrote sealed unstored OAuth refresh results to durable fallback"
                );
                return report;
            }
            Err(err) => {
                error!(
                    fallback_path = %path.display(),
                    error = %err,
                    "failed to write sealed unstored OAuth refresh results to fallback path"
                );
            }
        }
    }

    report.lost = pending
        .iter()
        .map(|entry| entry.ticket.account.id.clone())
        .collect();
    error!(
        lost_accounts = ?report.lost,
        env_var = ENV_UNSTORED_REFRESH_PATH,
        "unable to persist sealed unstored OAuth refresh results before exit; configure durable fallback path or re-authenticate affected accounts"
    );
    report
}

/// Replays any sealed [`UnstoredRefresh`] records left on disk by an earlier shutdown.
pub async fn recover_unstored_refreshes(
    manager: &OAuthRefreshManager,
    fallback_path: &Path,
) -> usize {
    let raw = match std::fs::read(fallback_path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(err) => {
            warn!(
                fallback_path = %fallback_path.display(),
                error = %err,
                "failed to read sealed unstored OAuth refresh fallback file"
            );
            return 0;
        }
    };
    let entries: Vec<UnstoredRefresh> = match serde_json::from_slice(&raw) {
        Ok(entries) => entries,
        Err(err) => {
            error!(
                fallback_path = %fallback_path.display(),
                error = %err,
                "failed to parse sealed unstored OAuth refresh fallback file"
            );
            return 0;
        }
    };

    let mut recovered = 0usize;
    let mut still_pending = Vec::new();
    for entry in entries {
        match manager.resume(&entry, Utc::now()).await {
            Ok(_) => recovered += 1,
            Err(err) => {
                warn!(
                    account = %entry.ticket.account.id,
                    error = %err,
                    "failed to replay sealed unstored OAuth refresh result on startup"
                );
                still_pending.push(entry);
            }
        }
    }

    if still_pending.is_empty() {
        let _ = std::fs::remove_file(fallback_path);
    } else if let Err(err) = write_sealed_fallback(fallback_path, &still_pending) {
        error!(
            fallback_path = %fallback_path.display(),
            error = %err,
            "failed to update sealed unstored OAuth refresh fallback file after partial recovery"
        );
    }
    if recovered > 0 {
        info!(
            recovered,
            remaining = still_pending.len(),
            "replayed sealed unstored OAuth refresh results on startup"
        );
    }
    recovered
}

fn write_sealed_fallback(path: &Path, entries: &[UnstoredRefresh]) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let payload = serde_json::to_vec_pretty(entries)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unstored-refreshes"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, &payload)?;
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Handle to the background pool maintenance task (`refresh_due` and `purge`).
pub struct PoolMaintenanceHandle {
    cancel: CancellationToken,
    join_handle: JoinHandle<()>,
}

impl PoolMaintenanceHandle {
    /// Signals the maintenance loop to stop, waits up to `timeout` for it to exit cleanly, and
    /// aborts the task on timeout so no delayed maintenance work can keep running after `shutdown`
    /// returns.
    pub async fn shutdown(mut self, timeout: Duration) -> bool {
        self.cancel.cancel();
        match tokio::time::timeout(timeout, &mut self.join_handle).await {
            Ok(Ok(())) => true,
            Ok(Err(err)) => {
                warn!(error = %err, "pool maintenance task exited with error");
                false
            }
            Err(_) => {
                warn!(
                    timeout_secs = timeout.as_secs(),
                    "pool maintenance task did not stop within timeout; aborting"
                );
                self.join_handle.abort();
                let _ = self.join_handle.await;
                false
            }
        }
    }
}

/// Spawns a background task that runs `purge` and `refresh_due` every `interval` until `cancel`
/// is triggered or [`PoolMaintenanceHandle::shutdown`] is called.
pub fn spawn_pool_maintenance(
    affinity: Arc<dyn AffinityStore>,
    refresh_manager: Option<Arc<OAuthRefreshManager>>,
    interval: Duration,
    cancel: CancellationToken,
) -> PoolMaintenanceHandle {
    let task_cancel = cancel.clone();
    let join_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so maintenance starts one interval after boot.
        tokio::select! {
            biased;
            _ = task_cancel.cancelled() => {
                debug!("pool maintenance task cancelled before first tick");
                return;
            }
            _ = ticker.tick() => {}
        }
        loop {
            tokio::select! {
                biased;
                _ = task_cancel.cancelled() => {
                    debug!("pool maintenance task stopping");
                    break;
                }
                _ = ticker.tick() => {
                    tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => {
                            debug!("pool maintenance cycle cancelled by shutdown");
                            break;
                        }
                        _ = run_maintenance_cycle(
                            affinity.as_ref(),
                            refresh_manager.as_deref(),
                            Utc::now(),
                        ) => {}
                    }
                }
            }
        }
    });
    PoolMaintenanceHandle {
        cancel,
        join_handle,
    }
}
