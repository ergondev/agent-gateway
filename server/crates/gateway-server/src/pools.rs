//! Pool runtime, OAuth token refresher adapter, quota reader adapter, and background maintenance.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::HeaderMap;
use chrono::{DateTime, TimeZone, Utc};
use gateway_admin::PoolsDirectory;
use gateway_core::ProviderKind;
use gateway_pools::{
    Account, AccountRef, AffinityStore, CredentialStore, EnvelopeError, EnvelopeKeys,
    FinishRefresh, InMemoryPoolStore, OAuthRefreshManager, OAuthTokens, PoolScheduler, PoolStore,
    PostgresPoolStore, QuotaReading, RefreshConfig, RefreshFailure, SchedulerConfig, Secret,
    TokenRefresher, UnstoredRefresh, WindowKind,
};
use gateway_store::StoreError;
use serde::{Deserialize, Serialize};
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

impl ShutdownBudgets {
    /// Aligns the HTTP pre-drain delay and in-flight drain timeout with `self.serve` so
    /// `drain_delay + drain_inflight <= self.serve`, preventing `serve` from aborting while
    /// `DrainController` still expects time to finish draining.
    pub fn effective_http_drain(
        &self,
        drain_delay: Duration,
        drain_inflight: Duration,
    ) -> (Duration, Duration) {
        let effective_delay = drain_delay.min(self.serve);
        let max_inflight = self.serve.saturating_sub(effective_delay);
        (effective_delay, drain_inflight.min(max_inflight))
    }

    /// Computes the refresh drain budget from the time remaining until the shared shutdown
    /// deadline. Any unused HTTP/maintenance budget flows to refresh draining while reserving
    /// `self.unstored_persist` for persisting unstored refresh results.
    pub fn refresh_drain_budget(&self, remaining: Duration) -> Duration {
        let persist_reserve = self.unstored_persist.min(remaining);
        remaining.saturating_sub(persist_reserve)
    }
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

/// Version tag for the durable sealed fallback file format.
const FALLBACK_FORMAT_VERSION: u32 = 1;

/// Maximum portion of `retry_budget` reserved for writing the sealed fallback file when the store
/// remains unreachable.
const FALLBACK_IO_RESERVE_MAX: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedFallback {
    version: u32,
    entries: Vec<PersistedFallbackEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedFallbackEntry {
    recorded_at: DateTime<Utc>,
    refresh: UnstoredRefresh,
}

/// Attempts bounded persistence of [`UnstoredRefresh`] results back to `PoolStore` via
/// [`OAuthRefreshManager::resume`]. Any results that cannot be stored within `retry_budget` are
/// merged and written as envelope-sealed JSON to `fallback_path` when configured.
///
/// The entire operation (store retries + fallback file I/O) is strictly bounded by `retry_budget`
/// with no per-entry minimum floor.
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
    let fallback_reserve = if fallback_path.is_some() {
        FALLBACK_IO_RESERVE_MAX.min(retry_budget / 2)
    } else {
        Duration::ZERO
    };
    let retry_deadline = deadline
        .checked_sub(fallback_reserve)
        .unwrap_or_else(Instant::now);

    let mut pending: Vec<UnstoredRefresh> = unstored.to_vec();
    let mut attempt = 0u32;

    while !pending.is_empty() {
        let now_instant = Instant::now();
        if now_instant >= retry_deadline {
            break;
        }
        attempt += 1;
        let mut next_pending = Vec::new();
        let mut iter = pending.into_iter();
        while let Some(entry) = iter.next() {
            let remaining = retry_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                next_pending.push(entry);
                next_pending.extend(iter);
                break;
            }
            match tokio::time::timeout(remaining, manager.resume(&entry, Utc::now())).await {
                Ok(Ok(FinishRefresh::Stored { .. } | FinishRefresh::Recorded)) => {
                    report
                        .stored_in_pool_store
                        .push(entry.ticket.account.id.clone());
                }
                Ok(Ok(FinishRefresh::Superseded)) => {
                    info!(
                        account = %entry.ticket.account.id,
                        "unstored OAuth refresh result was already superseded in pool store"
                    );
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
                    next_pending.extend(iter);
                    break;
                }
            }
        }
        pending = next_pending;
        if pending.is_empty() || Instant::now() >= retry_deadline {
            break;
        }
        let sleep_for =
            Duration::from_millis(50).min(retry_deadline.saturating_duration_since(Instant::now()));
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
        let io_remaining = deadline.saturating_duration_since(Instant::now());
        if io_remaining.is_zero() {
            error!(
                fallback_path = %path.display(),
                "shutdown deadline exhausted before sealed fallback file could be written"
            );
        } else {
            let path_owned = path.to_path_buf();
            let pending_clone = pending.clone();
            let recorded_at = Utc::now();
            let io_deadline = deadline.into_std();
            let io_handle = tokio::task::spawn_blocking(move || {
                merge_write_sealed_fallback(&path_owned, &pending_clone, recorded_at, io_deadline)
            });
            match tokio::time::timeout(io_remaining, io_handle).await {
                Ok(Ok(Ok(()))) => {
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
                Ok(Ok(Err(err))) => {
                    error!(
                        fallback_path = %path.display(),
                        error = %err,
                        "failed to write sealed unstored OAuth refresh results to fallback path"
                    );
                }
                Ok(Err(join_err)) => {
                    error!(
                        fallback_path = %path.display(),
                        error = %join_err,
                        "sealed fallback file writer task panicked"
                    );
                }
                Err(_) => {
                    error!(
                        fallback_path = %path.display(),
                        "timed out writing sealed unstored OAuth refresh results to fallback path"
                    );
                }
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
///
/// Verifies envelope authenticity before replaying, drops entries that are `Stored`, `Recorded`,
/// or `Superseded`, and preserves entries that encounter transient store failures without
/// overwriting newer entries written concurrently.
pub async fn recover_unstored_refreshes(
    manager: &OAuthRefreshManager,
    fallback_path: &Path,
) -> usize {
    let read_path = fallback_path.to_path_buf();
    let entries =
        match tokio::task::spawn_blocking(move || read_sealed_fallback_locked(&read_path)).await {
            Ok(Ok(Some(entries))) => entries,
            Ok(Ok(None)) => return 0,
            Ok(Err(err)) => {
                error!(
                    fallback_path = %fallback_path.display(),
                    error = %err,
                    "failed to read sealed unstored OAuth refresh fallback file"
                );
                return 0;
            }
            Err(join_err) => {
                error!(
                    fallback_path = %fallback_path.display(),
                    error = %join_err,
                    "sealed fallback reader task panicked"
                );
                return 0;
            }
        };

    let mut recovered = 0usize;
    let mut superseded = 0usize;
    let mut resolved_keys: HashSet<(String, String)> = HashSet::new();
    let mut still_pending: Vec<PersistedFallbackEntry> = Vec::new();

    for entry in entries {
        let key = (
            entry.refresh.ticket.account.id.clone(),
            entry.refresh.ticket.attempt_id.clone(),
        );
        if let Err(err) = manager.verify_unstored(&entry.refresh) {
            match err {
                EnvelopeError::CannotOpen => {
                    error!(
                        account = %entry.refresh.ticket.account.id,
                        error = %err,
                        "rejecting sealed unstored OAuth refresh with damaged or tampered envelope"
                    );
                    resolved_keys.insert(key);
                }
                EnvelopeError::UnknownKey => {
                    error!(
                        account = %entry.refresh.ticket.account.id,
                        error = %err,
                        "sealed unstored OAuth refresh uses an unknown envelope key; retaining on disk until key is restored"
                    );
                    still_pending.push(entry);
                }
                EnvelopeError::UnsupportedVersion(version) => {
                    warn!(
                        account = %entry.refresh.ticket.account.id,
                        version,
                        error = %err,
                        "sealed unstored OAuth refresh uses an unsupported envelope format version; retaining on disk"
                    );
                    still_pending.push(entry);
                }
                _ => {
                    error!(
                        account = %entry.refresh.ticket.account.id,
                        error = %err,
                        "failed to verify sealed unstored OAuth refresh envelope; retaining on disk"
                    );
                    still_pending.push(entry);
                }
            }
            continue;
        }

        match manager.resume(&entry.refresh, Utc::now()).await {
            Ok(FinishRefresh::Stored { .. } | FinishRefresh::Recorded) => {
                recovered += 1;
                resolved_keys.insert(key);
            }
            Ok(FinishRefresh::Superseded) => {
                superseded += 1;
                resolved_keys.insert(key);
                info!(
                    account = %entry.refresh.ticket.account.id,
                    "sealed unstored OAuth refresh was superseded by newer store state; dropping"
                );
            }
            Err(err) => {
                warn!(
                    account = %entry.refresh.ticket.account.id,
                    error = %err,
                    "failed to replay sealed unstored OAuth refresh result on startup; retaining on disk"
                );
                still_pending.push(entry);
            }
        }
    }

    let update_path = fallback_path.to_path_buf();
    let pending_for_update = still_pending.clone();
    match tokio::task::spawn_blocking(move || {
        update_sealed_fallback_after_recovery(&update_path, &resolved_keys, &pending_for_update)
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            error!(
                fallback_path = %fallback_path.display(),
                error = %err,
                "failed to update sealed unstored OAuth refresh fallback file after recovery"
            );
        }
        Err(join_err) => {
            error!(
                fallback_path = %fallback_path.display(),
                error = %join_err,
                "sealed fallback recovery update task panicked"
            );
        }
    }

    if recovered > 0 || superseded > 0 {
        info!(
            recovered,
            superseded,
            remaining = still_pending.len(),
            "processed sealed unstored OAuth refresh results on startup"
        );
    }
    recovered
}

#[cfg(unix)]
struct FallbackLockGuard {
    _lock: nix::fcntl::Flock<std::fs::File>,
}

#[cfg(not(unix))]
struct FallbackLockGuard;

fn acquire_fallback_lock(
    path: &Path,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<FallbackLockGuard> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let lock_name = format!(
            ".{}.lock",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unstored-refreshes")
        );
        let lock_path = path.with_file_name(lock_name);
        if let Ok(meta) = std::fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing symlink or non-regular file at fallback lock path",
                ));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing fallback lock file with permissive permissions",
                ));
            }
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&lock_path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "fallback lock path is not a regular file",
            ));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "fallback lock file has permissive permissions",
            ));
        }
        let lock = match deadline {
            Some(deadline) => loop {
                if std::time::Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out acquiring sealed fallback lock before shutdown deadline",
                    ));
                }
                match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
                    Ok(lock) => break lock,
                    Err((returned_file, nix::errno::Errno::EWOULDBLOCK)) => {
                        file = returned_file;
                        let remaining =
                            deadline.saturating_duration_since(std::time::Instant::now());
                        if remaining.is_zero() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "timed out acquiring sealed fallback lock before shutdown deadline",
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(5).min(remaining));
                    }
                    Err((_, errno)) => {
                        return Err(std::io::Error::from_raw_os_error(errno as i32));
                    }
                }
            },
            None => nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
                .map_err(|(_, errno)| std::io::Error::from_raw_os_error(errno as i32))?,
        };
        Ok(FallbackLockGuard { _lock: lock })
    }
    #[cfg(not(unix))]
    {
        let _ = deadline;
        Ok(FallbackLockGuard)
    }
}

/// Validates an existing fallback path. Returns `Ok(false)` if the file does not exist, `Ok(true)`
/// if it is a regular file with exact `0o600` permissions, or `Err` if it is a symlink,
/// non-regular file, or has any mode bits other than `0o600`.
fn validate_existing_fallback_path(path: &Path) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink at sealed fallback path",
        ));
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing non-regular file at sealed fallback path",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o777) != 0o600 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing sealed fallback file without exact 0600 permissions",
            ));
        }
    }
    Ok(true)
}

fn read_fallback_entries_unlocked(
    path: &Path,
) -> std::io::Result<Option<Vec<PersistedFallbackEntry>>> {
    if !validate_existing_fallback_path(path)? {
        return Ok(None);
    }
    let raw = {
        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
                .open(path)?;
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "sealed fallback path is not a regular file",
                ));
            }
            if (meta.mode() & 0o777) != 0o600 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing sealed fallback file without exact 0600 permissions",
                ));
            }
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            buf
        }
        #[cfg(not(unix))]
        {
            std::fs::read(path)?
        }
    };

    if let Ok(parsed) = serde_json::from_slice::<PersistedFallback>(&raw) {
        return Ok(Some(parsed.entries));
    }
    // Backward compatibility with legacy bare `Vec<UnstoredRefresh>` fallback files.
    let legacy: Vec<UnstoredRefresh> = serde_json::from_slice(&raw)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    Ok(Some(
        legacy
            .into_iter()
            .map(|refresh| PersistedFallbackEntry {
                recorded_at: DateTime::<Utc>::MIN_UTC,
                refresh,
            })
            .collect(),
    ))
}

fn read_sealed_fallback_locked(
    path: &Path,
) -> std::io::Result<Option<Vec<PersistedFallbackEntry>>> {
    if !validate_existing_fallback_path(path)? {
        return Ok(None);
    }
    let _lock = acquire_fallback_lock(path, None)?;
    read_fallback_entries_unlocked(path)
}

fn merge_fallback_entries(
    existing: Vec<PersistedFallbackEntry>,
    incoming: Vec<PersistedFallbackEntry>,
) -> Vec<PersistedFallbackEntry> {
    let mut by_account: BTreeMap<String, PersistedFallbackEntry> = BTreeMap::new();
    for entry in existing {
        let id = entry.refresh.ticket.account.id.clone();
        match by_account.get(&id) {
            Some(current) if current.recorded_at > entry.recorded_at => {}
            _ => {
                by_account.insert(id, entry);
            }
        }
    }
    for entry in incoming {
        let id = entry.refresh.ticket.account.id.clone();
        match by_account.get(&id) {
            Some(current) if current.recorded_at > entry.recorded_at => {}
            _ => {
                by_account.insert(id, entry);
            }
        }
    }
    by_account.into_values().collect()
}

fn merge_write_sealed_fallback(
    path: &Path,
    new_entries: &[UnstoredRefresh],
    now: DateTime<Utc>,
    deadline: std::time::Instant,
) -> std::io::Result<()> {
    let _lock = acquire_fallback_lock(path, Some(deadline))?;
    if std::time::Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "shutdown deadline expired before reading sealed fallback file",
        ));
    }
    let existing = read_fallback_entries_unlocked(path)?.unwrap_or_default();
    let incoming: Vec<PersistedFallbackEntry> = new_entries
        .iter()
        .cloned()
        .map(|refresh| PersistedFallbackEntry {
            recorded_at: now,
            refresh,
        })
        .collect();
    let merged = merge_fallback_entries(existing, incoming);
    write_fallback_entries_unlocked(path, &merged, Some(deadline))
}

fn update_sealed_fallback_after_recovery(
    path: &Path,
    resolved_keys: &HashSet<(String, String)>,
    still_pending: &[PersistedFallbackEntry],
) -> std::io::Result<()> {
    let _lock = acquire_fallback_lock(path, None)?;
    let current = read_fallback_entries_unlocked(path)?.unwrap_or_default();
    let remaining_on_disk: Vec<PersistedFallbackEntry> = current
        .into_iter()
        .filter(|entry| {
            !resolved_keys.contains(&(
                entry.refresh.ticket.account.id.clone(),
                entry.refresh.ticket.attempt_id.clone(),
            ))
        })
        .collect();
    let merged = merge_fallback_entries(remaining_on_disk, still_pending.to_vec());
    write_fallback_entries_unlocked(path, &merged, None)
}

fn write_fallback_entries_unlocked(
    path: &Path,
    entries: &[PersistedFallbackEntry],
    deadline: Option<std::time::Instant>,
) -> std::io::Result<()> {
    if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "shutdown deadline expired before writing sealed fallback file",
        ));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let exists = validate_existing_fallback_path(path)?;
    if entries.is_empty() {
        if exists {
            let _ = std::fs::remove_file(path);
        }
        return Ok(());
    }

    let wrapper = PersistedFallback {
        version: FALLBACK_FORMAT_VERSION,
        entries: entries.to_vec(),
    };
    let payload = serde_json::to_vec_pretty(&wrapper)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    let mut rand_bytes = [0u8; 16];
    getrandom::getrandom(&mut rand_bytes)
        .map_err(|err| std::io::Error::other(format!("failed to generate temp suffix: {err}")))?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unstored-refreshes"),
        hex::encode(rand_bytes)
    );
    let tmp_path = path.with_file_name(tmp_name);

    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
                .open(&tmp_path)?;
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "temporary fallback file is not a regular file",
                ));
            }
            if (meta.mode() & 0o777) != 0o600 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "temporary fallback file does not have 0600 permissions",
                ));
            }
            file.write_all(&payload)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
        }
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "shutdown deadline expired before committing sealed fallback file",
            ));
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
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
