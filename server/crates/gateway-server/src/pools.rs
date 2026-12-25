//! Pool runtime, OAuth token refresher adapter, quota reader adapter, and background maintenance.

use std::collections::HashMap;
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
    RefreshConfig, RefreshFailure, SchedulerConfig, Secret, TokenRefresher, WindowKind,
};
use gateway_store::StoreError;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

/// Default interval between pool background maintenance runs (`refresh_due` and `purge`).
pub const DEFAULT_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// Default time budget for draining in-flight OAuth token refreshes on shutdown.
pub const DEFAULT_REFRESH_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Dispatches OAuth token refreshes to per-provider official SDK/CLI adapters.
///
/// No raw HTTP calls to OAuth endpoints are made here. Providers without a registered official
/// adapter fail safely with `RefreshFailure::not_sent` so refresh tokens are never consumed.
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

        // Unified utilization headers (0.0..=1.0 ratio).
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
            if readings.iter().any(|r| r.kind == kind) {
                continue;
            }
            if let Some(ratio) = parse_f64_header(headers, ratio_header) {
                readings.push(QuotaReading {
                    kind,
                    model: model.map(str::to_string),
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

/// Handle to the background pool maintenance task (`refresh_due` and `purge`).
pub struct PoolMaintenanceHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl PoolMaintenanceHandle {
    /// Signals the maintenance loop to stop and waits up to `timeout` for it to exit cleanly.
    pub async fn shutdown(self, timeout: Duration) {
        let _ = self.shutdown_tx.send(true);
        if tokio::time::timeout(timeout, self.join_handle)
            .await
            .is_err()
        {
            warn!(
                timeout_secs = timeout.as_secs(),
                "pool maintenance task did not stop within timeout"
            );
        }
    }
}

/// Spawns a background task that runs `purge` and `refresh_due` every `interval` until shut down.
pub fn spawn_pool_maintenance(
    affinity: Arc<dyn AffinityStore>,
    refresh_manager: Option<Arc<OAuthRefreshManager>>,
    interval: Duration,
) -> PoolMaintenanceHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let join_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so maintenance starts one interval after boot.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    run_maintenance_cycle(
                        affinity.as_ref(),
                        refresh_manager.as_deref(),
                        Utc::now(),
                    ).await;
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        debug!("pool maintenance task stopping");
                        break;
                    }
                }
            }
        }
    });
    PoolMaintenanceHandle {
        shutdown_tx,
        join_handle,
    }
}
