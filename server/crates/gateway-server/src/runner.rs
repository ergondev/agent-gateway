//! Wiring helpers between `gateway-runner`, `gateway-metering`, `gateway-pools`, and
//! `gateway-server`.
//!
//! Keeps runner, Class B custody, CONNECT proxy, route-class cooldown, and runaway-abort plumbing
//! isolated from `main.rs` and `lib.rs`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use gateway_core::{
    AdminToken, ClassBConfig, ConnectProxySettings, DrainController, MetricsRegistry,
    RequestAttribution,
};
use gateway_metering::{CircuitBreaker, MeteringError, RunningTurn, Scope};
use gateway_pools::{AccountRef, Failure, FailureKind, PoolScheduler};
use gateway_runner::{
    AccountSignal, ClassBError, ClassBState, ClassBStore, ConnectProxy, ConnectProxyConfig,
    ConnectTarget, CooldownPolicy, CryptoError, Custody, CustodyConfig, Engine, LeaseDenied,
    LeaseGate, LeaseGuard, MasterKeyring, PolicyError, RouteClass, Runner, RunnerConfig,
    RunnerError, SessionUsage, StartError, TargetKind, Turn, TurnEvent, TurnEventKind, TurnHandle,
    UnsafePath, Verdict,
};
use gateway_store::{AppTokenStore, StoreError};
use gateway_transcripts::{
    RawCapture, TranscriptDialect, TranscriptModality, TranscriptRecorder, TranscriptUsage,
};

/// Default session name used when a Class B turn carries neither session nor agent attribution,
/// matching the HTTP proxy so the runaway circuit breaker always tracks the scope.
const DEFAULT_CLASS_B_SESSION: &str = "default";

/// Minimum overhead reserved above `RunnerConfig::stop_grace` for process kill and login
/// persistence during shutdown.
pub const RUNNER_SHUTDOWN_OVERHEAD: Duration = Duration::from_secs(5);

/// Loads the Class B master keyring from the environment (`GATEWAY_CLASS_B_MASTER_KEYS_FILE` or
/// `GATEWAY_CLASS_B_MASTER_KEYS`).
///
/// Always calls [`MasterKeyring::from_env`] so any inline key variable is stripped from the
/// process environment before child CLIs can be spawned. Fails closed when `required` is `true`
/// and no key is configured, while returning `Ok(None)` when Class B is disabled and neither key
/// variable is set.
pub fn load_class_b_keyring(required: bool) -> Result<Option<Arc<MasterKeyring>>, CryptoError> {
    match MasterKeyring::from_env() {
        Ok(keyring) => Ok(Some(Arc::new(keyring))),
        Err(CryptoError::NoKey) if !required => Ok(None),
        Err(err) => Err(err),
    }
}

/// Converts operator `ClassBConfig` into `CustodyConfig`.
///
/// `max_lease_lifetime` has no hardcoded default: when `max_lease_lifetime_secs` is omitted, it
/// remains `None` (no limit).
pub fn custody_config_from_settings(settings: &ClassBConfig) -> CustodyConfig {
    CustodyConfig {
        max_lease_lifetime: settings.max_lease_lifetime_secs.map(Duration::from_secs),
        ..CustodyConfig::default()
    }
}

/// Converts operator `ConnectProxySettings` into `gateway_runner::ConnectProxyConfig`.
///
/// `max_tunnels`, `max_tunnels_per_app`, and `max_tunnel_age_secs` have NO hardcoded defaults: when
/// omitted, they remain `None` (no limit).
pub fn to_connect_proxy_config(
    settings: &ConnectProxySettings,
) -> Result<ConnectProxyConfig, RunnerWiringError> {
    let defaults = ConnectProxyConfig::default();
    let targets = settings
        .targets
        .iter()
        .map(|target| {
            let kind = match target.kind.trim().to_ascii_lowercase().as_str() {
                "paid_api" => TargetKind::PaidApi,
                "local_model" => TargetKind::LocalModel,
                other => return Err(RunnerWiringError::InvalidTargetKind(other.to_string())),
            };
            Ok(ConnectTarget {
                host: target.host.clone(),
                port: target.port,
                kind,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ConnectProxyConfig {
        enabled: settings.enabled,
        targets,
        connect_timeout_secs: settings
            .connect_timeout_secs
            .unwrap_or(defaults.connect_timeout_secs),
        idle_timeout_secs: settings
            .idle_timeout_secs
            .unwrap_or(defaults.idle_timeout_secs),
        token_recheck_secs: settings.token_recheck_secs,
        max_tunnels: settings.max_tunnels,
        max_tunnels_per_app: settings.max_tunnels_per_app,
        max_tunnel_age_secs: settings.max_tunnel_age_secs,
    })
}

/// Builds the optional allowlisted HTTP `CONNECT` proxy from operator settings.
///
/// Always validates the target allowlist even when `enabled` is `false`, so invalid targets fail
/// at startup rather than only when enabled later.
pub fn build_connect_proxy(
    settings: &ConnectProxySettings,
    app_tokens: Arc<dyn AppTokenStore>,
    drain: DrainController,
) -> Result<Option<ConnectProxy>, RunnerWiringError> {
    let config = to_connect_proxy_config(settings)?;
    Ok(ConnectProxy::new(&config, app_tokens, drain)?)
}

/// Builds the map of all four official CLI binary paths and validates that every path is present
/// and absolute.
pub fn runner_binaries_from_config(
    settings: &ClassBConfig,
) -> Result<BTreeMap<Engine, PathBuf>, RunnerWiringError> {
    let mut binaries = BTreeMap::new();
    for (engine, raw) in [
        (Engine::Agy, settings.agy_bin.as_deref()),
        (Engine::Claude, settings.claude_bin.as_deref()),
        (Engine::Codex, settings.codex_bin.as_deref()),
        (Engine::Grok, settings.grok_bin.as_deref()),
    ] {
        let raw = raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(RunnerWiringError::MissingBinary(engine))?;
        let path = PathBuf::from(raw);
        if path.is_relative() {
            return Err(RunnerWiringError::Runner(RunnerError::RelativeBinary(
                engine,
            )));
        }
        binaries.insert(engine, path);
    }
    Ok(binaries)
}

/// Builds a `RunnerConfig` from operator `ClassBConfig`.
///
/// Requires `scratch_dir` to be configured explicitly as an absolute path and all four official
/// CLI binary paths to be configured as absolute paths.
pub fn runner_config_from_settings(
    settings: &ClassBConfig,
) -> Result<RunnerConfig, RunnerWiringError> {
    let scratch_dir = settings
        .scratch_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(RunnerWiringError::MissingScratchDir)?;
    let scratch_path = PathBuf::from(scratch_dir);
    if scratch_path.is_relative() {
        return Err(RunnerWiringError::RelativeScratchDir);
    }
    let binaries = runner_binaries_from_config(settings)?;
    let mut config = RunnerConfig::new(scratch_path, binaries);
    config.cloud_code_endpoint = settings
        .cloud_code_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(config)
}

/// Validates that the total post-signal shutdown budget covers `stop_grace + RUNNER_SHUTDOWN_OVERHEAD`
/// while reserving `breaker_drain_reserve` for `CircuitBreaker::drain`.
///
/// Returns the dedicated budget allocated to concurrent `Runner::shutdown`.
pub fn validate_class_b_shutdown_budget(
    total_shutdown_budget: Duration,
    stop_grace: Duration,
    breaker_drain_reserve: Duration,
) -> Result<Duration, RunnerWiringError> {
    let min_runner_budget = stop_grace.saturating_add(RUNNER_SHUTDOWN_OVERHEAD);
    let runner_budget = total_shutdown_budget.saturating_sub(breaker_drain_reserve);
    if runner_budget < min_runner_budget {
        return Err(RunnerWiringError::ShutdownGraceTooShort {
            available_secs: runner_budget.as_secs(),
            required_secs: min_runner_budget.as_secs(),
        });
    }
    Ok(runner_budget)
}

struct TrackedLease {
    app_id: String,
    engine: Engine,
    account_id: String,
    expires_at: DateTime<Utc>,
    /// Monotonic counter incremented on every local `renew_lease` update so delayed
    /// reconciliation reads cannot discard a concurrently renewed entry.
    generation: u64,
    /// Active circuit-breaker turn handle; dropped as soon as the lease is aborted so it no
    /// longer counts as an active turn while the abort decision stays enforced until custody
    /// confirms the lease has ended.
    running: Option<RunningTurn>,
    aborted: bool,
}

impl TrackedLease {
    fn is_aborted(&self) -> bool {
        self.aborted
            || self
                .running
                .as_ref()
                .is_some_and(|r| r.abort_token().is_cancelled())
    }

    fn mark_aborted(&mut self) -> Option<RunningTurn> {
        self.aborted = true;
        self.running.take()
    }
}

struct ReconcileCandidate {
    lease_id: String,
    engine: Engine,
    generation: u64,
}

/// Connects the Class B HTTP lease API to [`CircuitBreaker::start`] so tripped apps are refused
/// before any login leaves custody and active leases stay tracked until revoked, expired, or
/// superseded on any replica.
#[derive(Clone)]
pub struct BreakerLeaseGate {
    breaker: CircuitBreaker,
    store: Option<Arc<dyn ClassBStore>>,
    store_timeout: Duration,
    active: Arc<Mutex<HashMap<String, TrackedLease>>>,
}

impl BreakerLeaseGate {
    pub fn new(breaker: CircuitBreaker) -> Self {
        Self {
            breaker,
            store: None,
            store_timeout: CustodyConfig::default().store_timeout,
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_store(breaker: CircuitBreaker, store: Arc<dyn ClassBStore>) -> Self {
        Self {
            breaker,
            store: Some(store),
            store_timeout: CustodyConfig::default().store_timeout,
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the store lookup timeout used during lease reconciliation.
    pub fn with_store_timeout(mut self, timeout: Duration) -> Self {
        self.store_timeout = timeout;
        self
    }

    /// Returns the number of tracked leases that still hold an active [`RunningTurn`].
    pub fn active_count(&self) -> usize {
        if self.store.is_none() {
            self.sweep_expired(Utc::now());
        }
        self.active
            .lock()
            .map(|map| map.values().filter(|entry| entry.running.is_some()).count())
            .unwrap_or(0)
    }

    /// Returns the total number of tracked lease entries, including aborted markers retained
    /// until custody confirms the lease has ended.
    pub fn tracked_count(&self) -> usize {
        self.active.lock().map(|map| map.len()).unwrap_or(0)
    }

    /// Releases [`RunningTurn`] handles for aborted entries and drops entries whose TTL has
    /// expired. Used when no backing [`ClassBStore`] is attached.
    ///
    /// Returns the number of removed entries. Dropped [`RunningTurn`]s are released outside the
    /// mutex lock.
    pub fn sweep_expired(&self, now: DateTime<Utc>) -> usize {
        let mut dropped_entries = Vec::new();
        let mut dropped_turns = Vec::new();
        if let Ok(mut map) = self.active.lock() {
            for entry in map.values_mut() {
                if entry.is_aborted() {
                    if let Some(turn) = entry.mark_aborted() {
                        dropped_turns.push(turn);
                    }
                }
            }
            let expired_ids: Vec<String> = map
                .iter()
                .filter(|(_, entry)| entry.expires_at <= now)
                .map(|(id, _)| id.clone())
                .collect();
            for id in expired_ids {
                if let Some(entry) = map.remove(&id) {
                    dropped_entries.push(entry);
                }
            }
        }
        let removed = dropped_entries.len();
        drop(dropped_turns);
        drop(dropped_entries);
        removed
    }

    /// Reconciles a single candidate lease against `store` within `deadline`.
    ///
    /// Returns `Ok(true)` if the entry was removed, `Ok(false)` if retained, or `Err(())` if
    /// `deadline` elapsed so callers can stop scanning on a stalled store.
    async fn reconcile_one(
        &self,
        store: &Arc<dyn ClassBStore>,
        candidate: &ReconcileCandidate,
        deadline: tokio::time::Instant,
        to_drop: &mut Vec<TrackedLease>,
        dropped_turns: &mut Vec<RunningTurn>,
    ) -> Result<bool, ()> {
        let lease_id = candidate.lease_id.as_str();
        let engine = candidate.engine;
        let observed_gen = candidate.generation;
        let query_started_at = Utc::now();
        let lookup = tokio::time::timeout_at(deadline, store.find_lease(engine, lease_id)).await;
        match lookup {
            Err(_) => {
                tracing::warn!(
                    %lease_id,
                    %engine,
                    timeout_ms = self.store_timeout.as_millis() as u64,
                    "timed out reconciling Class B lease state; keeping tracked entry"
                );
                Err(())
            }
            Ok(Ok(Some(lease))) => {
                if lease.state != gateway_runner::LeaseState::Active {
                    // Ended/revoked leases are permanently closed in custody and cannot be renewed.
                    if let Ok(mut map) = self.active.lock() {
                        if let Some(entry) = map.remove(lease_id) {
                            to_drop.push(entry);
                            return Ok(true);
                        }
                    }
                    return Ok(false);
                }
                if lease.expires_at > query_started_at {
                    // The lease was still live when this read started. Even if `lease.expires_at`
                    // has passed by the time a delayed response arrives, a local or cross-replica
                    // renewal may have committed in the meantime. Retain tracking and update
                    // `expires_at` monotonically; a later reconcile started after `expires_at`
                    // will drop it if it was never renewed.
                    if let Ok(mut map) = self.active.lock() {
                        if let Some(entry) = map.get_mut(lease_id) {
                            if entry.is_aborted() {
                                if let Some(turn) = entry.mark_aborted() {
                                    dropped_turns.push(turn);
                                }
                            }
                            entry.expires_at = entry.expires_at.max(lease.expires_at);
                        }
                    }
                    return Ok(false);
                }
                // `lease.expires_at <= query_started_at`: the lease was already expired before
                // this store read began, so custody could not have renewed it on another replica
                // after `query_started_at`. Also verify no local renewal occurred in parallel.
                if let Ok(mut map) = self.active.lock() {
                    let can_remove = map.get(lease_id).is_some_and(|entry| {
                        entry.generation == observed_gen && entry.expires_at <= lease.expires_at
                    });
                    if can_remove {
                        if let Some(entry) = map.remove(lease_id) {
                            to_drop.push(entry);
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Ok(Ok(None)) => {
                if let Ok(mut map) = self.active.lock() {
                    let can_remove = map
                        .get(lease_id)
                        .is_some_and(|entry| entry.generation == observed_gen);
                    if can_remove {
                        if let Some(entry) = map.remove(lease_id) {
                            to_drop.push(entry);
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    %lease_id,
                    %engine,
                    error = %err,
                    "failed to reconcile Class B lease state; keeping tracked entry"
                );
                Ok(false)
            }
        }
    }

    /// Releases active turns for aborted entries and checks locally expired or aborted entries
    /// against the backing [`ClassBStore`] within `self.store_timeout` before removing them, so
    /// aborted decisions stay enforced until custody confirms end and a stalled store cannot
    /// block unrelated lease admission past the configured store timeout.
    async fn reconcile_expired_or_aborted(&self, now: DateTime<Utc>) -> usize {
        let Some(store) = self.store.as_ref() else {
            return self.sweep_expired(now);
        };
        let mut to_drop = Vec::new();
        let mut dropped_turns = Vec::new();
        let candidates: Vec<ReconcileCandidate> = match self.active.lock() {
            Ok(mut map) => {
                for entry in map.values_mut() {
                    if entry.is_aborted() {
                        if let Some(turn) = entry.mark_aborted() {
                            dropped_turns.push(turn);
                        }
                    }
                }
                map.iter()
                    .filter(|(_, entry)| entry.expires_at <= now || entry.aborted)
                    .map(|(id, entry)| ReconcileCandidate {
                        lease_id: id.clone(),
                        engine: entry.engine,
                        generation: entry.generation,
                    })
                    .collect()
            }
            Err(_) => return 0,
        };
        drop(dropped_turns);
        let mut late_turns = Vec::new();
        let deadline = tokio::time::Instant::now() + self.store_timeout;
        for candidate in &candidates {
            if self
                .reconcile_one(store, candidate, deadline, &mut to_drop, &mut late_turns)
                .await
                .is_err()
            {
                break;
            }
        }
        let removed = to_drop.len();
        drop(late_turns);
        drop(to_drop);
        removed
    }

    /// Reconciles all tracked leases against the backing [`ClassBStore`] before dropping any
    /// locally past-expiry or aborted entry so cross-replica renewals update `expires_at` instead
    /// of losing tracking, aborted leases stay refused until custody ends them, and cross-replica
    /// revokes or `end_active_lease = true` re-enrolments release tracking.
    pub async fn reconcile_leases(&self) -> usize {
        let Some(store) = self.store.as_ref() else {
            return self.sweep_expired(Utc::now());
        };
        let mut dropped_turns = Vec::new();
        let tracked: Vec<ReconcileCandidate> = match self.active.lock() {
            Ok(mut map) => {
                for entry in map.values_mut() {
                    if entry.is_aborted() {
                        if let Some(turn) = entry.mark_aborted() {
                            dropped_turns.push(turn);
                        }
                    }
                }
                map.iter()
                    .map(|(id, entry)| ReconcileCandidate {
                        lease_id: id.clone(),
                        engine: entry.engine,
                        generation: entry.generation,
                    })
                    .collect()
            }
            Err(_) => return 0,
        };
        drop(dropped_turns);
        let mut to_drop = Vec::new();
        let mut late_turns = Vec::new();
        for candidate in &tracked {
            let deadline = tokio::time::Instant::now() + self.store_timeout;
            let _ = self
                .reconcile_one(store, candidate, deadline, &mut to_drop, &mut late_turns)
                .await;
        }
        let removed = to_drop.len();
        drop(late_turns);
        drop(to_drop);
        removed
    }

    fn scope_for(app_id: &str) -> Scope {
        Scope {
            app_id: app_id.to_string(),
            session_id: Some(DEFAULT_CLASS_B_SESSION.to_string()),
            agent_id: None,
        }
    }

    fn breaker_store_denied(err: StoreError) -> LeaseDenied {
        tracing::error!(error = %err, "Class B breaker store failed");
        LeaseDenied {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "breaker_unavailable",
            message: "the runaway circuit breaker backend is temporarily unavailable".to_string(),
        }
    }

    async fn ensure_renewal_allowed(
        &self,
        lease_id: &str,
        app_id: &str,
    ) -> Result<(), LeaseDenied> {
        let now = Utc::now();
        // Check the target entry's abort state and owner BEFORE any sweep so an aborted lease
        // stays refused across repeated renewals, breaker resets, and reconciler ticks until
        // custody confirms it has ended, and one app cannot touch another app's entry.
        let mut is_aborted = false;
        let dropped_turn = self.active.lock().ok().and_then(|mut map| {
            let entry = map.get_mut(lease_id)?;
            if entry.app_id == app_id && entry.is_aborted() {
                is_aborted = true;
                entry.mark_aborted()
            } else {
                None
            }
        });
        drop(dropped_turn);
        if is_aborted {
            return Err(LeaseDenied {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "runaway_blocked",
                message: "runaway circuit breaker aborted this lease".to_string(),
            });
        }
        let scope = Self::scope_for(app_id);
        match self.breaker.check(&scope, now).await {
            Ok(()) => Ok(()),
            Err(MeteringError::Refused(refusal)) => {
                let dropped_turn = self.active.lock().ok().and_then(|mut map| {
                    let entry = map.get_mut(lease_id)?;
                    if entry.app_id == app_id {
                        entry.mark_aborted()
                    } else {
                        None
                    }
                });
                drop(dropped_turn);
                Err(LeaseDenied {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    code: "runaway_blocked",
                    message: refusal.to_string(),
                })
            }
            Err(MeteringError::Store(err)) => Err(Self::breaker_store_denied(err)),
        }
    }
}

struct BreakerLeaseGuard {
    app_id: String,
    active: Arc<Mutex<HashMap<String, TrackedLease>>>,
    running: Option<RunningTurn>,
}

impl LeaseGuard for BreakerLeaseGuard {
    fn attach_lease(
        mut self: Box<Self>,
        lease_id: String,
        engine: Engine,
        account_id: String,
        expires_at: DateTime<Utc>,
    ) {
        if let Some(running) = self.running.take() {
            if let Ok(mut map) = self.active.lock() {
                map.insert(
                    lease_id,
                    TrackedLease {
                        app_id: self.app_id,
                        engine,
                        account_id,
                        expires_at,
                        generation: 0,
                        running: Some(running),
                        aborted: false,
                    },
                );
            }
        }
    }
}

#[async_trait]
impl LeaseGate for BreakerLeaseGate {
    async fn start_lease(
        &self,
        app_id: &str,
        engine: Engine,
    ) -> Result<Box<dyn LeaseGuard>, LeaseDenied> {
        let now = Utc::now();
        let _ = self.reconcile_expired_or_aborted(now).await;
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|err| {
            tracing::error!(error = %err, "failed to generate Class B lease tracking id");
            LeaseDenied {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "rng_error",
                message: "failed to generate lease tracking id".to_string(),
            }
        })?;
        let turn_id = format!("class-b-lease-{engine}-{}", hex::encode(nonce));
        let scope = Self::scope_for(app_id);
        match self.breaker.start(scope, turn_id, None, now).await {
            Ok(running) => Ok(Box::new(BreakerLeaseGuard {
                app_id: app_id.to_string(),
                active: Arc::clone(&self.active),
                running: Some(running),
            })),
            Err(MeteringError::Refused(refusal)) => Err(LeaseDenied {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "runaway_blocked",
                message: refusal.to_string(),
            }),
            Err(MeteringError::Store(err)) => Err(Self::breaker_store_denied(err)),
        }
    }

    async fn check_renew(&self, lease_id: &str, app_id: &str) -> Result<(), LeaseDenied> {
        self.ensure_renewal_allowed(lease_id, app_id).await
    }

    fn renew_lease(&self, lease_id: &str, app_id: &str, new_expires_at: DateTime<Utc>) {
        if let Ok(mut map) = self.active.lock() {
            if let Some(entry) = map.get_mut(lease_id) {
                if entry.app_id == app_id && !entry.is_aborted() {
                    entry.expires_at = entry.expires_at.max(new_expires_at);
                    entry.generation = entry.generation.saturating_add(1);
                }
            }
        }
    }

    fn end_lease(&self, lease_id: &str) {
        let dropped = self
            .active
            .lock()
            .ok()
            .and_then(|mut map| map.remove(lease_id));
        drop(dropped);
    }

    fn account_lease_ids(&self, engine: Engine, account_id: &str) -> Vec<String> {
        self.active
            .lock()
            .map(|map| {
                map.iter()
                    .filter(|(_, entry)| entry.engine == engine && entry.account_id == account_id)
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn reconcile(&self) {
        let _ = self.reconcile_leases().await;
    }
}

/// Default interval for reconciling tracked Class B leases against the backing store.
pub const LEASE_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// Spawns a lightweight background task that periodically reconciles active Class B leases
/// against the backing store until `cancel` fires.
pub fn spawn_lease_reconciler(
    gate: Arc<dyn LeaseGate>,
    interval: Duration,
    cancel: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let interval = if interval.is_zero() {
        tracing::warn!(
            default_secs = LEASE_RECONCILE_INTERVAL.as_secs(),
            "zero Class B lease reconcile interval; falling back to default"
        );
        LEASE_RECONCILE_INTERVAL
    } else {
        interval
    };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate initial tick so startup does not issue a redundant query.
        ticker.tick().await;
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = gate.reconcile() => {}
                    }
                }
            }
        }
    })
}

/// Builds both [`ClassBState`] and the single process-wide [`Runner`] sharing the same
/// [`Custody`], with the Class B lease API wired to `breaker`.
pub fn build_class_b_runtime(
    store: Arc<dyn gateway_runner::ClassBStore>,
    keys: Arc<MasterKeyring>,
    settings: &ClassBConfig,
    app_tokens: Arc<dyn AppTokenStore>,
    admin_token: Option<AdminToken>,
    metrics: Arc<MetricsRegistry>,
    breaker: CircuitBreaker,
) -> Result<(ClassBState, Runner), RunnerWiringError> {
    let custody_config = custody_config_from_settings(settings);
    let store_timeout = custody_config.store_timeout;
    let custody = Custody::new(Arc::clone(&store), keys, custody_config)?;
    let runner_config = runner_config_from_settings(settings)?;
    let runner = Runner::new(custody.clone(), runner_config)?;
    let state = ClassBState {
        custody,
        app_tokens,
        admin_token,
        metrics,
        lease_gate: Some(Arc::new(
            BreakerLeaseGate::with_store(breaker, store).with_store_timeout(store_timeout),
        )),
    };
    Ok((state, runner))
}

/// Builds a [`Scope`] for a Class B turn from request attribution.
pub fn scope_for_class_b_turn(app_id: &str, attribution: &RequestAttribution) -> Scope {
    let session = attribution
        .session
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if attribution.agent.is_none() {
                Some(DEFAULT_CLASS_B_SESSION)
            } else {
                None
            }
        });
    let agent = attribution
        .agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    Scope {
        app_id: app_id.to_string(),
        session_id: session.map(str::to_string),
        agent_id: agent.map(str::to_string),
    }
}

/// Starts circuit-breaker tracking for a Class B turn *before* a login leaves custody, attaches
/// the breaker's abort token as `turn.runaway_abort`, and starts the turn on `runner`.
///
/// Enforces that `app_id` matches `turn.attribution.app_name` so breaker tracking and lease
/// attribution always use the same canonical app identifier. If the runaway circuit is already
/// open, this returns `Err(RunnerTurnError::Breaker(_))` without touching `runner` or leasing a
/// login. If `runner.start` fails afterwards, the `RunningTurn` is dropped and unregistered
/// cleanly.
#[allow(clippy::too_many_arguments)]
pub async fn start_runner_turn(
    runner: &Runner,
    breaker: &CircuitBreaker,
    app_id: &str,
    turn_id: impl Into<String>,
    mut turn: Turn,
    default_project: Option<&str>,
    require_explicit_project: bool,
    now: DateTime<Utc>,
) -> Result<(TurnHandle, RunningTurn), RunnerTurnError> {
    let canonical_app = turn.attribution.app_name.trim().to_string();
    if app_id.trim() != canonical_app {
        return Err(RunnerTurnError::Start(StartError::InvalidTurn(
            "app_id must match turn attribution app_name",
        )));
    }
    turn.attribution
        .resolve_project(default_project, require_explicit_project)?;
    let scope = scope_for_class_b_turn(&canonical_app, &turn.attribution);
    let running = breaker.start(scope, turn_id, None, now).await?;
    turn.runaway_abort = Some(running.abort_token());
    let handle = runner.start(turn)?;
    Ok((handle, running))
}

/// Maximum bytes buffered per Class B runner turn transcript stream (16 MiB).
const MAX_RUNNER_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// Wrapper around [`TurnHandle`] that automatically captures raw runner request/output NDJSON
/// events and usage into [`TranscriptRecorder`] on stream completion or early drop (H7).
pub struct RecordedTurnHandle {
    inner: TurnHandle,
    recorder: TranscriptRecorder,
    turn_id: String,
    attribution: RequestAttribution,
    engine: Engine,
    account_id: Option<String>,
    model: String,
    recorded_at: DateTime<Utc>,
    raw_request_json: Vec<u8>,
    raw_output_bytes: Vec<u8>,
    response_truncated: bool,
    reserved_live_bytes: usize,
    usage: TranscriptUsage,
    status_code: Option<i32>,
    saw_done: bool,
    saw_error: bool,
    flushed: bool,
}

impl RecordedTurnHandle {
    pub fn session_id(&self) -> &str {
        self.inner.session_id()
    }

    pub fn cancel_token(&self) -> tokio_util::sync::CancellationToken {
        self.inner.cancel_token()
    }

    /// Returns the next [`TurnEvent`], recording it to the transcript buffer and flushing to the
    /// forever transcript store when the turn completes.
    pub async fn next(&mut self) -> Option<TurnEvent> {
        let ev = self.inner.next().await;
        match ev {
            Some(event) => {
                match &event.kind {
                    TurnEventKind::Usage { usage } => {
                        self.usage = session_usage_to_transcript(usage);
                    }
                    TurnEventKind::Done { usage, .. } => {
                        self.usage = session_usage_to_transcript(usage);
                        self.status_code = Some(200);
                        self.saw_done = true;
                    }
                    TurnEventKind::Error { .. } => {
                        self.status_code = Some(502);
                        self.saw_error = true;
                    }
                    _ => {}
                }
                if !self.response_truncated {
                    if let Ok(mut line) = serde_json::to_vec(&event) {
                        line.push(b'\n');
                        let remaining =
                            MAX_RUNNER_CAPTURE_BYTES.saturating_sub(self.raw_output_bytes.len());
                        let take = line.len().min(remaining);
                        if take < line.len() {
                            self.response_truncated = true;
                        }
                        if take > 0 {
                            if self
                                .recorder
                                .try_reserve_live_bytes_for_app(&self.attribution.app_name, take)
                            {
                                self.reserved_live_bytes =
                                    self.reserved_live_bytes.saturating_add(take);
                                self.raw_output_bytes.extend_from_slice(&line[..take]);
                            } else {
                                self.response_truncated = true;
                            }
                        }
                    }
                }
                Some(event)
            }
            None => {
                let outcome = self.final_outcome(true);
                self.flush(outcome);
                None
            }
        }
    }

    fn final_outcome(&self, stream_ended: bool) -> &'static str {
        if self.saw_error {
            "error"
        } else if self.saw_done || stream_ended {
            "completed"
        } else {
            "dropped_before_completion"
        }
    }

    fn release_reserved_bytes(&mut self) {
        if self.reserved_live_bytes > 0 {
            self.recorder
                .release_live_bytes_for_app(&self.attribution.app_name, self.reserved_live_bytes);
            self.reserved_live_bytes = 0;
        }
    }

    fn flush(&mut self, outcome: &'static str) {
        if self.flushed {
            return;
        }
        self.flushed = true;
        self.release_reserved_bytes();
        let completed_at = Utc::now();
        let mut raw_response_headers = BTreeMap::new();
        raw_response_headers.insert(
            "x-gateway-transcript-outcome".to_string(),
            vec![outcome.to_string()],
        );
        if self.response_truncated {
            raw_response_headers.insert(
                "x-gateway-transcript-response-truncated".to_string(),
                vec!["true".to_string()],
            );
        }
        let provider = match self.engine {
            Engine::Agy => "gemini",
            Engine::Claude => "anthropic",
            Engine::Codex => "openai",
            Engine::Grok => "xai",
        };
        let latency_ms = completed_at
            .signed_duration_since(self.recorded_at)
            .num_milliseconds()
            .max(0);
        self.recorder.record_background(RawCapture {
            source_record_id: Some(format!(
                "runner:{}:{}:{}",
                self.attribution.app_name,
                self.turn_id,
                random_runner_capture_suffix()
            )),
            usage_ledger_v2_id: None,
            recorded_at: self.recorded_at,
            completed_at: Some(completed_at),
            app_id: self.attribution.app_name.clone(),
            project: self.attribution.project.clone(),
            issue_id: self.attribution.issue.clone(),
            agent_id: self.attribution.agent.clone(),
            session_id: self.attribution.session.clone(),
            provider: provider.to_string(),
            account_id: self.account_id.take(),
            model: self.model.clone(),
            requested_model: Some(self.model.clone()),
            modality: TranscriptModality::Runner,
            track: gateway_core::Track::OAuthOfficialSdkCli
                .as_str()
                .to_string(),
            dialect: TranscriptDialect::RunnerCli,
            http_method: None,
            request_path: Some(format!("runner://{}", self.engine.as_str())),
            request_query: None,
            status_code: self.status_code,
            latency_ms: Some(latency_ms),
            streaming: true,
            usage: self.usage,
            raw_request_headers: BTreeMap::new(),
            raw_response_headers,
            raw_request_body: Some(std::mem::take(&mut self.raw_request_json)),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(std::mem::take(&mut self.raw_output_bytes)),
            raw_response_content_type: Some("application/x-ndjson".to_string()),
        });
    }
}

impl Drop for RecordedTurnHandle {
    fn drop(&mut self) {
        if !self.flushed {
            let outcome = self.final_outcome(false);
            self.flush(outcome);
        } else {
            self.release_reserved_bytes();
        }
    }
}

fn random_runner_capture_suffix() -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

fn session_usage_to_transcript(usage: &SessionUsage) -> TranscriptUsage {
    TranscriptUsage {
        input_tokens: usage.input_tokens as i64,
        output_tokens: usage.output_tokens as i64,
        cache_read_tokens: usage.cache_read_tokens as i64,
        cache_write_tokens: usage.cache_write_tokens as i64,
        reasoning_tokens: usage.reasoning_tokens as i64,
        ..TranscriptUsage::default()
    }
}

/// Starts a Class B runner turn via [`start_runner_turn`] and wraps the returned handle in
/// [`RecordedTurnHandle`] so raw prompt/CLI events and normalised transcripts are always persisted.
#[allow(clippy::too_many_arguments)]
pub async fn start_runner_turn_recorded(
    runner: &Runner,
    breaker: &CircuitBreaker,
    recorder: &TranscriptRecorder,
    app_id: &str,
    turn_id: impl Into<String>,
    mut turn: Turn,
    default_project: Option<&str>,
    require_explicit_project: bool,
    now: DateTime<Utc>,
) -> Result<(RecordedTurnHandle, RunningTurn), RunnerTurnError> {
    let turn_id_str = turn_id.into();
    // Resolve project BEFORE cloning attribution so recorded transcripts never persist project = None.
    turn.attribution
        .resolve_project(default_project, require_explicit_project)?;
    let attribution = turn.attribution.clone();
    let engine = turn.engine;
    let account_id = turn.account_id.clone();
    let model = turn.model.clone();
    let raw_request_json = serde_json::to_vec(&serde_json::json!({
        "engine": engine.as_str(),
        "model": model,
        "prompt": turn.prompt,
        "account_id": account_id,
    }))
    .unwrap_or_default();
    let (handle, running) = start_runner_turn(
        runner,
        breaker,
        app_id,
        turn_id_str.clone(),
        turn,
        default_project,
        require_explicit_project,
        now,
    )
    .await?;
    Ok((
        RecordedTurnHandle {
            inner: handle,
            recorder: recorder.clone(),
            turn_id: turn_id_str,
            attribution,
            engine,
            account_id,
            model,
            recorded_at: now,
            raw_request_json,
            raw_output_bytes: Vec::new(),
            response_truncated: false,
            reserved_live_bytes: 0,
            usage: TranscriptUsage::default(),
            status_code: None,
            saw_done: false,
            saw_error: false,
            flushed: false,
        },
        running,
    ))
}

/// Records a completed Class B runner turn (both raw CLI request/output and normalised record)
/// into the gateway's forever transcript store.
#[allow(clippy::too_many_arguments)]
pub fn record_runner_transcript(
    recorder: &TranscriptRecorder,
    turn_id: &str,
    attribution: &RequestAttribution,
    engine: Engine,
    account_id: Option<String>,
    model: String,
    status_code: Option<i32>,
    recorded_at: DateTime<Utc>,
    completed_at: DateTime<Utc>,
    raw_request_json: Vec<u8>,
    raw_output_bytes: Vec<u8>,
    usage: TranscriptUsage,
) {
    let provider = match engine {
        Engine::Agy => "gemini",
        Engine::Claude => "anthropic",
        Engine::Codex => "openai",
        Engine::Grok => "xai",
    };
    let latency_ms = completed_at
        .signed_duration_since(recorded_at)
        .num_milliseconds()
        .max(0);
    recorder.record_background(RawCapture {
        source_record_id: Some(format!(
            "runner:{}:{turn_id}:{}",
            attribution.app_name,
            random_runner_capture_suffix()
        )),
        usage_ledger_v2_id: None,
        recorded_at,
        completed_at: Some(completed_at),
        app_id: attribution.app_name.clone(),
        project: attribution.project.clone(),
        issue_id: attribution.issue.clone(),
        agent_id: attribution.agent.clone(),
        session_id: attribution.session.clone(),
        provider: provider.to_string(),
        account_id,
        model: model.clone(),
        requested_model: Some(model),
        modality: TranscriptModality::Runner,
        track: gateway_core::Track::OAuthOfficialSdkCli
            .as_str()
            .to_string(),
        dialect: TranscriptDialect::RunnerCli,
        http_method: None,
        request_path: Some(format!("runner://{}", engine.as_str())),
        request_query: None,
        status_code,
        latency_ms: Some(latency_ms),
        streaming: true,
        usage,
        raw_request_headers: BTreeMap::new(),
        raw_response_headers: BTreeMap::new(),
        raw_request_body: Some(raw_request_json),
        raw_request_content_type: Some("application/json".to_string()),
        raw_response_body: Some(raw_output_bytes),
        raw_response_content_type: Some("application/x-ndjson".to_string()),
    });
}

/// Classifies an upstream request path and judges whether an account cooldown or failover applies.
///
/// Only `RouteClass::Model` calls can ever produce a `CooldownOrder`; metadata (`Side`), gateway
/// (`Serve`), and account (`Account`) calls always return `Verdict { failover: false, cooldown: None }`.
pub fn classify_and_judge_cooldown(
    policy: &CooldownPolicy,
    method: &str,
    path: &str,
    engine: Engine,
    account_id: &str,
    status: u16,
    retry_after: Option<Duration>,
) -> Result<Verdict, UnsafePath> {
    let class = RouteClass::classify(method, path)?;
    let signal = AccountSignal::from_status(status, retry_after);
    Ok(policy.judge(class, engine, account_id, signal))
}

/// Inputs for [`report_pool_failure_for_route`].
pub struct RouteFailureReport<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub engine: Engine,
    pub account: &'a AccountRef,
    pub model: Option<&'a str>,
    pub status: u16,
    pub retry_after: Option<Duration>,
    pub sent_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

/// Applies `gateway-runner`'s route-class cooldown rule before reporting a failure to
/// `gateway-pools`.
///
/// Guarantees that metadata (`Side`), gateway (`Serve`), and account (`Account`) calls cannot rest
/// an account in the pool scheduler, and aligns the stored cooldown duration with
/// `CooldownPolicy::judge` across 401, 429, and 5xx verdicts.
pub async fn report_pool_failure_for_route(
    scheduler: &PoolScheduler,
    policy: &CooldownPolicy,
    report: RouteFailureReport<'_>,
) -> Result<Verdict, RouteCooldownError> {
    let class = RouteClass::classify(report.method, report.path)?;
    let signal = AccountSignal::from_status(report.status, report.retry_after);
    let verdict = policy.judge(class, report.engine, &report.account.id, signal);
    let Some(order) = verdict.cooldown.as_ref() else {
        return Ok(verdict);
    };
    let kind = match signal {
        AccountSignal::RateLimited { .. } => FailureKind::RateLimited,
        AccountSignal::AuthFailed => FailureKind::Unauthorized,
        AccountSignal::ServerError => FailureKind::ServerError,
        AccountSignal::Healthy | AccountSignal::ClientError => return Ok(verdict),
    };
    let retry_at = Some(report.now + order.duration());
    scheduler
        .report_failure(
            &Failure {
                account: report.account.clone(),
                model: report.model.map(str::to_string),
                kind,
                retry_at,
                sent_at: report.sent_at,
            },
            report.now,
        )
        .await?;
    Ok(verdict)
}

/// Waits for `runner.shutdown()` within `budget`. Returns `true` if all turns stopped and stored
/// any refreshed logins before the budget elapsed. A zero budget immediately returns `false`.
pub async fn shutdown_runner_bounded(runner: &Runner, budget: Duration) -> bool {
    if budget.is_zero() {
        return false;
    }
    tokio::time::timeout(budget, runner.shutdown())
        .await
        .is_ok()
}

/// Errors that can occur while wiring Class B custody, the runner, or the CONNECT proxy.
#[derive(Debug, thiserror::Error)]
pub enum RunnerWiringError {
    #[error(
        "Class B is enabled, but class_b.scratch_dir (or GATEWAY_CLASS_B_SCRATCH_DIR) is not set"
    )]
    MissingScratchDir,
    #[error("Class B scratch_dir must be an absolute path")]
    RelativeScratchDir,
    #[error("Class B is enabled, but no absolute binary path is configured for {0}")]
    MissingBinary(Engine),
    #[error(
        "Class B shutdown budget ({available_secs}s) is shorter than stop_grace + persistence overhead ({required_secs}s); increase shutdown_grace_secs"
    )]
    ShutdownGraceTooShort {
        available_secs: u64,
        required_secs: u64,
    },
    #[error(
        "invalid connect_proxy target kind \"{0}\" (expected \"paid_api\" or \"local_model\")"
    )]
    InvalidTargetKind(String),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    ClassB(#[from] ClassBError),
    #[error(transparent)]
    Runner(#[from] RunnerError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

/// Errors returned by [`start_runner_turn`].
#[derive(Debug, thiserror::Error)]
pub enum RunnerTurnError {
    #[error(transparent)]
    Attribution(#[from] gateway_core::AttributionError),
    #[error(transparent)]
    Breaker(#[from] MeteringError),
    #[error(transparent)]
    Start(#[from] StartError),
}

/// Errors returned by [`report_pool_failure_for_route`].
#[derive(Debug, thiserror::Error)]
pub enum RouteCooldownError {
    #[error(transparent)]
    UnsafePath(#[from] UnsafePath),
    #[error(transparent)]
    Store(#[from] StoreError),
}
