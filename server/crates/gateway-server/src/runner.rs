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
    AccountSignal, ClassBError, ClassBState, ConnectProxy, ConnectProxyConfig, ConnectTarget,
    CooldownPolicy, CryptoError, Custody, CustodyConfig, Engine, LeaseDenied, LeaseGate,
    LeaseGuard, MasterKeyring, PolicyError, RouteClass, Runner, RunnerConfig, RunnerError,
    StartError, TargetKind, Turn, TurnHandle, UnsafePath, Verdict,
};
use gateway_store::{AppTokenStore, StoreError};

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

/// Connects the Class B HTTP lease API to [`CircuitBreaker::start`] so tripped apps are refused
/// before any login leaves custody and active leases stay tracked until revoked.
#[derive(Clone)]
pub struct BreakerLeaseGate {
    breaker: CircuitBreaker,
    active: Arc<Mutex<HashMap<String, RunningTurn>>>,
}

impl BreakerLeaseGate {
    pub fn new(breaker: CircuitBreaker) -> Self {
        Self {
            breaker,
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.lock().map(|map| map.len()).unwrap_or(0)
    }
}

struct BreakerLeaseGuard {
    active: Arc<Mutex<HashMap<String, RunningTurn>>>,
    running: Option<RunningTurn>,
}

impl LeaseGuard for BreakerLeaseGuard {
    fn attach_lease(mut self: Box<Self>, lease_id: String) {
        if let Some(running) = self.running.take() {
            if let Ok(mut map) = self.active.lock() {
                map.insert(lease_id, running);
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
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|err| LeaseDenied {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "rng_error",
            message: format!("failed to generate lease tracking id: {err}"),
        })?;
        let turn_id = format!("class-b-lease-{engine}-{}", hex::encode(nonce));
        let scope = Scope {
            app_id: app_id.to_string(),
            session_id: Some(DEFAULT_CLASS_B_SESSION.to_string()),
            agent_id: None,
        };
        match self.breaker.start(scope, turn_id, None, Utc::now()).await {
            Ok(running) => Ok(Box::new(BreakerLeaseGuard {
                active: Arc::clone(&self.active),
                running: Some(running),
            })),
            Err(MeteringError::Refused(refusal)) => Err(LeaseDenied {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "runaway_blocked",
                message: refusal.to_string(),
            }),
            Err(MeteringError::Store(err)) => Err(LeaseDenied {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "breaker_unavailable",
                message: err.to_string(),
            }),
        }
    }

    fn end_lease(&self, lease_id: &str) {
        if let Ok(mut map) = self.active.lock() {
            map.remove(lease_id);
        }
    }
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
    let custody = Custody::new(store, keys, custody_config_from_settings(settings))?;
    let runner_config = runner_config_from_settings(settings)?;
    let runner = Runner::new(custody.clone(), runner_config)?;
    let state = ClassBState {
        custody,
        app_tokens,
        admin_token,
        metrics,
        lease_gate: Some(Arc::new(BreakerLeaseGate::new(breaker))),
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
pub async fn start_runner_turn(
    runner: &Runner,
    breaker: &CircuitBreaker,
    app_id: &str,
    turn_id: impl Into<String>,
    mut turn: Turn,
    now: DateTime<Utc>,
) -> Result<(TurnHandle, RunningTurn), RunnerTurnError> {
    let canonical_app = turn.attribution.app_name.trim();
    if app_id.trim() != canonical_app {
        return Err(RunnerTurnError::Start(StartError::InvalidTurn(
            "app_id must match turn attribution app_name",
        )));
    }
    let scope = scope_for_class_b_turn(canonical_app, &turn.attribution);
    let running = breaker.start(scope, turn_id, None, now).await?;
    turn.runaway_abort = Some(running.abort_token());
    let handle = runner.start(turn)?;
    Ok((handle, running))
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
