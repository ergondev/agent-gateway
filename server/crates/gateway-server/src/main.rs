#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_core::{AdminToken, GatewayConfig};
use gateway_metering::{CircuitBreaker, Meter, PostgresMeteringStore, PriceCatalog, RunawayLimits};
use gateway_pools::{EnvelopeKeys, PostgresPoolStore};
use gateway_server::serve::serve;
use gateway_server::{
    build_router, compute_shutdown_budgets, drain_breaker_bounded, persist_unstored_refreshes,
    recover_unstored_refreshes, resolve_replica_id_from_env, spawn_metering_background_tasks,
    spawn_pool_maintenance, AppState, DelegatedTokenRefresher, PoolRuntime,
    DEFAULT_MAINTENANCE_INTERVAL, ENV_UNSTORED_REFRESH_PATH,
};
use gateway_store::{create_pool, InMemoryStore, PostgresOptions, PostgresStore};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Dedicated pool size for live metering admissions, raises, settlements, and circuit breaker.
const METERING_POOL_MAX_SIZE: usize = 16;
/// Separate small pool strictly for read-only admin usage reports so slow reports never block
/// live admissions or circuit-breaker checks (H2 / PR #14 M1).
const REPORT_POOL_MAX_SIZE: usize = 4;
/// Breaker background concurrency strictly below `METERING_POOL_MAX_SIZE` (3 semaphores * 4 = 12 < 16).
const BREAKER_MAX_CONCURRENCY: usize = 4;
/// Explicit Postgres statement timeout shorter than the store answer timeout.
const METERING_STATEMENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Explicit Postgres lock timeout so contended writes fail fast.
const METERING_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Store answer timeout (must exceed `METERING_STATEMENT_TIMEOUT`).
const METERING_ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// How often this replica reaps abandoned reservations left open by crashed replicas (PR #14 M2).
const ABANDONED_REAP_INTERVAL: Duration = Duration::from_secs(60);
/// Upper bound on `CircuitBreaker::drain` after HTTP serving stops, keeping total shutdown
/// well inside Kubernetes's 30s default termination grace period.
const MAX_BREAKER_DRAIN_BUDGET: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let mut config = match std::env::var("GATEWAY_CONFIG_PATH") {
        Ok(path) if !path.trim().is_empty() => GatewayConfig::from_file(path)?,
        _ => GatewayConfig::default(),
    };
    config.apply_env_overrides()?;
    config.validate()?;

    let addr: SocketAddr = config.bind_addr.parse()?;
    let admin_ui_enabled = config.admin_ui_enabled;
    let upstream_count = config.enabled_upstream_count();
    let shutdown_grace = Duration::from_secs(config.shutdown_grace_secs);
    let shutdown_budgets = compute_shutdown_budgets(shutdown_grace);
    let (effective_drain_delay, effective_drain_inflight) = shutdown_budgets.effective_http_drain(
        Duration::from_secs(config.drain_delay_secs),
        Duration::from_secs(config.drain_inflight_secs),
    );
    config.drain_delay_secs = effective_drain_delay.as_secs();
    config.drain_inflight_secs = effective_drain_inflight.as_secs();
    let limits = config.limits.clone();

    let admin_token = AdminToken::from_env();
    if admin_token.is_none() {
        warn!("GATEWAY_ADMIN_TOKEN is not set; /v1/admin/* routes will fail closed with 503");
    }

    let database_url = std::env::var("DATABASE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let has_track_a_upstreams = config
        .upstreams
        .iter()
        .any(|u| u.enabled && u.track == gateway_core::Track::DirectHttp);
    if has_track_a_upstreams && database_url.is_none() && admin_token.is_none() {
        return Err(
            "refusing to start: Track A direct_http upstreams are configured without app auth (set DATABASE_URL or GATEWAY_ADMIN_TOKEN)"
                .into(),
        );
    }

    let replica_id = resolve_replica_id_from_env(config.replica_id.as_deref());
    let envelope_keys = EnvelopeKeys::from_env()?.map(Arc::new);
    let refresher = Arc::new(DelegatedTokenRefresher::new());
    if refresher.is_empty() {
        info!(
            "OAuth token refresh is inactive: no provider refresh adapters are registered yet (populated by gateway-runner integration)"
        );
    }
    let unstored_fallback_path: Option<PathBuf> = std::env::var(ENV_UNSTORED_REFRESH_PATH)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let mut state = AppState::new(config).with_admin_token(admin_token);
    // Validate VoiceGateway construction (API keys, headers, base URLs) before running
    // database migrations so invalid voice configs fail cleanly instead of panicking in
    // build_router.
    gateway_server::voice::build_voice_gateway(&state)?;
    if let Some(database_url) = database_url {
        let pg = Arc::new(PostgresStore::from_url(&database_url)?);
        pg.run_migrations().await?;
        let pg_pools = Arc::new(PostgresPoolStore::from_pool(pg.pool().clone()));
        pg_pools.run_migrations().await?;
        info!(
            replica = %replica_id,
            "connected to Postgres store and applied gateway and pool migrations"
        );
        if envelope_keys.is_none() {
            warn!(
                "GATEWAY_ENVELOPE_KEYS is not set; credential encryption and background OAuth refresh are disabled"
            );
        }
        let pool_runtime =
            PoolRuntime::from_postgres(pg_pools, replica_id.clone(), envelope_keys, refresher);

        // Dedicated pool for live metering admissions/settlements (M1).
        let metering_opts = PostgresOptions {
            max_size: Some(METERING_POOL_MAX_SIZE),
            statement_timeout: Some(METERING_STATEMENT_TIMEOUT),
            lock_timeout: Some(METERING_LOCK_TIMEOUT),
            ..PostgresOptions::default()
        };
        let metering_pool = create_pool(&database_url, &metering_opts)?;
        let metering_store = Arc::new(
            PostgresMeteringStore::from_pool(metering_pool)
                .with_answer_timeout(METERING_ANSWER_TIMEOUT),
        );
        metering_store.run_migrations().await?;
        info!("applied metering migration 0004");

        // Separate small pool strictly for read-only admin usage reports (H2 / PR #14 M1).
        let report_opts = PostgresOptions {
            max_size: Some(REPORT_POOL_MAX_SIZE),
            statement_timeout: Some(METERING_STATEMENT_TIMEOUT),
            lock_timeout: Some(METERING_LOCK_TIMEOUT),
            ..PostgresOptions::default()
        };
        let report_pool = create_pool(&database_url, &report_opts)?;
        let report_store = Arc::new(
            PostgresMeteringStore::from_pool(report_pool)
                .with_answer_timeout(METERING_ANSWER_TIMEOUT),
        );
        // CircuitBreaker runs on the live metering pool so saturated admin reports never block
        // `Meter::admit`. Concurrency cap stays strictly below `METERING_POOL_MAX_SIZE`.
        let breaker = CircuitBreaker::with_max_concurrency(
            metering_store.clone(),
            RunawayLimits::default(),
            BREAKER_MAX_CONCURRENCY,
        );
        let meter = Meter::new(PriceCatalog::default(), metering_store, breaker.clone());
        state = state
            .with_stores(pg.clone(), pg)
            .with_pool_runtime(pool_runtime)
            .with_metering(meter, breaker, report_store);
    } else {
        eprintln!(
            "WARNING: DATABASE_URL is not set; using ephemeral in-memory store (app tokens, pools, and usage ledger will be lost on restart)"
        );
        warn!(
            "DATABASE_URL is not set; using ephemeral in-memory store (app tokens, pools, and usage ledger will be lost on restart)"
        );
        let mem = Arc::new(InMemoryStore::new());
        let keys = match envelope_keys {
            Some(keys) => keys,
            None => Arc::new(EnvelopeKeys::ephemeral()?),
        };
        let pool_runtime = PoolRuntime::in_memory(replica_id.clone(), Some(keys), refresher);
        state = state
            .with_stores(mem.clone(), mem)
            .with_pool_runtime(pool_runtime);
    }

    let refresh_manager = state.pool_runtime.refresh_manager();
    if let (Some(manager), Some(path)) = (
        refresh_manager.as_deref(),
        unstored_fallback_path.as_deref(),
    ) {
        recover_unstored_refreshes(manager, path).await;
    }

    let shutdown_cancel = CancellationToken::new();
    let drain = state.drain.clone();
    let breaker = state.breaker.clone();
    let meter = state.meter.clone();
    let stream_cancel = state.stream_cancel.clone();
    let watch_cancel = CancellationToken::new();
    // Keep abandonment threshold well past total upstream + request/response timeouts and the
    // configured voice max_session_secs so live slow turns and voice sessions are not reaped
    // prematurely (M2 / B1).
    let abandoned_after = abandoned_after_for_config(&state.config);
    let watch_handle = spawn_metering_background_tasks(
        breaker.clone(),
        meter,
        watch_cancel.clone(),
        ABANDONED_REAP_INTERVAL,
        abandoned_after,
    );
    let maintenance = spawn_pool_maintenance(
        state.pool_runtime.affinity_store(),
        refresh_manager.clone(),
        DEFAULT_MAINTENANCE_INTERVAL,
        shutdown_cancel.clone(),
    );
    let app = build_router(state);

    let listener = TcpListener::bind(addr).await?;
    info!(
        %addr,
        admin_ui_enabled,
        upstream_count,
        shutdown_grace_secs = shutdown_grace.as_secs(),
        shutdown_budget_secs = shutdown_budgets.total.as_secs(),
        "agent-gateway server listening"
    );

    let (shutdown_started_tx, shutdown_started_rx) = oneshot::channel::<Instant>();
    let mut serve = std::pin::pin!(serve(
        listener,
        app,
        &limits,
        shutdown_signal(drain.clone(), shutdown_cancel.clone(), shutdown_started_tx),
    ));

    let shutdown_start = tokio::select! {
        () = &mut serve => Instant::now(),
        started = shutdown_started_rx => {
            let started = started.unwrap_or_else(|_| Instant::now());
            if tokio::time::timeout(shutdown_budgets.serve, &mut serve).await.is_err() {
                warn!(
                    serve_budget_secs = shutdown_budgets.serve.as_secs(),
                    "HTTP shutdown budget exceeded with open connections; cancelling active streams and proceeding to cleanup"
                );
                // Cancel remaining active proxy and voice streams so their turns settle cleanly before
                // CircuitBreaker::drain() runs (M4). `run_graceful_drain` normally enters
                // `DrainingInflight` first; call it here as an idempotent safeguard in case `serve`
                // timed out while `drain_delay` was still elapsing.
                stream_cancel.cancel();
                drain.begin_inflight_drain();
                const MAX_STREAM_SETTLE_BUDGET: Duration = Duration::from_secs(2);
                let settle_budget = (started + shutdown_budgets.total)
                    .saturating_duration_since(Instant::now())
                    .min(MAX_STREAM_SETTLE_BUDGET);
                if settle_budget > Duration::ZERO
                    && tokio::time::timeout(settle_budget, &mut serve)
                        .await
                        .is_err()
                {
                    warn!(
                        settle_budget_ms = settle_budget.as_millis(),
                        "active streams did not finish settling within bounded wait after cancel"
                    );
                }
            }
            started
        }
    };

    let shutdown_deadline = shutdown_start + shutdown_budgets.total;
    let remaining = || shutdown_deadline.saturating_duration_since(Instant::now());

    let maint_budget = shutdown_budgets.maintenance.min(remaining());
    let _ = maintenance.shutdown(maint_budget).await;

    if let Some(refresh_manager) = refresh_manager {
        let drain_budget = shutdown_budgets.refresh_drain_budget(remaining());
        let drained = refresh_manager.drain(drain_budget).await;
        if !drained.unstored.is_empty() {
            let persist_budget = remaining();
            let report = persist_unstored_refreshes(
                refresh_manager.as_ref(),
                &drained.unstored,
                persist_budget,
                unstored_fallback_path.as_deref(),
            )
            .await;
            if !report.lost.is_empty() {
                warn!(
                    lost_accounts = ?report.lost,
                    stored_accounts = ?report.stored_in_pool_store,
                    fallback_accounts = ?report.written_to_fallback,
                    "shutdown completed with unpersisted OAuth refresh results"
                );
            }
        }
        if !drained.unfinished.is_empty() {
            warn!(
                unfinished_count = drained.unfinished.len(),
                unfinished_accounts = ?drained.unfinished,
                "OAuth refresh drain finished with unfinished in-flight refreshes"
            );
        } else if drained.unstored.is_empty() {
            info!("OAuth refresh manager drained cleanly");
        }
    }

    // Ensure any remaining streaming turns are cancelled before draining the circuit breaker (M4).
    stream_cancel.cancel();

    // Stop CircuitBreaker::watch and abandoned-reservation reaper promptly after HTTP stops.
    watch_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), watch_handle).await;

    // Drain any in-flight breaker settlements within the remaining grace period.
    let breaker_budget = remaining().min(MAX_BREAKER_DRAIN_BUDGET);
    if breaker_budget > Duration::ZERO && !drain_breaker_bounded(&breaker, breaker_budget).await {
        warn!(
            breaker_budget_secs = breaker_budget.as_secs(),
            "circuit breaker drain timed out before exit"
        );
    }

    info!("agent-gateway server stopped");
    Ok(())
}

async fn shutdown_signal(
    drain: gateway_core::DrainController,
    cancel: CancellationToken,
    shutdown_started_tx: oneshot::Sender<Instant>,
) {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT, starting 3-phase graceful drain"),
        _ = terminate => info!("received SIGTERM, starting 3-phase graceful drain"),
    }

    // Cancel background pool maintenance immediately on signal so no new refresh/purge cycles start
    // while HTTP connections drain.
    cancel.cancel();
    let _ = shutdown_started_tx.send(Instant::now());

    let drained_cleanly = drain.run_graceful_drain().await;
    if drained_cleanly {
        info!("graceful drain completed with zero inflight requests");
    } else {
        warn!("graceful drain timed out with inflight requests remaining");
    }
}

fn abandoned_after_for_config(config: &GatewayConfig) -> Duration {
    let text_timeout_secs = u64::from(config.limits.upstream_total_timeout_secs)
        .saturating_add(u64::from(config.limits.body_read_timeout_secs))
        .saturating_add(u64::from(config.limits.response_write_timeout_secs));
    let voice_timeout_secs = config
        .voice
        .as_ref()
        .map_or(0, |voice| voice.limits.max_session_secs);
    Duration::from_secs(
        text_timeout_secs
            .max(voice_timeout_secs)
            .saturating_add(300),
    )
    .max(Duration::from_secs(600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_core::{VoiceConfig, VoiceLimitsConfig};

    fn test_voice_limits(max_session_secs: u64) -> VoiceLimitsConfig {
        VoiceLimitsConfig {
            max_request_bytes: 65_536,
            max_upload_bytes: 1_048_576,
            max_response_bytes: 1_048_576,
            max_frame_bytes: 65_536,
            max_message_bytes: 65_536,
            max_concurrent: 16,
            max_concurrent_per_app: 4,
            connect_timeout_secs: 5,
            response_timeout_secs: 30,
            idle_timeout_secs: 60,
            request_timeout_secs: 30,
            max_session_secs,
            max_messages_per_second: 50,
            budget_step_secs: 5,
        }
    }

    #[test]
    fn abandoned_after_covers_voice_max_session_secs() {
        let mut config = GatewayConfig::default();
        config.limits.upstream_total_timeout_secs = 60;
        config.limits.body_read_timeout_secs = 30;
        config.limits.response_write_timeout_secs = 30;
        config.voice = Some(VoiceConfig {
            limits: test_voice_limits(7_200),
            routes: Vec::new(),
            public_headers: Vec::new(),
        });

        assert_eq!(
            abandoned_after_for_config(&config),
            Duration::from_secs(7_200 + 300)
        );
    }

    #[test]
    fn abandoned_after_uses_text_budget_when_larger_and_floors_at_600s() {
        let mut config = GatewayConfig::default();
        config.limits.upstream_total_timeout_secs = 600;
        config.limits.body_read_timeout_secs = 60;
        config.limits.response_write_timeout_secs = 60;
        config.voice = Some(VoiceConfig {
            limits: test_voice_limits(120),
            routes: Vec::new(),
            public_headers: Vec::new(),
        });
        assert_eq!(
            abandoned_after_for_config(&config),
            Duration::from_secs(600 + 60 + 60 + 300)
        );

        config.limits.upstream_total_timeout_secs = 30;
        config.limits.body_read_timeout_secs = 10;
        config.limits.response_write_timeout_secs = 10;
        config.voice = None;
        assert_eq!(
            abandoned_after_for_config(&config),
            Duration::from_secs(600)
        );
    }
}
