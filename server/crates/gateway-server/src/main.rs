#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_core::{AdminToken, GatewayConfig};
use gateway_metering::{CircuitBreaker, Meter, PostgresMeteringStore, PriceCatalog, RunawayLimits};
use gateway_server::serve::serve;
use gateway_server::{
    build_router, drain_breaker_bounded, spawn_metering_background_tasks, AppState,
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

    let mut state = AppState::new(config).with_admin_token(admin_token);
    if let Some(database_url) = database_url {
        let pg = Arc::new(PostgresStore::from_url(&database_url)?);
        pg.run_migrations().await?;
        info!("connected to Postgres store and applied core migrations");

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
            .with_metering(meter, breaker, report_store);
    } else {
        eprintln!(
            "WARNING: DATABASE_URL is not set; using ephemeral in-memory store (app tokens and usage ledger will be lost on restart)"
        );
        warn!(
            "DATABASE_URL is not set; using ephemeral in-memory store (app tokens and usage ledger will be lost on restart)"
        );
        let mem = Arc::new(InMemoryStore::new());
        state = state.with_stores(mem.clone(), mem);
    }

    let drain = state.drain.clone();
    let breaker = state.breaker.clone();
    let meter = state.meter.clone();
    let stream_cancel = state.stream_cancel.clone();
    let watch_cancel = CancellationToken::new();
    // Keep abandonment threshold well past total upstream + request/response timeouts so live
    // slow turns are not reaped prematurely (M2).
    let abandoned_after = Duration::from_secs(
        u64::from(limits.upstream_total_timeout_secs)
            .saturating_add(u64::from(limits.body_read_timeout_secs))
            .saturating_add(u64::from(limits.response_write_timeout_secs))
            .saturating_add(300),
    )
    .max(Duration::from_secs(600));
    let watch_handle = spawn_metering_background_tasks(
        breaker.clone(),
        meter,
        watch_cancel.clone(),
        ABANDONED_REAP_INTERVAL,
        abandoned_after,
    );

    let app = build_router(state);

    let listener = TcpListener::bind(addr).await?;
    info!(
        %addr,
        admin_ui_enabled,
        upstream_count,
        shutdown_grace_secs = shutdown_grace.as_secs(),
        "agent-gateway server listening"
    );

    let (shutdown_started_tx, shutdown_started_rx) = oneshot::channel::<()>();
    let mut serve = std::pin::pin!(serve(
        listener,
        app,
        &limits,
        shutdown_signal(drain, shutdown_started_tx),
    ));

    let mut shutdown_started_at = None;
    tokio::select! {
        () = &mut serve => {}
        _ = shutdown_started_rx => {
            shutdown_started_at = Some(Instant::now());
            // Reserve a small budget for breaker drain after HTTP serving stops.
            let http_budget = shutdown_grace.saturating_sub(MAX_BREAKER_DRAIN_BUDGET);
            if tokio::time::timeout(http_budget, &mut serve).await.is_err() {
                warn!(
                    http_budget_secs = http_budget.as_secs(),
                    "HTTP shutdown budget exceeded with open connections; cancelling active streams"
                );
                // Cancel remaining active proxy streams so their turns settle cleanly before
                // CircuitBreaker::drain() runs (M4).
                stream_cancel.cancel();
            }
        }
    }

    // Ensure any remaining streaming turns are cancelled before draining the circuit breaker (M4).
    stream_cancel.cancel();

    // Stop CircuitBreaker::watch and abandoned-reservation reaper promptly after HTTP stops.
    watch_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), watch_handle).await;

    // Drain any in-flight breaker settlements within the remaining grace period.
    let breaker_budget = shutdown_started_at.map_or(MAX_BREAKER_DRAIN_BUDGET, |started| {
        shutdown_grace
            .saturating_sub(started.elapsed())
            .min(MAX_BREAKER_DRAIN_BUDGET)
    });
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
    shutdown_started_tx: oneshot::Sender<()>,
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

    let _ = shutdown_started_tx.send(());

    let drained_cleanly = drain.run_graceful_drain().await;
    if drained_cleanly {
        info!("graceful drain completed with zero inflight requests");
    } else {
        warn!("graceful drain timed out with inflight requests remaining");
    }
}
