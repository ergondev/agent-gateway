#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_core::{AdminToken, GatewayConfig};
use gateway_pools::{EnvelopeKeys, PostgresPoolStore};
use gateway_server::serve::serve;
use gateway_server::{
    build_router, compute_shutdown_budgets, persist_unstored_refreshes, recover_unstored_refreshes,
    resolve_replica_id_from_env, spawn_pool_maintenance, AppState, DelegatedTokenRefresher,
    PoolRuntime, DEFAULT_MAINTENANCE_INTERVAL, ENV_UNSTORED_REFRESH_PATH,
};
use gateway_store::{InMemoryStore, PostgresStore};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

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
        state = state
            .with_stores(pg.clone(), pg)
            .with_pool_runtime(pool_runtime);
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
        shutdown_signal(drain, shutdown_cancel.clone(), shutdown_started_tx),
    ));

    let shutdown_start = tokio::select! {
        () = &mut serve => Instant::now(),
        started = shutdown_started_rx => {
            let started = started.unwrap_or_else(|_| Instant::now());
            if tokio::time::timeout(shutdown_budgets.serve, &mut serve).await.is_err() {
                warn!(
                    serve_budget_secs = shutdown_budgets.serve.as_secs(),
                    "HTTP shutdown budget exceeded with open connections; proceeding to pool cleanup"
                );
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
