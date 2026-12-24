#![forbid(unsafe_code)]

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use gateway_core::{AdminToken, GatewayConfig};
use gateway_server::{build_router, AppState};
use gateway_store::{InMemoryStore, PostgresStore};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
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
        info!("connected to Postgres store and applied migrations");
        state = state.with_stores(pg.clone(), pg);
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
    let mut serve = std::pin::pin!(axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(drain, shutdown_started_tx))
        .into_future());

    tokio::select! {
        res = &mut serve => {
            res?;
        }
        _ = shutdown_started_rx => {
            match tokio::time::timeout(shutdown_grace, &mut serve).await {
                Ok(res) => res?,
                Err(_) => {
                    warn!(
                        shutdown_grace_secs = shutdown_grace.as_secs(),
                        "shutdown grace period exceeded with open connections; forcing exit"
                    );
                }
            }
        }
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
