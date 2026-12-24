#![forbid(unsafe_code)]

use std::net::SocketAddr;

use gateway_core::GatewayConfig;
use gateway_server::{build_router, AppState};
use tokio::net::TcpListener;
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

    let state = AppState::new(config);
    let drain = state.drain.clone();
    let app = build_router(state);

    let listener = TcpListener::bind(addr).await?;
    info!(
        %addr,
        admin_ui_enabled,
        upstream_count,
        "agent-gateway server listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(drain))
        .await?;

    info!("agent-gateway server stopped");
    Ok(())
}

async fn shutdown_signal(drain: gateway_core::DrainController) {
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

    let drained_cleanly = drain.run_graceful_drain().await;
    if drained_cleanly {
        info!("graceful drain completed with zero inflight requests");
    } else {
        warn!("graceful drain timed out with inflight requests remaining");
    }
}
