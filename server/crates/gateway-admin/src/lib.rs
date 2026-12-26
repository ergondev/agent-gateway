//! Admin API of agent-gateway: REST with an OpenAPI 3.1 document, gRPC, and a web console.
//!
//! ```
//! # use std::{sync::Arc, time::Duration};
//! # use gateway_admin::{AdminApi, LocalReplica, StoreAdminProvider};
//! # use gateway_core::{AdminToken, DrainController, GatewayConfig};
//! # use gateway_store::InMemoryStore;
//! # let (config, gateway_router) = (GatewayConfig::default(), axum::Router::new());
//! # let (app_store, usage_store) = (Arc::new(InMemoryStore::new()), Arc::new(InMemoryStore::new()));
//! # let replica = LocalReplica::new("pod-1", DrainController::new(Duration::ZERO, Duration::ZERO, 1));
//! let provider = StoreAdminProvider::new(app_store, usage_store, replica);
//! let admin = AdminApi::new(Arc::new(provider), AdminToken::from_env())
//!     .with_ui(config.admin_ui_enabled);
//! let app: axum::Router = gateway_router.merge(admin.router());
//! ```
//!
//! This crate owns every path under `/v1/admin` and `/ui`. Remove `admin_router` from
//! `gateway-server` in the same change, because axum panics when two routers define one route.
//!
//! `cargo run -p gateway-admin --example admin_demo` serves all three with sample data.

#![forbid(unsafe_code)]

mod auth;
mod dry_run;
mod error;
mod events;
pub mod grpc;
mod memory;
mod metering;
mod model;
mod pools;
mod provider;
mod rest;
mod service;
mod store;
mod ui;

use std::sync::Arc;

use axum::Router;
use gateway_core::{AdminToken, DEFAULT_ADMIN_UI_ENABLED};
use tonic::service::interceptor::InterceptedService;

use auth::AdminAuth;
use grpc::proto::admin_service_server::{AdminServiceServer, SERVICE_NAME};
use grpc::{AdminInterceptor, GrpcAdmin};
use service::AdminService;

pub use error::AdminError;
pub use events::{PoolEvent, PoolEventBus, PoolEventKind};
pub use memory::{InMemoryAdminProvider, MemoryPools, MemoryRunaway, MemoryUsage};
pub use metering::{MeteringRunaway, MeteringUsage};
pub use model::*;
pub use pools::PoolsDirectory;
pub use provider::*;
pub use store::{LocalReplica, StoreAdminProvider, StoreUsage};

/// The Admin API of one gateway process.
#[derive(Clone)]
pub struct AdminApi {
    service: Arc<AdminService>,
    auth: AdminAuth,
    ui_enabled: bool,
}

impl AdminApi {
    /// Without a token every REST and gRPC call fails closed.
    pub fn new(provider: Arc<dyn AdminDataProvider>, token: Option<AdminToken>) -> Self {
        Self {
            service: Arc::new(AdminService { provider }),
            auth: AdminAuth::new(token),
            ui_enabled: DEFAULT_ADMIN_UI_ENABLED,
        }
    }

    /// Turns the web console on or off. Pass `GatewayConfig::admin_ui_enabled`, which reads
    /// `ADMIN_UI_ENABLED`. The console is off by default.
    pub fn with_ui(mut self, enabled: bool) -> Self {
        self.ui_enabled = enabled;
        self
    }

    /// REST, gRPC, and web console for one listener. It adds no fallback route.
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        Router::new()
            .merge(rest::router(self.service.clone(), self.auth.clone()))
            .merge(self.grpc_router())
            .merge(ui::router(self.ui_enabled))
    }

    /// The gRPC service alone, for a listener of its own.
    pub fn grpc_service(
        &self,
    ) -> InterceptedService<AdminServiceServer<GrpcAdmin>, AdminInterceptor> {
        AdminServiceServer::with_interceptor(
            GrpcAdmin(self.service.clone()),
            AdminInterceptor(self.auth.clone()),
        )
    }

    fn grpc_router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        // tonic's own router answers every unknown path with a gRPC status. This route only covers
        // the service, so other unknown paths of the gateway stay 404.
        Router::new().route_service(&format!("/{SERVICE_NAME}/{{*method}}"), self.grpc_service())
    }
}
