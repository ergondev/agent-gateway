//! Class B support for agent-gateway: encrypted custody of vendor OAuth logins, leases, a runner for
//! the official CLIs, route classes, and an allowlisted CONNECT proxy.
//!
//! The crate has no HTTP client. An OAuth login is only ever used by an official vendor CLI, and the
//! CONNECT proxy only reaches paid-API and local hosts. The proxy is off until the operator enables
//! it in [`ConnectProxyConfig`].
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use gateway_runner::*;
//! # async fn wire(
//! #     pool: deadpool_postgres::Pool,
//! #     app_tokens: Arc<dyn gateway_store::AppTokenStore>,
//! #     drain: gateway_core::DrainController,
//! #     connect_proxy: ConnectProxyConfig,
//! #     host: axum::Router,
//! # ) -> Result<axum::Router, Box<dyn std::error::Error>> {
//! // First, so that no process of the same user can read the memory or the environment.
//! harden_process()?;
//! let store = Arc::new(PostgresClassBStore::from_pool(pool));
//! // Creates the Class B tables. It is safe to run it at every start.
//! store.run_migrations().await?;
//! let keys = Arc::new(MasterKeyring::from_env()?);
//! let state = ClassBState {
//!     custody: Custody::new(store, keys, CustodyConfig::default())?,
//!     app_tokens: app_tokens.clone(),
//!     admin_token: gateway_core::AdminToken::from_env(),
//!     metrics: Arc::default(),
//!     lease_gate: None,
//! };
//! let router = host.merge(class_b_router(state));
//! let router = match ConnectProxy::new(&connect_proxy, app_tokens, drain)? {
//!     Some(proxy) => proxy.mount(router),
//!     None => router,
//! };
//! # Ok(router)
//! # }
//! ```

#![forbid(unsafe_code)]

mod api;
mod api_error;
mod auth;
mod connect;
mod crypto;
mod custody;
mod engine;
mod error;
mod harden;
mod lease;
mod login;
mod route_class;
mod runner;
mod secret;
mod store;

pub use api::{class_b_router, ClassBState, LeaseDenied, LeaseGate, LeaseGuard};
pub use connect::{
    ConnectProxy, ConnectProxyConfig, ConnectTarget, PolicyError, TargetKind, TunnelMeter,
    TunnelTotals, CONNECT_SCOPE,
};
pub use crypto::{
    CryptoError, MasterKey, MasterKeyring, SealedLogin, ENV_CLASS_B_MASTER_KEYS,
    ENV_CLASS_B_MASTER_KEYS_FILE,
};
pub use custody::{Custody, CustodyConfig, IssuedLease, RewrapReport};
pub use engine::{Engine, UnknownEngine, CLASS_B_SCOPE_PREFIX};
pub use error::ClassBError;
pub use harden::harden_process;
pub use lease::{EndedBy, Lease, LeaseSlot, LeaseState, Revoker};
pub use login::ValidatedLogin;
pub use route_class::{
    AccountSignal, CooldownOrder, CooldownPolicy, RouteClass, UnsafePath, Verdict,
};
pub use runner::{
    FinishReason, Runner, RunnerConfig, RunnerError, StartError, Turn, TurnError, TurnErrorCode,
    TurnEvent, TurnEventKind, TurnHandle,
};
pub use secret::{Channel, SecretBytes, SecretScrubber};
pub use store::{
    ClassBStore, InMemoryClassBStore, IssueRequest, NewSession, PostgresClassBStore, RenewRequest,
    RevokedLease, SessionEnd, SessionUsage, StoredLogin, CLASS_B_SCHEMA_SQL,
};
