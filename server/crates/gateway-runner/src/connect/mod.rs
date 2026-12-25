//! An optional HTTP `CONNECT` proxy for paid-API and local model hosts.
//!
//! A tunnel hides its credentials from the gateway, so only the target can be checked. The proxy
//! opens a tunnel only when all of these hold:
//!
//! - the caller sends an app token with the scope [`CONNECT_SCOPE`]
//! - the exact host and port are on the operator's allowlist
//! - the host serves no sign-in or subscription traffic
//! - the resolved address suits the target kind, and the tunnel uses that same address
//! - for a paid API, the TLS server name is the `CONNECT` host
//!
//! The HTTP `Host` header inside TLS stays invisible. The allowlist must therefore hold only hosts
//! that the operator trusts to refuse requests for other names.

mod address;
mod client_hello;
mod meter;
mod policy;
mod relay;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::header::PROXY_AUTHORIZATION;
use axum::http::uri::Authority;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gateway_core::{parse_bearer_token, DrainController, DrainPhase};
use gateway_store::AppTokenStore;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;

pub use self::meter::{TunnelMeter, TunnelTotals};
pub use self::policy::{ConnectTarget, PolicyError, TargetKind};

use self::policy::{Allowed, ConnectPolicy, Refusal};
use self::relay::{relay, TunnelError};
use crate::api_error::ApiError;
use crate::auth::{authenticate, AuthError};

/// Scope an app token must list before it can open a tunnel.
pub const CONNECT_SCOPE: &str = "connect-proxy";

/// The `[connect_proxy]` table of the gateway configuration. The proxy is off by default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectProxyConfig {
    pub enabled: bool,
    /// The only hosts that a tunnel may reach.
    pub targets: Vec<ConnectTarget>,
    /// Limit for name resolution with the TCP connect, and again for the client's TLS hello.
    pub connect_timeout_secs: u64,
    /// A tunnel closes when no byte moves in either direction for this long.
    pub idle_timeout_secs: u64,
}

impl Default for ConnectProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            targets: Vec::new(),
            connect_timeout_secs: 10,
            // A model can think for minutes before it sends its first byte.
            idle_timeout_secs: 15 * 60,
        }
    }
}

struct Limits {
    connect_timeout: Duration,
    idle_timeout: Duration,
}

/// The `CONNECT` proxy. Add it to a router with [`ConnectProxy::mount`].
#[derive(Clone)]
pub struct ConnectProxy(Arc<Inner>);

struct Inner {
    policy: ConnectPolicy,
    app_tokens: Arc<dyn AppTokenStore>,
    drain: DrainController,
    meter: TunnelMeter,
    limits: Limits,
}

impl ConnectProxy {
    /// Returns `None` when the proxy is not enabled. A bad allowlist is an error in both cases, so
    /// that nobody finds it only when they enable the proxy.
    pub fn new(
        config: &ConnectProxyConfig,
        app_tokens: Arc<dyn AppTokenStore>,
        drain: DrainController,
    ) -> Result<Option<Self>, PolicyError> {
        let policy = ConnectPolicy::new(config.targets.iter().cloned())?;
        if config.connect_timeout_secs == 0 || config.idle_timeout_secs == 0 {
            return Err(PolicyError::NoTimeLimit);
        }
        let proxy = Self(Arc::new(Inner {
            policy,
            app_tokens,
            drain,
            meter: TunnelMeter::default(),
            limits: Limits {
                connect_timeout: Duration::from_secs(config.connect_timeout_secs),
                idle_timeout: Duration::from_secs(config.idle_timeout_secs),
            },
        }));
        Ok(config.enabled.then_some(proxy))
    }

    pub fn meter(&self) -> &TunnelMeter {
        &self.0.meter
    }

    /// Answers `CONNECT` requests in front of `router`. Every other request goes to `router`.
    pub fn mount(self, router: Router) -> Router {
        router.layer(from_fn_with_state(self, intercept))
    }

    async fn serve(self, request: Request) -> Response {
        let token = proxy_token(request.headers());
        let authority = request.uri().authority().cloned();
        let admitted = match self.0.drain.phase() {
            DrainPhase::Serving | DrainPhase::DrainingReadiness => {
                self.admit(token, authority).await
            }
            // The gateway exits soon, which would cut a new tunnel.
            DrainPhase::DrainingInflight | DrainPhase::Stopped => Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "draining",
                "the gateway is shutting down",
            )),
        };
        let (app, target, upstream) = match admitted {
            Ok(admitted) => admitted,
            Err(refusal) => {
                self.meter().refuse(refusal.code);
                return refusal.into_response();
            }
        };
        let tunnel = self.meter().open(&app, &target.label());
        let inflight = self.0.drain.acquire();
        tokio::spawn(async move {
            // A shutdown waits for this guard, so an open tunnel can finish.
            let _inflight = inflight;
            let result = match hyper::upgrade::on(request).await {
                Ok(client) => {
                    let client = TokioIo::new(client);
                    relay(client, upstream, &target, &tunnel, &self.0.limits).await
                }
                Err(err) => Err(TunnelError::Upgrade(err)),
            };
            if matches!(result, Err(TunnelError::TlsName(_))) {
                self.meter().refuse("tls_name_refused");
            }
            let (sent_bytes, received_bytes) = tunnel.bytes();
            let ended = result.map_or_else(|err| err.to_string(), |()| "closed".to_string());
            tracing::info!(%app, host = %target.label(), sent_bytes, received_bytes, ended, "CONNECT tunnel ended");
        });
        StatusCode::OK.into_response()
    }

    /// Checks the caller before the target, so a stranger cannot probe the allowlist.
    async fn admit(
        &self,
        token: Option<String>,
        authority: Option<Authority>,
    ) -> Result<(String, Allowed, TcpStream), ApiError> {
        let app = authenticate(self.0.app_tokens.as_ref(), token.as_deref(), CONNECT_SCOPE)
            .await
            .map_err(|err| match err {
                AuthError::Unauthorized => ApiError::new(
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    "unauthorized",
                    err.to_string(),
                ),
                other => other.into(),
            })?;
        let (host, port) = authority
            .as_ref()
            .filter(|authority| !authority.as_str().contains('@'))
            .and_then(|authority| Some((authority.host(), authority.port_u16()?)))
            .ok_or(Refusal::BadTarget)?;
        let target = self.0.policy.check(host, port)?;
        let upstream = self.connect(&target).await?;
        Ok((app, target, upstream))
    }

    /// Resolves the host once and connects to the checked address, so a second DNS answer cannot
    /// move the tunnel.
    async fn connect(&self, target: &Allowed) -> Result<TcpStream, Refusal> {
        let attempt = async {
            let addresses = lookup_host((target.host.as_str(), target.port))
                .await
                .map_err(|_| Refusal::Unreachable)?;
            let mut refusal = Refusal::BlockedAddress;
            for address in addresses.filter(|address| target.accepts(address.ip())) {
                match TcpStream::connect(address).await {
                    Ok(stream) => return Ok(stream),
                    Err(_) => refusal = Refusal::Unreachable,
                }
            }
            Err(refusal)
        };
        timeout(self.0.limits.connect_timeout, attempt)
            .await
            .unwrap_or(Err(Refusal::Unreachable))
    }
}

async fn intercept(State(proxy): State<ConnectProxy>, request: Request, next: Next) -> Response {
    if request.method() == Method::CONNECT {
        proxy.serve(request).await
    } else {
        next.run(request).await
    }
}

/// Reads the app token. A client that takes a proxy URL sends the token as the `Basic` password.
fn proxy_token(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    if let Some(token) = parse_bearer_token(value) {
        return Some(token.to_string());
    }
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (_user, token) = decoded.split_once(':')?;
    Some(token.to_string())
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        let (status, code) = match refusal {
            Refusal::BadTarget => (StatusCode::BAD_REQUEST, "invalid_target"),
            Refusal::OAuthHost => (StatusCode::FORBIDDEN, "oauth_host"),
            Refusal::NotAllowed => (StatusCode::FORBIDDEN, "target_not_allowed"),
            Refusal::BlockedAddress => (StatusCode::FORBIDDEN, "address_blocked"),
            Refusal::Unreachable => (StatusCode::BAD_GATEWAY, "target_unreachable"),
        };
        Self::new(status, code, refusal.to_string())
    }
}
