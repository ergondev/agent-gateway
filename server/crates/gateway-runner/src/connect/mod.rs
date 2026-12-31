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
//!
//! An open tunnel keeps no right of its own. The proxy checks its app token again at the interval that
//! the operator sets, and closes the tunnel once the token or its scope is gone. While the token store
//! cannot answer, open tunnels go on, and `max_tunnel_age_secs` limits how long.

mod address;
mod client_hello;
mod meter;
mod policy;
mod relay;
mod slots;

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
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

pub use self::meter::{TunnelMeter, TunnelTotals};
pub use self::policy::{ConnectTarget, PolicyError, TargetKind};

use self::policy::{Allowed, ConnectPolicy, Refusal};
use self::relay::{relay, TunnelError};
use self::slots::{Slot, Slots};
use crate::api_error::ApiError;
use crate::auth::{authenticate, resolve_caller_project, AuthError};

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
    /// How often an open tunnel checks its app token again, and so the longest time that it outlives
    /// a revoked token. An enabled proxy needs a value.
    pub token_recheck_secs: Option<u64>,
    /// The most tunnels that may be open at once. Without a value there is no limit.
    pub max_tunnels: Option<usize>,
    /// The most tunnels that one app may have open at once. Without a value there is no limit.
    pub max_tunnels_per_app: Option<usize>,
    /// A tunnel closes at this age, even while it is in use. Without a value there is no limit.
    pub max_tunnel_age_secs: Option<u64>,
}

impl Default for ConnectProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            targets: Vec::new(),
            connect_timeout_secs: 10,
            // A model can think for minutes before it sends its first byte.
            idle_timeout_secs: 15 * 60,
            token_recheck_secs: None,
            max_tunnels: None,
            max_tunnels_per_app: None,
            max_tunnel_age_secs: None,
        }
    }
}

struct TimeLimits {
    connect_timeout: Duration,
    idle_timeout: Duration,
    token_recheck: Duration,
    max_age: Option<Duration>,
}

/// The `CONNECT` proxy. Add it to a router with [`ConnectProxy::mount`].
#[derive(Clone)]
pub struct ConnectProxy(Arc<Inner>);

struct Inner {
    policy: ConnectPolicy,
    app_tokens: Arc<dyn AppTokenStore>,
    drain: DrainController,
    meter: TunnelMeter,
    slots: Arc<Slots>,
    limits: TimeLimits,
}

/// A request that may become a tunnel.
struct Admitted {
    app: String,
    token: Zeroizing<String>,
    target: Allowed,
    upstream: TcpStream,
    slot: Slot,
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
        let times = [
            Some(config.connect_timeout_secs),
            Some(config.idle_timeout_secs),
            config.token_recheck_secs,
            config.max_tunnel_age_secs,
        ];
        let counts = [config.max_tunnels, config.max_tunnels_per_app];
        if times.contains(&Some(0)) || counts.contains(&Some(0)) {
            return Err(PolicyError::ZeroLimit);
        }
        if !config.enabled {
            return Ok(None);
        }
        let Some(token_recheck_secs) = config.token_recheck_secs else {
            return Err(PolicyError::NoTokenRecheck);
        };
        if counts.contains(&None) {
            tracing::warn!(
                "the CONNECT proxy has no limit for all tunnels or for the tunnels of one app"
            );
        }
        let proxy = Self(Arc::new(Inner {
            policy,
            app_tokens,
            drain,
            meter: TunnelMeter::default(),
            slots: Arc::new(Slots::new(config.max_tunnels, config.max_tunnels_per_app)),
            limits: TimeLimits {
                connect_timeout: Duration::from_secs(config.connect_timeout_secs),
                idle_timeout: Duration::from_secs(config.idle_timeout_secs),
                token_recheck: Duration::from_secs(token_recheck_secs),
                max_age: config.max_tunnel_age_secs.map(Duration::from_secs),
            },
        }));
        Ok(Some(proxy))
    }

    pub fn meter(&self) -> &TunnelMeter {
        &self.0.meter
    }

    /// Answers `CONNECT` requests in front of `router`. Every other request goes to `router`.
    pub fn mount(self, router: Router) -> Router {
        router.layer(from_fn_with_state(self, intercept))
    }

    async fn serve(self, request: Request) -> Response {
        let headers = request.headers().clone();
        let token = proxy_token(&headers);
        let authority = request.uri().authority().cloned();
        // A shutdown waits for this guard. It comes before the look at the phase, so a drain either
        // sees this request or is seen by it.
        let inflight = self.0.drain.acquire();
        let admitted = match self.check_drain() {
            Ok(()) => self.admit(token, authority, &headers).await,
            Err(refusal) => Err(refusal),
        };
        // The checks can take long enough for a drain to start, or even to give up on this request.
        let admitted = admitted.and_then(|admitted| self.check_drain().map(|()| admitted));
        let Admitted {
            app,
            token,
            target,
            upstream,
            slot,
        } = match admitted {
            Ok(admitted) => admitted,
            Err(refusal) => {
                self.meter().refuse(refusal.code);
                return refusal.into_response();
            }
        };
        let tunnel = self.meter().open(&app, &target.label());
        tokio::spawn(async move {
            let _held = (inflight, slot);
            let open = async {
                let client = hyper::upgrade::on(request)
                    .await
                    .map_err(TunnelError::Upgrade)?;
                let client = TokioIo::new(client);
                relay(client, upstream, &target, &tunnel, &self.0.limits).await
            };
            let result = tokio::select! {
                result = open => result,
                reason = self.end_of_right(&app, &token) => Err(reason),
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

    /// Refuses a new tunnel when the gateway exits soon, which would cut it.
    fn check_drain(&self) -> Result<(), ApiError> {
        match self.0.drain.phase() {
            DrainPhase::Serving | DrainPhase::DrainingReadiness => Ok(()),
            DrainPhase::DrainingInflight | DrainPhase::Stopped => Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "draining",
                "the gateway is shutting down",
            )),
        }
    }

    /// Returns when an open tunnel of `app` must close, although both sides still use it.
    async fn end_of_right(&self, app: &str, token: &str) -> TunnelError {
        let too_old = async {
            match self.0.limits.max_age {
                Some(age) => sleep(age).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = too_old => TunnelError::TooOld,
            () = self.lose_token(app, token) => TunnelError::TokenLost,
        }
    }

    /// Returns when the store says that the token lost its right to a tunnel.
    async fn lose_token(&self, app: &str, token: &str) {
        let interval = self.0.limits.token_recheck;
        loop {
            sleep(interval).await;
            let check = authenticate(self.0.app_tokens.as_ref(), Some(token), CONNECT_SCOPE);
            match timeout(interval, check).await {
                Ok(Ok(owner)) if owner.app_name == app => {}
                Ok(Err(AuthError::Store(err))) => {
                    tracing::warn!(%app, error = %err, "cannot check the token of an open tunnel");
                }
                Err(_) => {
                    tracing::warn!(%app, "the token store does not answer for an open tunnel")
                }
                Ok(Ok(_) | Err(_)) => return,
            }
        }
    }

    /// Checks the caller before the target, so a stranger cannot probe the allowlist.
    async fn admit(
        &self,
        token: Option<String>,
        authority: Option<Authority>,
        headers: &HeaderMap,
    ) -> Result<Admitted, ApiError> {
        let token = token.map(Zeroizing::new);
        let caller = authenticate(
            self.0.app_tokens.as_ref(),
            token.as_ref().map(|token| token.as_str()),
            CONNECT_SCOPE,
        )
        .await
        .map_err(|err| match err {
            AuthError::Unauthorized => ApiError::new(
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "unauthorized",
                err.to_string(),
            ),
            other => other.into(),
        })?;
        let _attribution = resolve_caller_project(&caller, headers)?;
        let app = caller.app_name;
        let (host, port) = authority
            .as_ref()
            .filter(|authority| !authority.as_str().contains('@'))
            .and_then(|authority| Some((authority.host(), authority.port_u16()?)))
            .ok_or(Refusal::BadTarget)?;
        let target = self.0.policy.check(host, port)?;
        // Before the connect, so that requests to a slow target count too.
        let slot = self.0.slots.take(&app)?;
        let upstream = self.connect(&target).await?;
        Ok(Admitted {
            app,
            token: token.unwrap_or_default(),
            target,
            upstream,
            slot,
        })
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
            Refusal::AppTunnelLimit => (StatusCode::TOO_MANY_REQUESTS, "app_tunnel_limit"),
            Refusal::TunnelLimit => (StatusCode::SERVICE_UNAVAILABLE, "tunnel_limit"),
        };
        Self::new(status, code, refusal.to_string())
    }
}
