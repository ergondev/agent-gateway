//! The CONNECT proxy over real sockets.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gateway_core::{DrainController, DrainPhase};
use gateway_runner::{
    ConnectProxy, ConnectProxyConfig, ConnectTarget, PolicyError, TargetKind, CONNECT_SCOPE,
};
use gateway_store::{
    AppTokenAuthRecord, AppTokenMetadata, AppTokenStore, InMemoryStore, StoreError,
    UpsertAppTokenRequest, UpsertAppTokenResult,
};
use tokio::io::{copy, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio::time::{sleep, timeout};

use crate::support::app_token;

const APP: &str = "app";
const PATIENCE: Duration = Duration::from_secs(20);

/// A token store whose lookups wait while a test holds `gate` for writing.
#[derive(Default)]
struct Tokens {
    store: InMemoryStore,
    gate: RwLock<()>,
    lookups: AtomicUsize,
}

#[async_trait]
impl AppTokenStore for Tokens {
    async fn get_app_auth(&self, app: &str) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        self.store.get_app_auth(app).await
    }

    async fn lookup_by_token_hash(
        &self,
        hash: &str,
    ) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let _open = self.gate.read().await;
        self.store.lookup_by_token_hash(hash).await
    }

    async fn upsert_or_rotate_app(
        &self,
        request: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        self.store.upsert_or_rotate_app(request).await
    }

    async fn create_app(
        &self,
        request: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        self.store.create_app(request).await
    }

    async fn update_or_rotate_app(
        &self,
        request: UpsertAppTokenRequest,
    ) -> Result<Option<UpsertAppTokenResult>, StoreError> {
        self.store.update_or_rotate_app(request).await
    }

    async fn list_apps(&self) -> Result<Vec<AppTokenMetadata>, StoreError> {
        self.store.list_apps().await
    }

    async fn revoke_app(&self, app: &str) -> Result<bool, StoreError> {
        self.store.revoke_app(app).await
    }
}

async fn wait_for(condition: impl Fn() -> bool) {
    let poll = async {
        while !condition() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(PATIENCE, poll).await.expect("the condition holds");
}

/// A gateway with the proxy, and a model server on loopback that echoes every byte.
struct Fixture {
    proxy: ConnectProxy,
    tokens: Arc<Tokens>,
    drain: DrainController,
    gateway: String,
    /// `host:port` of the echo server, on the allowlist as a local model.
    model: String,
    /// A closed port, on the allowlist as a local model.
    closed: String,
    /// The echo server by name, on the allowlist as a paid API.
    rebound: String,
    token: String,
    unscoped: String,
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a free port");
    let port = listener.local_addr().expect("a bound address").port();
    (listener, port)
}

/// Serves `app` and returns its address.
async fn serve(app: Router) -> String {
    let (listener, port) = listen().await;
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("127.0.0.1:{port}")
}

/// Sends one request head and returns the stream with the answer's head and error body.
async fn send(gateway: &str, start_line: &str, authorization: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(gateway).await.expect("connected");
    let head = format!("{start_line} HTTP/1.1\r\nhost: gateway\r\n{authorization}\r\n");
    stream.write_all(head.as_bytes()).await.expect("sent");
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        answer.push(stream.read_u8().await.expect("a whole head"));
    }
    let mut answer = String::from_utf8(answer).expect("a text head");
    let length = answer
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |length| length.parse().expect("a number"));
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.expect("a whole body");
    answer.push_str(&String::from_utf8(body).expect("a text body"));
    (stream, answer)
}

impl Fixture {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(change: impl FnOnce(&mut ConnectProxyConfig)) -> Self {
        let (echo, port) = listen().await;
        tokio::spawn(async move {
            while let Ok((stream, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut from, mut to) = split(stream);
                    let _ = copy(&mut from, &mut to).await;
                    let _ = to.shutdown().await;
                });
            }
        });
        let (unused, closed_port) = listen().await;
        drop(unused);

        let target = |host: &str, port, kind| ConnectTarget {
            host: host.to_string(),
            port,
            kind,
        };
        let mut config = ConnectProxyConfig {
            enabled: true,
            targets: vec![
                target("127.0.0.1", port, TargetKind::LocalModel),
                target("127.0.0.1", closed_port, TargetKind::LocalModel),
                target("localhost", port, TargetKind::PaidApi),
            ],
            connect_timeout_secs: 5,
            idle_timeout_secs: 60,
            token_recheck_secs: Some(60),
            ..ConnectProxyConfig::default()
        };
        change(&mut config);
        let tokens = Arc::new(Tokens::default());
        let token = app_token(&tokens.store, APP, &[CONNECT_SCOPE]).await;
        let unscoped = app_token(&tokens.store, "unscoped", &[]).await;
        let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 1);
        let proxy = ConnectProxy::new(&config, tokens.clone(), drain.clone())
            .expect("a valid allowlist")
            .expect("an enabled proxy");
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let gateway = serve(proxy.clone().mount(router)).await;
        Self {
            proxy,
            tokens,
            drain,
            gateway,
            model: format!("127.0.0.1:{port}"),
            closed: format!("127.0.0.1:{closed_port}"),
            rebound: format!("localhost:{port}"),
            token,
            unscoped,
        }
    }

    async fn connect(&self, target: &str, authorization: &str) -> (TcpStream, String) {
        send(&self.gateway, &format!("CONNECT {target}"), authorization).await
    }

    fn bearer(&self) -> String {
        format!("proxy-authorization: Bearer {}\r\n", self.token)
    }

    async fn wait_until_closed(&self) {
        wait_for(|| self.drain.inflight_count() == 0).await;
    }

    /// Opens a tunnel to the echo server for the holder of `token`.
    async fn open(&self, token: &str) -> (TcpStream, String) {
        let authorization = format!("proxy-authorization: Bearer {token}\r\n");
        self.connect(&self.model, &authorization).await
    }
}

#[tokio::test]
async fn an_allowed_tunnel_relays_and_is_metered() {
    let gateway = Fixture::new().await;
    let basic = STANDARD.encode(format!("app:{}", gateway.token));
    for (round, authorization) in [
        gateway.bearer(),
        format!("proxy-authorization: Basic {basic}\r\n"),
    ]
    .iter()
    .enumerate()
    {
        let round = round as u64 + 1;
        let (mut tunnel, answer) = gateway.connect(&gateway.model, authorization).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        tunnel.write_all(b"ping").await.expect("sent");
        let mut echoed = [0; 4];
        tunnel.read_exact(&mut echoed).await.expect("echoed");
        assert_eq!(&echoed, b"ping");
        // A shutdown of the gateway waits for the open tunnel.
        assert_eq!(gateway.drain.inflight_count(), 1);
        let totals = gateway.proxy.meter().totals(APP, &gateway.model);
        assert_eq!((totals.opened, totals.active), (round, 1));

        tunnel.shutdown().await.expect("half closed");
        assert_eq!(tunnel.read(&mut echoed).await.expect("closed"), 0);
        gateway.wait_until_closed().await;
        let totals = gateway.proxy.meter().totals(APP, &gateway.model);
        assert_eq!(totals.active, 0);
        assert_eq!(
            (totals.sent_bytes, totals.received_bytes),
            (4 * round, 4 * round)
        );
    }
    let metrics = gateway.proxy.meter().render_prometheus();
    let line = format!(
        "agent_gateway_connect_sent_bytes_total{{app=\"{APP}\",target=\"{}\"}} 8",
        gateway.model
    );
    assert!(metrics.lines().any(|found| found == line), "{metrics}");
}

#[tokio::test]
async fn every_forbidden_target_is_refused_with_its_reason() {
    let gateway = Fixture::new().await;
    for (target, status, code) in [
        ("auth.openai.com:443", 403, "oauth_host"),
        ("chatgpt.com:443", 403, "oauth_host"),
        ("claude.ai:443", 403, "oauth_host"),
        ("console.anthropic.com:443", 403, "oauth_host"),
        ("oauth2.googleapis.com:443", 403, "oauth_host"),
        ("AUTH.X.AI.:443", 403, "oauth_host"),
        ("169.254.169.254:80", 403, "target_not_allowed"),
        ("[::ffff:169.254.169.254]:80", 403, "target_not_allowed"),
        ("127.0.0.1:1", 403, "target_not_allowed"),
        ("api.anthropic.com:443", 403, "target_not_allowed"),
        ("api.openai.com:443", 403, "target_not_allowed"),
        // A paid API name that resolves to a private address, as in a DNS rebinding attack.
        (&gateway.rebound, 403, "address_blocked"),
        (&gateway.closed, 502, "target_unreachable"),
        ("127.0.0.1", 400, "invalid_target"),
    ] {
        let before = gateway.proxy.meter().refusals(code);
        let (_, answer) = gateway.connect(target, &gateway.bearer()).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{target}: {answer}"
        );
        assert!(answer.contains(code), "{target}: {answer}");
        assert_eq!(gateway.proxy.meter().refusals(code), before + 1);
    }
    assert_eq!(gateway.drain.inflight_count(), 0);
}

#[tokio::test]
async fn a_caller_needs_a_token_with_the_proxy_scope() {
    let gateway = Fixture::new().await;
    let twice = gateway.bearer().repeat(2);
    // A token for the gateway itself is not a proxy token.
    let wrong_header = gateway.bearer().replace("proxy-", "");
    for authorization in [
        "",
        "proxy-authorization: Bearer x\r\n",
        &twice,
        &wrong_header,
    ] {
        for target in [gateway.model.as_str(), "auth.openai.com:443"] {
            let (_, answer) = gateway.connect(target, authorization).await;
            assert!(answer.starts_with("HTTP/1.1 407"), "{answer}");
            assert!(answer.contains("proxy-authenticate: Basic"), "{answer}");
        }
    }
    let unscoped = format!("proxy-authorization: Bearer {}\r\n", gateway.unscoped);
    let (_, answer) = gateway.connect(&gateway.model, &unscoped).await;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("scope_required"), "{answer}");
}

#[tokio::test]
async fn a_gateway_that_is_about_to_stop_opens_no_tunnel() {
    let gateway = Fixture::new().await;
    // The load balancer still sends requests here.
    gateway.drain.begin_readiness_drain();
    let (_tunnel, answer) = gateway.connect(&gateway.model, &gateway.bearer()).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    gateway.drain.begin_inflight_drain();
    let (_, answer) = gateway.connect(&gateway.model, &gateway.bearer()).await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert!(answer.contains("draining"), "{answer}");
    assert_eq!(gateway.proxy.meter().refusals("draining"), 1);
    assert_eq!(gateway.drain.inflight_count(), 1);
}

#[tokio::test]
async fn a_request_that_outlasts_the_drain_opens_no_tunnel() {
    // Once the drain waits for the request, and once it gives up on it.
    for patience in [PATIENCE, Duration::ZERO] {
        let gateway = Arc::new(Fixture::new().await);
        let closed = gateway.tokens.gate.write().await;
        let request = tokio::spawn({
            let gateway = gateway.clone();
            async move { gateway.connect(&gateway.model, &gateway.bearer()).await.1 }
        });
        wait_for(|| gateway.tokens.lookups.load(Ordering::SeqCst) == 1).await;
        // The drain knows about the request, although its token is not checked yet.
        assert_eq!(gateway.drain.inflight_count(), 1);
        gateway.drain.begin_inflight_drain();
        let given_up = !gateway.drain.wait_for_inflight(Duration::ZERO).await;
        assert!(given_up, "the drain must wait for the request");
        if patience.is_zero() {
            gateway.drain.mark_stopped();
        }
        drop(closed);

        let answer = request.await.expect("no panic");
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        assert!(answer.contains("draining"), "{answer}");
        assert!(gateway.drain.wait_for_inflight(PATIENCE).await);
        let totals = gateway.proxy.meter().totals(APP, &gateway.model);
        assert_eq!((totals.opened, totals.active), (0, 0));
        assert_ne!(gateway.drain.phase(), DrainPhase::Serving);
    }
}

#[tokio::test]
async fn an_app_cannot_open_more_tunnels_than_its_limit() {
    let gateway = Fixture::with(|config| config.max_tunnels_per_app = Some(2)).await;
    let other = app_token(&gateway.tokens.store, "other", &[CONNECT_SCOPE]).await;
    let (first, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let (_second, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let (_, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 429"), "{answer}");
    assert!(answer.contains("app_tunnel_limit"), "{answer}");
    assert_eq!(gateway.proxy.meter().refusals("app_tunnel_limit"), 1);
    // The limit of one app does not touch another one.
    let (_other, answer) = gateway.open(&other).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    drop(first);
    wait_for(|| gateway.drain.inflight_count() == 2).await;
    let (_, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

#[tokio::test]
async fn all_apps_together_cannot_open_more_tunnels_than_the_limit() {
    let gateway = Fixture::with(|config| config.max_tunnels = Some(2)).await;
    let other = app_token(&gateway.tokens.store, "other", &[CONNECT_SCOPE]).await;
    let (first, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let (_second, answer) = gateway.open(&other).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    for token in [&gateway.token, &other] {
        let (_, answer) = gateway.open(token).await;
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        assert!(answer.contains("\"tunnel_limit\""), "{answer}");
    }
    // A refused target must not keep a place.
    drop(first);
    wait_for(|| gateway.drain.inflight_count() == 1).await;
    let (_, answer) = gateway.connect(&gateway.closed, &gateway.bearer()).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    let (_, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

#[tokio::test]
async fn a_revoked_app_loses_its_open_tunnel() {
    let gateway = Fixture::with(|config| config.token_recheck_secs = Some(1)).await;
    let other = app_token(&gateway.tokens.store, "other", &[CONNECT_SCOPE]).await;
    let (mut tunnel, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let (mut kept, answer) = gateway.open(&other).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    // A store that does not answer says nothing about the token.
    let closed = gateway.tokens.gate.write().await;
    let before = gateway.tokens.lookups.load(Ordering::SeqCst);
    wait_for(|| gateway.tokens.lookups.load(Ordering::SeqCst) >= before + 4).await;
    assert_eq!(gateway.drain.inflight_count(), 2);
    drop(closed);

    let revoked = gateway.tokens.store.revoke_app(APP).await;
    assert!(revoked.expect("the store works"));
    let mut byte = [0; 1];
    let ended = timeout(PATIENCE, tunnel.read(&mut byte)).await;
    assert!(matches!(ended.expect("the tunnel closes"), Ok(0) | Err(_)));
    wait_for(|| gateway.drain.inflight_count() == 1).await;
    kept.write_all(b"x").await.expect("sent");
    kept.read_exact(&mut byte).await.expect("echoed");
}

#[tokio::test]
async fn a_tunnel_closes_at_its_longest_age_even_while_it_is_in_use() {
    let gateway = Fixture::with(|config| config.max_tunnel_age_secs = Some(1)).await;
    let (mut tunnel, answer) = gateway.open(&gateway.token).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let mut byte = [0; 1];
    let busy = async {
        while tunnel.write_all(b"x").await.is_ok() && tunnel.read_exact(&mut byte).await.is_ok() {
            sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, busy).await.expect("the tunnel closes");
    gateway.wait_until_closed().await;
}

#[tokio::test]
async fn other_requests_pass_to_the_router() {
    let gateway = Fixture::new().await;
    let (_, answer) = send(&gateway.gateway, "GET /ping", "").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("pong"), "{answer}");
}

/// Reads a `[connect_proxy]` table, and builds the proxy from it.
fn proxy_from(table: &str) -> Result<Option<ConnectProxy>, PolicyError> {
    let config: ConnectProxyConfig = toml::from_str(table).expect("a valid table");
    let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 1);
    ConnectProxy::new(&config, Arc::new(InMemoryStore::new()), drain)
}

fn paid_target(host: &str) -> String {
    format!("targets = [{{host = \"{host}\", port = 443, kind = \"paid_api\"}}]")
}

#[test]
fn the_proxy_is_off_until_the_operator_enables_it() {
    let target = paid_target("api.openai.com");
    for off in ["", "enabled = false", &target] {
        assert!(matches!(proxy_from(off), Ok(None)), "{off}");
    }
    let on = proxy_from(&format!(
        "enabled = true\ntoken_recheck_secs = 30\n{target}"
    ));
    assert!(matches!(on, Ok(Some(_))));
    // Without this value, an open tunnel would outlive a revoked token.
    let unchecked = proxy_from(&format!("enabled = true\n{target}"));
    assert!(matches!(unchecked, Err(PolicyError::NoTokenRecheck)));
    // A typing error must not pass for a setting.
    assert!(toml::from_str::<ConnectProxyConfig>("enable = true").is_err());
}

#[test]
fn a_bad_configuration_is_an_error_even_while_the_proxy_is_off() {
    for host in [
        "auth.openai.com",
        "chatgpt.com",
        "claude.ai",
        "oauth2.googleapis.com",
    ] {
        let result = proxy_from(&paid_target(host));
        assert!(matches!(result, Err(PolicyError::OAuthHost(_))), "{host}");
    }
    for limit in [
        "connect_timeout_secs = 0",
        "idle_timeout_secs = 0",
        "token_recheck_secs = 0",
        "max_tunnels = 0",
        "max_tunnels_per_app = 0",
        "max_tunnel_age_secs = 0",
    ] {
        let result = proxy_from(limit);
        assert!(matches!(result, Err(PolicyError::ZeroLimit)), "{limit}");
    }
}

#[tokio::test]
async fn a_gateway_without_the_proxy_opens_no_tunnel() {
    let gateway = serve(Router::new().route("/ping", get(|| async { "pong" }))).await;
    for target in ["api.openai.com:443", "127.0.0.1:1"] {
        let (_, answer) = send(&gateway, &format!("CONNECT {target}"), "").await;
        assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    }
}
