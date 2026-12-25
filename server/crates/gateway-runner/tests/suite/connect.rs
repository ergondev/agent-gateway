//! The CONNECT proxy over real sockets.

use std::sync::Arc;
use std::time::Duration;

use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gateway_core::DrainController;
use gateway_runner::{
    ConnectProxy, ConnectProxyConfig, ConnectTarget, PolicyError, TargetKind, CONNECT_SCOPE,
};
use gateway_store::InMemoryStore;
use tokio::io::{copy, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use crate::support::app_token;

const APP: &str = "app";

/// A gateway with the proxy, and a model server on loopback that echoes every byte.
struct Fixture {
    proxy: ConnectProxy,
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
        let config = ConnectProxyConfig {
            enabled: true,
            targets: vec![
                target("127.0.0.1", port, TargetKind::LocalModel),
                target("127.0.0.1", closed_port, TargetKind::LocalModel),
                target("localhost", port, TargetKind::PaidApi),
            ],
            connect_timeout_secs: 5,
            idle_timeout_secs: 5,
        };
        let apps = InMemoryStore::new();
        let token = app_token(&apps, APP, &[CONNECT_SCOPE]).await;
        let unscoped = app_token(&apps, "unscoped", &[]).await;
        let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 1);
        let proxy = ConnectProxy::new(&config, Arc::new(apps), drain.clone())
            .expect("a valid allowlist")
            .expect("an enabled proxy");
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let gateway = serve(proxy.clone().mount(router)).await;
        Self {
            proxy,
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
        let closed = async {
            while self.drain.inflight_count() > 0 {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(Duration::from_secs(5), closed)
            .await
            .expect("the tunnel closes");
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
        ("api.anthropic.com:443", 403, "oauth_host"),
        ("oauth2.googleapis.com:443", 403, "oauth_host"),
        ("AUTH.X.AI.:443", 403, "oauth_host"),
        ("169.254.169.254:80", 403, "target_not_allowed"),
        ("[::ffff:169.254.169.254]:80", 403, "target_not_allowed"),
        ("127.0.0.1:1", 403, "target_not_allowed"),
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
    let on = proxy_from(&format!("enabled = true\n{target}"));
    assert!(matches!(on, Ok(Some(_))));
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
    for limit in ["connect_timeout_secs = 0", "idle_timeout_secs = 0"] {
        let result = proxy_from(limit);
        assert!(matches!(result, Err(PolicyError::NoTimeLimit)), "{limit}");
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
