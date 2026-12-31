//! End-to-end checks of the limits and the credential rules of the proxy routes, with mock upstreams.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures_util::{stream, StreamExt};
use gateway_core::{
    hash_token, AppToken, CredentialKind, GatewayConfig, LimitsConfig, ProviderKind, Track,
    UpstreamConfig,
};
use gateway_server::serve::serve;
use gateway_server::{build_router, AppState};
use gateway_store::UpsertAppTokenRequest;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

const CHAT: &str = "/v1/chat/completions";
const MESSAGES: &str = "/v1/messages";
const KEY: &str = "opaque-gateway-key-1234567890";

/// A mock upstream that records the requests it gets.
struct Mock {
    url: String,
    requests: Arc<Mutex<Vec<(axum::http::request::Parts, String)>>>,
}

impl Mock {
    async fn start<F>(answer: F) -> Self
    where
        F: Fn(String) -> Response + Clone + Send + Sync + 'static,
    {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let app = Router::new().fallback(move |req: Request| {
            let (log, answer) = (Arc::clone(&log), answer.clone());
            async move {
                let (parts, body) = req.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                let body = String::from_utf8(body.to_vec()).unwrap();
                log.lock().unwrap().push((parts, body.clone()));
                answer(body)
            }
        });
        Self {
            url: listen(app).await,
            requests,
        }
    }

    async fn json(body: Value) -> Self {
        Self::start(move |_| axum::Json(body.clone()).into_response()).await
    }

    fn hits(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn upstream(&self, name: &str, provider: ProviderKind) -> UpstreamConfig {
        upstream(name, provider, &self.url)
    }
}

async fn listen(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

fn upstream(name: &str, provider: ProviderKind, url: &str) -> UpstreamConfig {
    UpstreamConfig {
        name: name.to_string(),
        provider,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: Some("api_key".to_string()),
        api_key: Some(KEY.to_string()),
        base_url: Some(url.to_string()),
        headers: BTreeMap::new(),
        enabled: true,
    }
}

fn config(upstreams: Vec<UpstreamConfig>) -> GatewayConfig {
    GatewayConfig {
        upstreams,
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    }
}

struct Policy {
    allowed_models: Vec<String>,
    tokens: Option<i64>,
    micros: Option<i64>,
}

const OPEN: Policy = Policy {
    allowed_models: Vec::new(),
    tokens: None,
    micros: None,
};

/// The gateway with one app, or more.
struct Gateway {
    state: AppState,
    router: Router,
    token: String,
}

impl Gateway {
    async fn start(config: GatewayConfig) -> Self {
        Self::with_policy(config, OPEN).await
    }

    async fn with_policy(config: GatewayConfig, policy: Policy) -> Self {
        let state = AppState::new(config);
        let token = add_app(&state, "app", policy).await;
        Self {
            router: build_router(state.clone()),
            state,
            token,
        }
    }

    async fn send(&self, path: &str, headers: &[(&str, &str)], body: impl Into<Body>) -> Response {
        self.send_as(&self.token, path, headers, body).await
    }

    async fn send_as(
        &self,
        token: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Response {
        let mut request = Request::post(path)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(body.into()).unwrap();
        self.router.clone().oneshot(request).await.unwrap()
    }
}

async fn add_app(state: &AppState, name: &str, policy: Policy) -> String {
    let token = AppToken::generate().unwrap().expose().to_string();
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: name.to_string(),
            new_token_hash: hash_token(&token),
            rotate: false,
            overlap_secs: 60,
            force: false,
            model_policy_mode: Some(if policy.allowed_models.is_empty() {
                gateway_core::ModelPolicyMode::Denylist
            } else {
                gateway_core::ModelPolicyMode::Allowlist
            }),
            allowed_models: Some(policy.allowed_models),
            daily_token_cap: Some(policy.tokens),
            daily_usd_micros_cap: Some(policy.micros),
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: chrono::Utc::now(),
        })
        .await
        .unwrap();
    token
}

async fn text(response: Response) -> String {
    let body = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

async fn error_code(response: Response) -> String {
    let body: Value = serde_json::from_str(&text(response).await).unwrap();
    body["error"]["code"].as_str().unwrap().to_string()
}

fn event_stream(body: impl Into<Body>) -> Response {
    ([(CONTENT_TYPE, "text/event-stream")], body.into()).into_response()
}

/// An event stream that sends one event and then stays open.
fn endless_stream() -> Response {
    let first = stream::once(async { Ok::<_, io::Error>(Bytes::from("data: {}\n\n")) });
    event_stream(Body::from_stream(first.chain(stream::pending())))
}

/// A body that never ends, as fast as the reader takes it.
fn endless_body() -> Response {
    let part = Bytes::from(vec![b' '; 64 * 1024]);
    let parts = stream::repeat_with(move || Ok::<_, io::Error>(part.clone()));
    Body::from_stream(parts).into_response()
}

fn limits(change: impl FnOnce(&mut LimitsConfig)) -> LimitsConfig {
    let mut limits = LimitsConfig {
        queue_timeout_secs: 0,
        ..LimitsConfig::default()
    };
    change(&mut limits);
    limits
}

#[tokio::test]
async fn oauth_credentials_never_reach_an_upstream() {
    let mock = Mock::json(json!({})).await;
    let gateway = Gateway::start(config(vec![mock.upstream("u", ProviderKind::OpenAi)])).await;
    let body = r#"{"model":"m"}"#;
    for (name, value) in [
        ("user-agent", "agent/1 aisg_secret"),
        ("x-request-id", "sk-ant-oat01-abc"),
        ("traceparent", "ya29.a0AfH6SM"),
        ("tracestate", "k=aisg%255Fsecret"),
        ("accept", "aisg_secret"),
        ("openai-beta", "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.x"),
        ("x-api-key", "aisg_secret"),
        ("proxy-authorization", "Bearer ya29.abc"),
    ] {
        let response = gateway.send(CHAT, &[(name, value)], body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}: {value}");
        assert_eq!(error_code(response).await, "oauth_on_direct_http");
    }
    for query in [
        "a=aisg%255Fsecret",
        "a=sk%252dant%252doat01%252dabc",
        "a=x:ya29.a0AfH6SM",
        "a=YWlzZ19zZWNyZXRfdG9rZW4=",
        "aisg_secret=1",
        "%2561ccess_token=1",
    ] {
        let response = gateway.send(&format!("{CHAT}?{query}"), &[], body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{query}");
    }
    for body in [
        r#"{"model":"x","api_key":"aisg_example"}"#,
        r#"{"model":"x","metadata":{"Authorization":"Bearer sk-ant-oat01-abc"}}"#,
        r#"{"model":"x","messages":[{"content":"ya29.a0AfH6SMexample"}]}"#,
    ] {
        let response = gateway.send(CHAT, &[], body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{body}");
        let text = text(response).await;
        assert!(!text.contains("aisg_example"), "{text}");
    }
    assert_eq!(mock.hits(), 0);

    // Normal traffic with the same headers passes.
    let headers = [
        ("user-agent", "openai-python/1.99.0"),
        ("x-request-id", "0190a3f2-7c1e-7d5a-9b1c-2f3e4d5c6b7a"),
        (
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
    ];
    let body = r#"{"model":"x","messages":[{"role":"user","content":"What is an aisg_ token?"}]}"#;
    let response = gateway.send(CHAT, &headers, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    for (name, value) in headers {
        assert_eq!(requests[0].0.headers[name], value);
    }
    assert_eq!(requests[0].1, body);
}

#[tokio::test]
async fn retired_models_are_refused_under_each_spelling_of_the_key() {
    let mock = Mock::json(json!({})).await;
    let gateway = Gateway::start(config(vec![mock.upstream("u", ProviderKind::LocalLlm)])).await;
    for (body, status) in [
        (r#"{"model":"llama3","Model":"kimi-k2"}"#, 400),
        (r#"{"Model":"kimi-k2"}"#, 403),
        (r#"{"model":"llama3","MODELS":["moonshot-v1"]}"#, 403),
        (
            r#"{"model":"llama3","models":["a"],"Models":["kimi-k2"]}"#,
            400,
        ),
    ] {
        let response = gateway.send(CHAT, &[], body).await;
        assert_eq!(response.status().as_u16(), status, "{body}");
    }
    let models = vec!["m"; 65];
    let body = json!({ "model": "llama3", "models": models }).to_string();
    let response = gateway.send(CHAT, &[], body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn an_app_can_use_only_its_models() {
    let mock = Mock::json(json!({})).await;
    let policy = Policy {
        allowed_models: vec!["gpt-4o-mini".to_string(), "gemini-2*".to_string()],
        ..OPEN
    };
    let upstreams = vec![
        mock.upstream("o", ProviderKind::OpenAi),
        mock.upstream("g", ProviderKind::Gemini),
    ];
    let gateway = Gateway::with_policy(config(upstreams), policy).await;
    for (path, body) in [
        (CHAT, r#"{"model":"o1-pro"}"#),
        (CHAT, r#"{"model":"gpt-4o-mini-2"}"#),
        (CHAT, r#"{"model":"gpt-4o-mini","models":["o1-pro"]}"#),
        (CHAT, r#"{"Model":"o1-pro"}"#),
        (CHAT, "{}"),
        (CHAT, ""),
        ("/v1beta/models/gemini-3-pro:generateContent", "{}"),
        (
            "/v1beta/models/gemini-2.0-flash:generateContent",
            r#"{"model":"o1-pro"}"#,
        ),
    ] {
        let response = gateway.send(path, &[], body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path} {body}");
        assert_eq!(error_code(response).await, "model_not_allowed");
    }
    assert_eq!(mock.hits(), 0);
    for (path, body) in [
        (CHAT, r#"{"model":"gpt-4o-mini"}"#),
        ("/v1beta/models/gemini-2.0-flash:generateContent", "{}"),
    ] {
        assert_eq!(gateway.send(path, &[], body).await.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn an_app_with_a_daily_cap_is_enforced_by_metering() {
    let mock = Mock::json(json!({
        "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
    }))
    .await;
    let gateway = Gateway::start(config(vec![mock.upstream("u", ProviderKind::OpenAi)])).await;

    // Zero token cap refuses any request cleanly with exceeds_daily_cap.
    let zero_tokens = add_app(
        &gateway.state,
        "capped-zero-tokens",
        Policy {
            tokens: Some(0),
            ..OPEN
        },
    )
    .await;
    for path in [CHAT, "/v1/responses"] {
        let response = gateway
            .send_as(&zero_tokens, path, &[], r#"{"model":"gpt-4o-mini"}"#)
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(error_code(response).await, "exceeds_daily_cap");
    }

    // A USD cap on an unpriced model refuses with model_not_priced.
    let unpriced_usd = add_app(
        &gateway.state,
        "capped-unpriced-usd",
        Policy {
            micros: Some(5_000_000),
            ..OPEN
        },
    )
    .await;
    let response = gateway
        .send_as(&unpriced_usd, CHAT, &[], r#"{"model":"unpriced-model"}"#)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(error_code(response).await, "model_not_priced");
    assert_eq!(mock.hits(), 0);

    // An app within its daily token cap succeeds until the cap is exhausted.
    let limited = add_app(
        &gateway.state,
        "capped-limited-tokens",
        Policy {
            tokens: Some(20),
            ..OPEN
        },
    )
    .await;
    let ok = gateway
        .send_as(
            &limited,
            CHAT,
            &[],
            r#"{"model":"gpt-4o-mini","max_tokens":10}"#,
        )
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(mock.hits(), 1);

    // Next request needs > remaining 5 tokens, so it is refused with 429 daily_cap_reached.
    let refused = gateway
        .send_as(
            &limited,
            CHAT,
            &[],
            r#"{"model":"gpt-4o-mini","max_tokens":10}"#,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(refused.headers().contains_key(RETRY_AFTER));
    assert_eq!(error_code(refused).await, "daily_cap_reached");
    assert_eq!(mock.hits(), 1);
}

#[tokio::test]
async fn a_stream_keeps_its_slot_until_it_ends_or_the_client_goes_away() {
    let mock = Mock::start(|_| endless_stream()).await;
    let mut config = config(vec![mock.upstream("u", ProviderKind::OpenAi)]);
    config.limits = limits(|limits| {
        limits.max_concurrent_requests = 2;
        limits.max_concurrent_requests_per_app = 1;
    });
    let gateway = Gateway::start(config).await;
    let other = add_app(&gateway.state, "other", OPEN).await;
    let third = add_app(&gateway.state, "third", OPEN).await;
    let body = r#"{"model":"m"}"#;

    let mut open = gateway.send(CHAT, &[], body).await;
    assert_eq!(open.status(), StatusCode::OK);
    let first = open.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(first.into_data().unwrap(), "data: {}\n\n");

    // The app has no free slot, and its body is not read.
    let unread = Body::from_stream(stream::pending::<Result<Bytes, io::Error>>());
    let refused = gateway.send(CHAT, &[], unread).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.headers()[RETRY_AFTER], "5");
    assert_eq!(error_code(refused).await, "overloaded");

    // Another app has its own share, until the gateway has no slots left.
    let second = gateway.send_as(&other, CHAT, &[], body).await;
    assert_eq!(second.status(), StatusCode::OK);
    let refused = gateway.send_as(&third, CHAT, &[], body).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mock.hits(), 2);

    drop(open);
    let freed = tokio::time::timeout(Duration::from_secs(5), async {
        while gateway.send(CHAT, &[], body).await.status() != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    freed.await.expect("the slot must become free");
}

#[tokio::test]
async fn a_request_waits_for_a_slot_for_a_limited_time() {
    let mock = Mock::json(json!({ "ok": true })).await;
    let mut config = config(vec![mock.upstream("u", ProviderKind::OpenAi)]);
    config.limits = limits(|limits| {
        limits.max_concurrent_requests = 1;
        limits.max_concurrent_requests_per_app = 1;
        limits.queue_timeout_secs = 5;
    });
    let gateway = Gateway::start(config).await;
    // Each response body ends, so each request in the queue gets its turn.
    let requests = (0..20).map(|_| async {
        let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
        let status = response.status();
        text(response).await;
        status
    });
    let statuses = futures_util::future::join_all(requests).await;
    assert_eq!(statuses, [StatusCode::OK; 20]);
}

#[tokio::test]
async fn a_timeout_does_not_send_a_paid_request_again() {
    let hang = |_| {
        let body = Body::from_stream(stream::pending::<Result<Bytes, io::Error>>());
        event_stream(body)
    };
    // The first upstream takes the request and never answers. The second one would.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_url = format!("http://{}", silent.local_addr().unwrap());
    let taken = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&taken);
    tokio::spawn(async move {
        let mut open = Vec::new();
        loop {
            open.push(silent.accept().await.unwrap());
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let healthy = Mock::json(json!({})).await;
    let mut config = config(vec![
        upstream("silent", ProviderKind::OpenAi, &silent_url),
        healthy.upstream("healthy", ProviderKind::OpenAi),
    ]);
    config.limits = limits(|limits| limits.upstream_read_timeout_secs = 1);
    let gateway = Gateway::start(config.clone()).await;
    let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(error_code(response).await, "upstream_timeout");
    assert_eq!((taken.load(Ordering::SeqCst), healthy.hits()), (1, 0));

    // A connection that breaks after the request is also not safe to repeat.
    let broken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.upstreams[0].base_url = Some(format!("http://{}", broken.local_addr().unwrap()));
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = broken.accept().await.unwrap();
            let _ = stream.read(&mut [0; 16]).await;
        }
    });
    let gateway = Gateway::start(config.clone()).await;
    let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(healthy.hits(), 0);

    // Without a connection, the upstream has no request. So the next one can take it.
    config.upstreams[0].base_url = Some("http://127.0.0.1:1".to_string());
    let gateway = Gateway::start(config.clone()).await;
    let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(response.headers()["x-gateway-upstream"], "healthy");
    assert_eq!(healthy.hits(), 1);

    // The total deadline also ends a stream that has started.
    let mock = Mock::start(hang).await;
    config.upstreams = vec![mock.upstream("u", ProviderKind::OpenAi)];
    config.limits = limits(|limits| limits.upstream_total_timeout_secs = 1);
    let gateway = Gateway::start(config).await;
    let start = Instant::now();
    let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.into_body().collect().await.is_err());
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_client_that_stops_reading_loses_its_slot_at_the_deadline() {
    let mock = Mock::start(|_| endless_body()).await;
    let mut config = config(vec![mock.upstream("u", ProviderKind::OpenAi)]);
    config.limits = limits(|limits| {
        limits.max_concurrent_requests = 1;
        limits.max_concurrent_requests_per_app = 1;
        limits.upstream_total_timeout_secs = 1;
        limits.queue_timeout_secs = 10;
    });
    let gateway = Gateway::start(config).await;
    let unread = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(unread.status(), StatusCode::OK);
    let next = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(next.status(), StatusCode::OK);
    drop(unread);
}

#[tokio::test]
async fn a_request_body_has_a_size_limit_and_a_time_limit() {
    let mock = Mock::json(json!({})).await;
    let mut config = config(vec![mock.upstream("u", ProviderKind::OpenAi)]);
    config.limits = limits(|limits| {
        limits.max_body_bytes = 1000;
        limits.body_read_timeout_secs = 1;
    });
    let gateway = Gateway::start(config).await;
    let sized = |len: usize| format!(r#"{{"model":"m","x":"{}"}}"#, "a".repeat(len - 20));
    assert_eq!(sized(1000).len(), 1000);
    let response = gateway.send(CHAT, &[], sized(1000)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = gateway.send(CHAT, &[], sized(1001)).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let start = stream::once(async { Ok::<_, io::Error>(Bytes::from("{")) });
    let slow = Body::from_stream(start.chain(stream::pending()));
    let response = gateway.send(CHAT, &[], slow).await;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(mock.hits(), 1);
}

/// Serves the gateway on a real port. Returns its address, and a sender that stops it.
async fn serve_on_port(
    gateway: &Gateway,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let router = gateway.router.clone();
    let limits = gateway.state.config.limits.clone();
    let server = tokio::spawn(async move {
        let shutdown = async {
            let _ = stopped.await;
        };
        serve(listener, router, &limits, shutdown).await;
    });
    (address, stop, server)
}

#[tokio::test]
async fn a_connection_that_sends_no_request_head_is_closed() {
    let mut config = config(Vec::new());
    config.limits = limits(|limits| limits.header_read_timeout_secs = 1);
    let gateway = Gateway::start(config).await;
    let (address, stop, server) = serve_on_port(&gateway).await;

    let mut slow = TcpStream::connect(address).await.unwrap();
    slow.write_all(b"GET /healthz HTTP/1.1\r\nhost: a\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), slow.read_to_end(&mut answer))
        .await
        .expect("the server must close the connection")
        .unwrap();
    assert!(!answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");

    let mut good = TcpStream::connect(address).await.unwrap();
    good.write_all(b"GET /healthz HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    good.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the server must stop")
        .unwrap();
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn a_client_that_accepts_nothing_is_disconnected() {
    let mock = Mock::start(|_| endless_body()).await;
    let mut config = config(vec![mock.upstream("u", ProviderKind::OpenAi)]);
    config.limits = limits(|limits| {
        limits.max_concurrent_requests = 1;
        limits.max_concurrent_requests_per_app = 1;
        limits.queue_timeout_secs = 10;
        limits.response_write_timeout_secs = 1;
    });
    let gateway = Gateway::start(config).await;
    let (address, _stop, _server) = serve_on_port(&gateway).await;

    let mut client = TcpStream::connect(address).await.unwrap();
    let body = r#"{"model":"m"}"#;
    let head = format!(
        "POST {CHAT} HTTP/1.1\r\nhost: a\r\nauthorization: Bearer {}\r\ncontent-length: {}\r\n\r\n",
        gateway.token,
        body.len()
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(body.as_bytes()).await.unwrap();
    let mut start = [0; 12];
    client.read_exact(&mut start).await.unwrap();
    assert_eq!(&start, b"HTTP/1.1 200");

    // The client reads no more. Its slot becomes free long before the total deadline.
    let next = gateway.send(CHAT, &[], body).await;
    assert_eq!(next.status(), StatusCode::OK);
    drop(client);
}

#[tokio::test]
async fn a_large_event_with_wide_characters_reaches_the_client() {
    let event = format!(
        "event: response.completed\ndata: {{\"t\":\"{}\"}}\n\ndata: [DONE]\n\n",
        "é".repeat(40_000)
    );
    for pad in ["", "a"] {
        let body = event.replace("\"t\":\"", &format!("\"t\":\"{pad}"));
        let expected = body.clone();
        let mock = Mock::start(move |_| event_stream(body.clone())).await;
        let gateway = Gateway::start(config(vec![mock.upstream("u", ProviderKind::OpenAi)])).await;
        let response = gateway.send("/v1/responses", &[], r#"{"model":"m"}"#).await;
        assert!(text(response).await == expected);
    }
}

#[tokio::test]
async fn no_answer_shows_a_configured_secret_or_an_internal_address() {
    let echo = |status: StatusCode, content_type: &'static str| {
        move |body: String| {
            let request: Value = serde_json::from_str(&body).unwrap();
            let text = request["echo"].as_str().unwrap().to_string();
            let headers = [
                (CONTENT_TYPE.as_str(), content_type),
                ("openai-organization", "acme-internal"),
                ("anthropic-organization-id", "acme-internal"),
                ("x-request-id", "r1"),
            ];
            (status, headers, text).into_response()
        }
    };
    let secrets = [
        KEY,
        "tenant-secret-value",
        "acme-internal",
        "10.1.2.3",
        "vllm.svc.cluster.local",
    ];
    let leak =
        format!("Bearer {KEY} tenant-secret-value 10.1.2.3:80 http://vllm.svc.cluster.local/v1");
    for (status, content_type, text_to_echo) in [
        (StatusCode::BAD_REQUEST, "text/plain", leak.clone()),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "application/json",
            json!({ "error": leak }).to_string(),
        ),
        (
            StatusCode::OK,
            "text/event-stream",
            format!("event: error\ndata: {leak}\n\n"),
        ),
        (
            StatusCode::OK,
            "text/event-stream",
            format!("data: {}\n\n", json!({ "error": { "message": leak } })),
        ),
        (
            StatusCode::OK,
            "application/json",
            json!({ "echo": KEY }).to_string(),
        ),
    ] {
        let mock = Mock::start(echo(status, content_type)).await;
        let mut upstream = mock.upstream("u", ProviderKind::OpenAi);
        upstream.headers = BTreeMap::from([(
            "x-portkey-api-key".to_string(),
            "Token tenant-secret-value".to_string(),
        )]);
        let gateway = Gateway::start(config(vec![upstream])).await;
        let body = json!({ "model": "m", "echo": text_to_echo }).to_string();
        let response = gateway.send(CHAT, &[], body).await;
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["x-request-id"], "r1");
        let headers = format!("{:?}", response.headers());
        let text = text(response).await;
        assert!(text.contains("[REDACTED]"), "{text}");
        for secret in secrets {
            assert!(!text.contains(secret), "{secret} in {text}");
            assert!(!headers.contains(secret), "{secret} in {headers}");
        }
    }

    // A large error body must not end with the first part of the key.
    let body = format!("{KEY} ").repeat(5000);
    let mock = Mock::start(move |_| (StatusCode::BAD_REQUEST, body.clone()).into_response()).await;
    let gateway = Gateway::start(config(vec![mock.upstream("u", ProviderKind::OpenAi)])).await;
    let text = text(gateway.send(CHAT, &[], r#"{"model":"m"}"#).await).await;
    assert!(text.len() <= 64 * 1024 && !text.contains("opaq"));

    // Neither a failed connection nor a blocked address names the host.
    let url = "http://127.0.0.1:1/secret-base";
    let gateway = Gateway::start(config(vec![upstream("u", ProviderKind::OpenAi, url)])).await;
    let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let text = self::text(response).await;
    assert!(
        !text.contains("127.0.0.1") && !text.contains("secret-base"),
        "{text}"
    );
}

#[tokio::test]
async fn a_broken_answer_does_not_end_with_a_part_of_the_key() {
    for content_type in ["application/json", "text/event-stream"] {
        let broken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", broken.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = broken.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await;
            let part = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: 9999\r\n\r\n\
                 data: hello\n\ndata: {}",
                &KEY[..KEY.len() - 1]
            );
            stream.write_all(part.as_bytes()).await.unwrap();
        });
        let gateway = Gateway::start(config(vec![upstream("u", ProviderKind::OpenAi, &url)])).await;
        let mut body = gateway
            .send(CHAT, &[], r#"{"model":"m"}"#)
            .await
            .into_body();
        let mut received = Vec::new();
        let is_broken = loop {
            match body.frame().await {
                Some(Ok(frame)) => received.extend(frame.into_data().unwrap()),
                Some(Err(_)) => break true,
                None => break false,
            }
        };
        let received = String::from_utf8(received).unwrap();
        assert!(is_broken, "{content_type}");
        assert!(received.starts_with("data: hello\n\n"), "{received}");
        assert!(!received.contains("opaque"), "{received}");
    }
}

#[tokio::test]
async fn a_status_that_can_follow_a_paid_answer_does_not_repeat_the_request() {
    for (status, is_repeated) in [
        (429, true),
        (500, true),
        (502, true),
        (503, true),
        (525, true),
        (529, true),
        // The proxy in front of the first upstream stopped waiting. The upstream can still work.
        (504, false),
        (524, false),
        (520, false),
        (501, false),
        (400, false),
    ] {
        let status = StatusCode::from_u16(status).unwrap();
        let first = Mock::start(move |_| status.into_response()).await;
        let second = Mock::json(json!({})).await;
        let gateway = Gateway::start(config(vec![
            first.upstream("first", ProviderKind::OpenAi),
            second.upstream("second", ProviderKind::OpenAi),
        ]))
        .await;
        let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
        let expected = if is_repeated { StatusCode::OK } else { status };
        assert_eq!(response.status(), expected, "{status}");
        assert_eq!((first.hits(), second.hits()), (1, usize::from(is_repeated)));
    }
}

#[tokio::test]
async fn the_check_of_a_large_body_does_not_stop_other_requests() {
    let gateway = Gateway::start(config(Vec::new())).await;
    // Each string looks like a token until the gateway has decoded it.
    let strings = vec![r#""eyJhIjoxfQ.eyJhIjoxfQ.x""#; 20_000].join(",");
    let body = format!(r#"{{"model":"m","x":[{strings}]}}"#);
    let mut check = std::pin::pin!(gateway.send(CHAT, &[], body));
    // This test has one thread. A check on that thread would leave no time for the ticks.
    let mut ticks = 0;
    let response = loop {
        tokio::select! {
            response = &mut check => break response,
            () = tokio::time::sleep(Duration::from_millis(1)) => ticks += 1,
        }
    };
    assert_eq!(error_code(response).await, "no_matching_upstream");
    assert!(ticks > 0);
}

#[tokio::test]
async fn only_the_operator_can_let_apps_select_an_upstream() {
    let mock = Mock::json(json!({})).await;
    let upstreams = vec![
        mock.upstream("a", ProviderKind::OpenAi),
        mock.upstream("b", ProviderKind::OpenAi),
    ];
    let mut config = config(upstreams);
    let pin = [("x-gateway-upstream", "b")];
    let gateway = Gateway::start(config.clone()).await;
    let response = gateway.send(CHAT, &pin, r#"{"model":"m"}"#).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(error_code(response).await, "upstream_pinning_disabled");
    assert_eq!(mock.hits(), 0);

    config.allow_upstream_pinning = true;
    let gateway = Gateway::start(config).await;
    let response = gateway.send(CHAT, &pin, r#"{"model":"m"}"#).await;
    assert_eq!(response.headers()["x-gateway-upstream"], "b");
    let unknown = [("x-gateway-upstream", "c")];
    let response = gateway.send(CHAT, &unknown, r#"{"model":"m"}"#).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn server_errors_for_one_app_leave_the_upstream_open_for_others() {
    let flaky = Mock::start(|body| {
        if body.contains("poison") {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        } else {
            axum::Json(json!({})).into_response()
        }
    })
    .await;
    let backup = Mock::json(json!({})).await;
    let gateway = Gateway::start(config(vec![
        flaky.upstream("flaky", ProviderKind::OpenAi),
        backup.upstream("backup", ProviderKind::OpenAi),
    ]))
    .await;
    let other = add_app(&gateway.state, "other", OPEN).await;
    for _ in 0..3 {
        gateway.send(CHAT, &[], r#"{"model":"poison"}"#).await;
    }
    let good = r#"{"model":"m"}"#;
    let response = gateway.send(CHAT, &[], good).await;
    assert_eq!(response.headers()["x-gateway-upstream"], "backup");
    let response = gateway.send_as(&other, CHAT, &[], good).await;
    assert_eq!(response.headers()["x-gateway-upstream"], "flaky");
}

const TRANSLATE: [(&str, &str); 1] = [("x-gateway-translate", "true")];

#[tokio::test]
async fn translation_refuses_what_it_cannot_do_before_a_paid_request() {
    let mock = Mock::json(json!({ "choices": [{ "message": { "content": "a" } }] })).await;
    let mut config = config(vec![mock.upstream("u", ProviderKind::OpenAi)]);
    config.limits = limits(|limits| limits.max_body_bytes = 200_000);
    let gateway = Gateway::start(config).await;
    let gemini = |action: &str| format!("/v1beta/models/m:{action}");
    let contents = r#"{"contents":[{"parts":[{"text":"a"}]}]}"#.to_string();
    let message = r#"{"role":"user","content":"a"}"#;
    let messages = |list: String| format!(r#"{{"model":"m","messages":[{list}]}}"#);
    for (path, body) in [
        (gemini("countTokens"), contents.clone()),
        (gemini("streamGenerateContent"), contents.clone()),
        (gemini("generateContent?alt=sse"), contents.clone()),
        (
            gemini("generateContent"),
            r#"{"contents":[{"parts":[{"fileData":{"fileUri":"x"}}]}]}"#.to_string(),
        ),
        (MESSAGES.to_string(), messages(format!("{message},0"))),
        (
            MESSAGES.to_string(),
            messages(vec![message; 2049].join(",")),
        ),
        // 90,000 numbers need much more memory than their 180 KB of text.
        (MESSAGES.to_string(), messages(vec!["0"; 90_000].join(","))),
        (
            MESSAGES.to_string(),
            messages(r#"{"role":"user","content":[{"type":"document","source":{}}]}"#.to_string()),
        ),
    ] {
        let response = gateway.send(&path, &TRANSLATE, body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(error_code(response).await, "translation_failed", "{path}");
    }
    assert_eq!(mock.hits(), 0);

    let response = gateway
        .send(&gemini("generateContent"), &TRANSLATE, contents)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(mock.requests.lock().unwrap()[0].0.uri.path(), CHAT);

    // Gemini needs more text for a message, so this body grows from 60 KB to more than the limit.
    let mock = Mock::json(json!({})).await;
    let mut config = self::config(vec![mock.upstream("g", ProviderKind::Gemini)]);
    config.limits = limits(|limits| limits.max_body_bytes = 70_000);
    let gateway = Gateway::start(config).await;
    let body = messages(vec![message; 2000].join(","));
    let response = gateway.send(CHAT, &TRANSLATE, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(text(response).await.contains("70000 bytes"));
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn a_translated_answer_has_a_size_limit_and_keeps_its_slot() {
    let mock = Mock::start(|body| {
        if body.contains("endless") {
            return endless_body();
        }
        if body.contains("many") {
            let values = vec!["0"; 70_000].join(",");
            return format!(r#"{{"choices":[{values}]}}"#).into_response();
        }
        axum::Json(json!({ "choices": [{ "message": { "content": "a" } }] })).into_response()
    })
    .await;
    let mut config = config(vec![mock.upstream("u", ProviderKind::OpenAi)]);
    config.limits = limits(|limits| {
        limits.max_body_bytes = 1024 * 1024;
        limits.max_concurrent_requests = 1;
        limits.max_concurrent_requests_per_app = 1;
    });
    let gateway = Gateway::start(config).await;
    let request = |model: &str| {
        json!({ "model": model, "messages": [{ "role": "user", "content": "a" }] }).to_string()
    };
    for model in ["endless", "many"] {
        let response = gateway.send(MESSAGES, &TRANSLATE, request(model)).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{model}");
        assert_eq!(error_code(response).await, "upstream_response_error");
    }

    let unread = gateway.send(MESSAGES, &TRANSLATE, request("m")).await;
    assert_eq!(unread.status(), StatusCode::OK);
    let refused = gateway.send(MESSAGES, &TRANSLATE, request("m")).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    let answer: Value = serde_json::from_str(&text(unread).await).unwrap();
    assert_eq!(answer["content"][0]["text"], "a");
}

#[tokio::test]
async fn a_translated_failure_stays_a_failure_and_a_tool_call_stays_a_tool_call() {
    let mock = Mock::start(|body| {
        let request: Value = serde_json::from_str(&body).unwrap();
        axum::Json(match request["model"].as_str().unwrap() {
            "failure" => json!({ "error": { "message": format!("quota for {KEY}") } }),
            "refusal" => json!({ "choices": [{
                "message": { "content": null, "refusal": "No." }, "finish_reason": "stop",
            }] }),
            _ => json!({ "choices": [{
                "message": { "content": null, "tool_calls": [{
                    "id": "t1",
                    "type": "function",
                    "function": { "name": "weather", "arguments": "{\"city\":\"Hanoi\"}" },
                }] },
                "finish_reason": "tool_calls",
            }] }),
        })
        .into_response()
    })
    .await;
    let gateway = Gateway::start(config(vec![mock.upstream("u", ProviderKind::OpenAi)])).await;
    let ask = |model: &str| {
        let body = json!({ "model": model, "messages": [{ "role": "user", "content": "a" }] });
        gateway.send(MESSAGES, &TRANSLATE, body.to_string())
    };

    let failure = ask("failure").await;
    assert_eq!(failure.status(), StatusCode::BAD_GATEWAY);
    let failure = text(failure).await;
    assert!(
        failure.contains("quota") && !failure.contains(KEY),
        "{failure}"
    );

    let refusal: Value = serde_json::from_str(&text(ask("refusal").await).await).unwrap();
    assert_eq!(refusal["stop_reason"], "refusal");
    assert_eq!(refusal["content"][0]["text"], "No.");

    let call: Value = serde_json::from_str(&text(ask("tool").await).await).unwrap();
    assert_eq!(call["stop_reason"], "tool_use");
    assert_eq!(
        call["content"][0],
        json!({ "type": "tool_use", "id": "t1", "name": "weather", "input": { "city": "Hanoi" } })
    );
}

#[tokio::test]
async fn http_200_json_error_body_redacts_short_secret_and_internal_ip() {
    let mock = Mock::start(|_| {
        axum::Json(json!({
            "error": { "message": "failed with short-1 at http://10.1.2.3:8000/v1" }
        }))
        .into_response()
    })
    .await;
    let mut upstream = mock.upstream("u", ProviderKind::OpenAi);
    upstream
        .headers
        .insert("x-tenant-key".to_string(), "Bearer short-1".to_string());
    let gateway = Gateway::start(config(vec![upstream])).await;
    let response = gateway.send(CHAT, &[], r#"{"model":"m"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = text(response).await;
    assert!(!body.contains("short-1"), "{body}");
    assert!(!body.contains("10.1.2.3"), "{body}");
    assert!(body.contains("[REDACTED]"), "{body}");
}
