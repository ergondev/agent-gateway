use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::stream;
use gateway_admin::grpc::proto;
use gateway_admin::grpc::proto::admin_service_client::AdminServiceClient;
use gateway_core::{
    hash_token, AdminToken, CredentialKind, GatewayConfig, ProviderKind, Track, UpstreamConfig,
};
use gateway_metering::{
    Caps, Charge, CircuitBreaker, DailyUsage, IctDay, InMemoryMeteringStore, LedgerCursor,
    LedgerRow, LedgerStore, Meter, NewTurn, PriceCatalog, Receipt, RunawayLimits, Scope,
    UsageFilter, UsageQuery, UsageRollup,
};
use gateway_server::{
    build_router, drain_breaker_bounded, spawn_metering_background_tasks, AppState,
};
use gateway_store::{StoreError, UpsertAppTokenRequest};
use http_body_util::BodyExt;
use prost_types::Timestamp;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tonic::metadata::MetadataValue;
use tonic::service::Interceptor;
use tonic::transport::Endpoint;
use tonic::Code;
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "admin-test-token-for-metering";
const APP_TOKEN: &str = "agw_metering_test_app_token";
const CHAT_PATH: &str = "/v1/chat/completions";

struct MockUpstream {
    base_url: String,
    _task: tokio::task::JoinHandle<()>,
}

impl MockUpstream {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(String) -> Response + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        let router = Router::new().fallback(any(move |body: Bytes| {
            let handler = Arc::clone(&handler);
            async move { handler(String::from_utf8_lossy(&body).into_owned()) }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            base_url: format!("http://{addr}"),
            _task: task,
        }
    }

    fn config(&self, name: &str, provider: ProviderKind) -> UpstreamConfig {
        UpstreamConfig {
            name: name.to_string(),
            provider,
            track: Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            auth_mode: Some("api_key".to_string()),
            api_key: Some("test-upstream-key".to_string()),
            base_url: Some(self.base_url.clone()),
            headers: BTreeMap::new(),
            enabled: true,
        }
    }
}

fn test_config(upstreams: Vec<UpstreamConfig>) -> GatewayConfig {
    GatewayConfig {
        upstreams,
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    }
}

async fn setup_app(state: &AppState, name: &str, token: &str, daily_token_cap: Option<i64>) {
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: name.to_string(),
            new_token_hash: hash_token(token),
            overlap_secs: 60,
            rotate: false,
            force: false,
            allowed_models: Some(Vec::new()),
            daily_token_cap: Some(daily_token_cap),
            daily_usd_micros_cap: Some(None),
            enabled: Some(true),
            now: Utc::now(),
        })
        .await
        .expect("register app");
}

async fn response_json(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

async fn send_proxy(
    router: &Router,
    app_token: &str,
    path: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> Response {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(AUTHORIZATION, format!("Bearer {app_token}"))
        .header(CONTENT_TYPE, "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Body::from(body.to_string())).unwrap();
    router.clone().oneshot(req).await.unwrap()
}

async fn send_admin(router: &Router, method: Method, path: &str, body: Option<Value>) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"));
    let body = match body {
        Some(val) => {
            builder = builder.header(CONTENT_TYPE, "application/json");
            Body::from(val.to_string())
        }
        None => Body::empty(),
    };
    let req = builder.body(body).unwrap();
    router.clone().oneshot(req).await.unwrap()
}

#[derive(Clone)]
struct AdminAuthInterceptor(String);

impl Interceptor for AdminAuthInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        let value = MetadataValue::try_from(format!("Bearer {}", self.0)).unwrap();
        request.metadata_mut().insert("authorization", value);
        Ok(request)
    }
}

/// A ledger store that always fails with a sensitive internal error string.
struct FailingLedgerStore;

#[async_trait]
impl LedgerStore for FailingLedgerStore {
    async fn reserve(&self, _: &NewTurn, _: &Caps) -> Result<Option<i64>, StoreError> {
        Err(StoreError::Unavailable(
            "postgres://gateway:supersecret@db.internal:5432/gateway connection refused"
                .to_string(),
        ))
    }

    async fn raise(&self, _: &str, _: i64, _: Charge, _: &Caps) -> Result<bool, StoreError> {
        Err(StoreError::Unavailable("secret".to_string()))
    }

    async fn settle(&self, _: &str, _: i64, _: &Receipt) -> Result<bool, StoreError> {
        Err(StoreError::Unavailable("secret".to_string()))
    }

    async fn daily_usage(&self, _: &str, _: IctDay) -> Result<DailyUsage, StoreError> {
        Err(StoreError::Unavailable("secret".to_string()))
    }

    async fn rollup(&self, _: &UsageQuery) -> Result<Vec<UsageRollup>, StoreError> {
        Err(StoreError::Unavailable("secret".to_string()))
    }

    async fn rows(
        &self,
        _: &UsageFilter,
        _: Option<LedgerCursor>,
        _: u32,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        Err(StoreError::Unavailable("secret".to_string()))
    }

    async fn reap_abandoned(&self, _: DateTime<Utc>, _: DateTime<Utc>) -> Result<u64, StoreError> {
        Err(StoreError::Unavailable("secret".to_string()))
    }
}

#[tokio::test]
async fn proxy_buffered_and_streaming_routes_admit_cover_settle_and_default_session() {
    let mock = MockUpstream::start(|body| {
        if body.contains("\"stream\":true") {
            let chunks = vec![
                Ok::<Bytes, Infallible>(Bytes::from(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                )),
                Ok(Bytes::from(
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":8}}\n\n",
                )),
                Ok(Bytes::from("data: [DONE]\n\n")),
            ];
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream")
                .body(Body::from_stream(stream::iter(chunks)))
                .unwrap()
        } else {
            axum::Json(json!({
                "id": "chatcmpl-1",
                "choices": [{"message": {"role": "assistant", "content": "hello"}}],
                "usage": {"prompt_tokens": 15, "completion_tokens": 25}
            }))
            .into_response()
        }
    })
    .await;

    let cfg = test_config(vec![mock.config("openai-local", ProviderKind::OpenAi)]);
    let state = AppState::new(cfg).with_admin_token(AdminToken::new(ADMIN_TOKEN));
    setup_app(&state, "demo-app", APP_TOKEN, None).await;
    let router = build_router(state.clone());

    // 1. Buffered call with NO session or agent headers -> should get default session "default" (L1).
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = response_json(res).await;

    // 2. Streaming SSE call -> should cover & settle usage.
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"stream"}]}"#,
        &[("x-gateway-session", "sess-stream")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body_bytes).contains("[DONE]"));

    // Verify both settled turns appear in the metering ledger.
    let rows = state
        .report_ledger
        .rows(&UsageFilter::default(), None, 20)
        .await
        .expect("query ledger rows");
    assert_eq!(rows.len(), 2);

    let buffered_row = rows
        .iter()
        .find(|r| r.session_id.as_deref() == Some("default"))
        .expect("PR #14 L1: default session assigned when neither session nor agent supplied");
    assert_eq!(buffered_row.usage.input_tokens, 15);
    assert_eq!(buffered_row.usage.output_tokens, 25);
    assert_eq!(buffered_row.status_code, Some(200));

    let stream_row = rows
        .iter()
        .find(|r| r.session_id.as_deref() == Some("sess-stream"))
        .expect("streaming row recorded");
    assert_eq!(stream_row.usage.input_tokens, 12);
    assert_eq!(stream_row.usage.output_tokens, 8);
    assert_eq!(stream_row.status_code, Some(200));
}

#[tokio::test]
async fn store_error_and_policy_refusals_never_leak_internal_details() {
    let mock = MockUpstream::start(|_| axum::Json(json!({"ok": true})).into_response()).await;
    let cfg = test_config(vec![mock.config("openai-local", ProviderKind::OpenAi)]);

    // 1. Failing ledger store -> safe 503 metering_unavailable, no postgres/supersecret leak.
    let failing_store: Arc<dyn LedgerStore> = Arc::new(FailingLedgerStore);
    let runaway_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::with_max_concurrency(runaway_store, RunawayLimits::default(), 2);
    let meter = Meter::new(
        PriceCatalog::default(),
        failing_store.clone(),
        breaker.clone(),
    );
    let state = AppState::new(cfg.clone()).with_metering(meter, breaker, failing_store);
    setup_app(&state, "fail-app", APP_TOKEN, None).await;
    let router = build_router(state);

    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini"}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response_json(res).await;
    assert_eq!(body["error"]["code"], "metering_unavailable");
    let text = body.to_string();
    assert!(!text.contains("postgres"), "leaked postgres URL: {text}");
    assert!(!text.contains("supersecret"), "leaked secret: {text}");

    // 2. PR #14 L2: allowed_providers enforced on proxy route.
    let state_l2 = AppState::new(cfg.clone()).with_allowed_providers(vec![ProviderKind::Anthropic]);
    setup_app(&state_l2, "l2-app", APP_TOKEN, None).await;
    let router_l2 = build_router(state_l2);
    let res = send_proxy(
        &router_l2,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini"}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body = response_json(res).await;
    assert_eq!(body["error"]["code"], "provider_not_allowed");

    // 3. PR #14 L3: deny_by_default_models enforced when allowlist is empty.
    let state_l3 = AppState::new(cfg).with_deny_by_default_models(true);
    setup_app(&state_l3, "l3-app", APP_TOKEN, None).await;
    let router_l3 = build_router(state_l3);
    let res = send_proxy(
        &router_l3,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini"}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body = response_json(res).await;
    assert_eq!(body["error"]["code"], "model_not_allowed");
}

#[tokio::test]
async fn circuit_breaker_trip_aborts_inflight_upstream_call() {
    let upstream_entered = Arc::new(Notify::new());
    let entered_clone = Arc::clone(&upstream_entered);

    // Mock upstream that signals entry and then hangs indefinitely.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_router = Router::new().fallback(any(move || {
        let entered = Arc::clone(&entered_clone);
        async move {
            entered.notify_one();
            std::future::pending::<Response>().await
        }
    }));
    let _mock_task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let cfg = test_config(vec![UpstreamConfig {
        name: "slow-openai".to_string(),
        provider: ProviderKind::OpenAi,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: Some("api_key".to_string()),
        api_key: Some("test-key".to_string()),
        base_url: Some(format!("http://{addr}")),
        headers: BTreeMap::new(),
        enabled: true,
    }]);

    let state = AppState::new(cfg).with_admin_token(AdminToken::new(ADMIN_TOKEN));
    setup_app(&state, "abort-app", APP_TOKEN, None).await;
    let router = build_router(state.clone());

    let router_clone = router.clone();
    let inflight = tokio::spawn(async move {
        send_proxy(
            &router_clone,
            APP_TOKEN,
            CHAT_PATH,
            r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hang"}]}"#,
            &[("x-gateway-session", "sess-hang")],
        )
        .await
    });

    // Wait until the upstream has actually received the request.
    tokio::time::timeout(Duration::from_secs(5), upstream_entered.notified())
        .await
        .expect("upstream should receive the request");

    // Trip the circuit breaker for this app while the upstream request is in flight.
    let scope = Scope::app("abort-app");
    let now = Utc::now();
    state
        .breaker
        .trip(&scope, Some(now + ChronoDuration::seconds(60)), now)
        .await
        .expect("trip breaker");

    // The in-flight proxy call must abort promptly with 429 runaway_stopped.
    let response = tokio::time::timeout(Duration::from_secs(5), inflight)
        .await
        .expect("in-flight request must abort promptly when breaker trips")
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key(RETRY_AFTER));
    let body = response_json(response).await;
    assert_eq!(body["error"]["code"], "runaway_circuit_open");
}

#[tokio::test]
async fn admin_usage_reports_range_validation_and_runaway_work_over_rest_and_grpc() {
    let mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 30, "completion_tokens": 10}
        }))
        .into_response()
    })
    .await;

    let cfg = test_config(vec![mock.config("openai-local", ProviderKind::OpenAi)]);
    let state = AppState::new(cfg).with_admin_token(AdminToken::new(ADMIN_TOKEN));
    setup_app(&state, "admin-app", APP_TOKEN, None).await;
    let router = build_router(state);

    // Execute one metered proxy request so usage reports have real data.
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini"}"#,
        &[("x-gateway-session", "sess-admin")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = response_json(res).await;

    // 1. REST usage summary & ledger backed by MeteringUsage.
    let res = send_admin(
        &router,
        Method::GET,
        "/v1/admin/usage/summary?app=admin-app",
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let summary = response_json(res).await;
    assert_eq!(summary["totals"]["requests"], 1);
    assert_eq!(summary["totals"]["input_tokens"], 30);
    assert_eq!(summary["totals"]["output_tokens"], 10);

    let res = send_admin(
        &router,
        Method::GET,
        "/v1/admin/usage/ledger?app=admin-app",
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let ledger = response_json(res).await;
    assert_eq!(ledger["rows"].as_array().unwrap().len(), 1);

    // 2. REST time-range validation (> 90 days -> 400 Bad Request).
    let now = Utc::now();
    let too_old = (now - ChronoDuration::days(120)).to_rfc3339();
    let now_str = now.to_rfc3339();
    let res = send_admin(
        &router,
        Method::GET,
        &format!(
            "/v1/admin/usage/summary?since={}&until={}",
            too_old.replace('+', "%2B"),
            now_str.replace('+', "%2B")
        ),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // 3. REST runaway trip -> proxy blocked -> list -> reset -> proxy allowed.
    let res = send_admin(
        &router,
        Method::POST,
        "/v1/admin/runaway/trip",
        Some(json!({
            "scope_key": "admin-app",
            "duration_secs": 120,
            "reason": "operator test"
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let tripped = response_json(res).await;
    assert_eq!(tripped["scope_key"], "admin-app");

    let list_res = send_admin(&router, Method::GET, "/v1/admin/runaway?tripped=true", None).await;
    assert_eq!(list_res.status(), StatusCode::OK);
    let listed = response_json(list_res).await;
    assert_eq!(listed["breakers"].as_array().unwrap().len(), 1);
    assert_eq!(listed["breakers"][0]["scope_key"], "admin-app");

    // Proxy call is now blocked by the tripped breaker.
    let blocked = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini"}"#,
        &[],
    )
    .await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Reset via REST.
    let reset_res = send_admin(
        &router,
        Method::POST,
        "/v1/admin/runaway",
        Some(json!({ "scope_key": "admin-app" })),
    )
    .await;
    assert_eq!(reset_res.status(), StatusCode::OK);

    // Proxy call succeeds again.
    let allowed = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini"}"#,
        &[],
    )
    .await;
    assert_eq!(allowed.status(), StatusCode::OK);

    // 4. gRPC QueryUsage, range validation, and List/Trip/ResetRunawayBreaker on the same server.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serve_router = router.clone();
    let _server = tokio::spawn(async move {
        let _ = axum::serve(listener, serve_router).await;
    });

    let channel = Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = AdminServiceClient::with_interceptor(
        channel,
        AdminAuthInterceptor(ADMIN_TOKEN.to_string()),
    );

    let usage = client
        .query_usage(proto::QueryUsageRequest {
            filter: Some(proto::UsageFilter {
                app: Some("admin-app".to_string()),
                ..Default::default()
            }),
            ledger_page_size: 20,
            ..Default::default()
        })
        .await
        .expect("gRPC QueryUsage")
        .into_inner();
    assert_eq!(usage.totals.unwrap().requests, 2);
    assert_eq!(usage.ledger.len(), 2);

    // gRPC range > 90 days -> InvalidArgument.
    let err = client
        .query_usage(proto::QueryUsageRequest {
            filter: Some(proto::UsageFilter {
                since: Some(Timestamp {
                    seconds: (now - ChronoDuration::days(100)).timestamp(),
                    nanos: 0,
                }),
                until: Some(Timestamp {
                    seconds: now.timestamp(),
                    nanos: 0,
                }),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // gRPC TripRunawayBreaker -> ListRunawayBreakers -> ResetRunawayBreaker.
    let tripped = client
        .trip_runaway_breaker(proto::TripRunawayBreakerRequest {
            scope_key: "admin-app".to_string(),
            duration_secs: Some(90),
            reason: Some("grpc trip".to_string()),
        })
        .await
        .expect("gRPC TripRunawayBreaker")
        .into_inner();
    assert_eq!(tripped.breaker.unwrap().scope_key, "admin-app");

    let listed = client
        .list_runaway_breakers(proto::ListRunawayBreakersRequest {
            tripped: Some(true),
        })
        .await
        .expect("gRPC ListRunawayBreakers")
        .into_inner();
    assert_eq!(listed.breakers.len(), 1);
    assert_eq!(listed.breakers[0].scope_key, "admin-app");

    let reset = client
        .reset_runaway_breaker(proto::ResetRunawayBreakerRequest {
            scope_key: "admin-app".to_string(),
        })
        .await
        .expect("gRPC ResetRunawayBreaker")
        .into_inner();
    assert!(reset.reset);

    let after_reset = client
        .list_runaway_breakers(proto::ListRunawayBreakersRequest {
            tripped: Some(true),
        })
        .await
        .expect("gRPC ListRunawayBreakers after reset")
        .into_inner();
    assert!(after_reset.breakers.is_empty());
}

#[tokio::test]
async fn sigterm_cancellation_stops_watch_and_reaper_and_drains_breaker_within_budget() {
    let state = AppState::new(GatewayConfig::default());
    let shutdown = CancellationToken::new();

    let bg_handle = spawn_metering_background_tasks(
        state.breaker.clone(),
        state.meter.clone(),
        shutdown.clone(),
        Duration::from_millis(50),
        Duration::from_secs(300),
    );
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Simulate SIGTERM cancelling background metering tasks.
    shutdown.cancel();

    tokio::time::timeout(Duration::from_secs(2), bg_handle)
        .await
        .expect("CircuitBreaker::watch and reaper should exit promptly on cancel")
        .unwrap();

    // Drain breaker with a bounded timeout well inside K8s 30s grace period.
    let drained = drain_breaker_bounded(&state.breaker, Duration::from_secs(1)).await;
    assert!(drained, "drain_breaker_bounded must complete within budget");
}
