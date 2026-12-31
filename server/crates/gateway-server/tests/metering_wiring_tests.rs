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
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Denylist),
            allowed_models: Some(Vec::new()),
            daily_token_cap: Some(daily_token_cap),
            daily_usd_micros_cap: Some(None),
            default_project: None,
            require_explicit_project: None,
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

    // 3. Empty allowlist mode denies all models by default.
    let state_l3 = AppState::new(cfg).with_deny_by_default_models(true);
    state_l3
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "l3-app".to_string(),
            new_token_hash: hash_token(APP_TOKEN),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Allowlist),
            allowed_models: Some(Vec::new()),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: Utc::now(),
        })
        .await
        .expect("register allowlist app");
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

// ---------------------------------------------------------------------------
// Round 1 Security Review regression tests (C1, H3, H4, M1, M3, M4, M5, M6, Low)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c1_missing_usage_large_json_gemini_stream_and_translated_cannot_bypass_cap() {
    // 1. OpenAI SSE stream WITHOUT usage (no stream_options.include_usage) -> bills Bill::Unknown
    // (charges reservation), so a 100-token daily cap cannot be bypassed.
    let sse_no_usage = MockUpstream::start(|_| {
        let chunks = vec![
            Ok::<Bytes, Infallible>(Bytes::from(
                "data: {\"choices\":[{\"delta\":{\"content\":\"free?\"}}]}\n\n",
            )),
            Ok(Bytes::from("data: [DONE]\n\n")),
        ];
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .body(Body::from_stream(stream::iter(chunks)))
            .unwrap()
    })
    .await;
    let cfg = test_config(vec![sse_no_usage.config("openai-sse", ProviderKind::OpenAi)]);
    let state = AppState::new(cfg);
    setup_app(&state, "c1-sse", APP_TOKEN, Some(100)).await;
    let router = build_router(state.clone());

    let res1 = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","stream":true,"max_tokens":60,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res1.status(), StatusCode::OK);
    let _ = res1.into_body().collect().await.unwrap();

    // Reservation was >= 80 tokens (prompt ~24 + max_tokens 60), settled as Bill::Unknown.
    let rows = state
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].estimated, "missing usage must settle as estimated");
    assert!(
        rows[0].charged_tokens >= 60,
        "missing usage must charge reservation, got {}",
        rows[0].charged_tokens
    );

    // Second request of 60 max_tokens must be refused by the 100-token cap.
    let res2 = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","stream":true,"max_tokens":60,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res2.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Large JSON response (> 256 KiB, streamed via Filter::Json) reports parsed usage and
    // enforces the 100-token cap.
    let large_json = MockUpstream::start(|_| {
        let padding = "x".repeat(270 * 1024);
        let body = json!({
            "id": "chatcmpl-big",
            "choices": [{"message": {"role": "assistant", "content": padding}}],
            "usage": {"prompt_tokens": 45, "completion_tokens": 45}
        });
        axum::Json(body).into_response()
    })
    .await;
    let cfg_big = test_config(vec![large_json.config("openai-big", ProviderKind::OpenAi)]);
    let state_big = AppState::new(cfg_big);
    setup_app(&state_big, "c1-big", APP_TOKEN, Some(100)).await;
    let router_big = build_router(state_big.clone());

    let res = send_proxy(
        &router_big,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = res.into_body().collect().await.unwrap();
    let rows_big = state_big
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows_big.len(), 1);
    assert_eq!(rows_big[0].usage.input_tokens, 45);
    assert_eq!(rows_big[0].usage.output_tokens, 45);
    assert_eq!(rows_big[0].charged_tokens, 90);

    // Next request needing 50 tokens is refused because 90/100 are spent.
    let res_next = send_proxy(
        &router_big,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res_next.status(), StatusCode::TOO_MANY_REQUESTS);

    // 3. Gemini streamGenerateContent WITHOUT alt=sse (BodyKind::JsonStream) reports parsed usage
    // and enforces the 100-token cap.
    let gemini_stream = MockUpstream::start(|_| {
        let payload = r#"[{"candidates":[{"content":{"parts":[{"text":"hi"}]}}],"usageMetadata":{"promptTokenCount":40,"candidatesTokenCount":50}}]"#;
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload))
            .unwrap()
    })
    .await;
    let cfg_gem = test_config(vec![
        gemini_stream.config("gemini-local", ProviderKind::Gemini)
    ]);
    let state_gem = AppState::new(cfg_gem);
    setup_app(&state_gem, "c1-gem", APP_TOKEN, Some(100)).await;
    let router_gem = build_router(state_gem.clone());

    let res = send_proxy(
        &router_gem,
        APP_TOKEN,
        "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":40}}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = res.into_body().collect().await.unwrap();
    let rows_gem = state_gem
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows_gem.len(), 1);
    assert_eq!(rows_gem[0].usage.input_tokens, 40);
    assert_eq!(rows_gem[0].usage.output_tokens, 50);
    assert_eq!(rows_gem[0].charged_tokens, 90);

    let res_gem_next = send_proxy(
        &router_gem,
        APP_TOKEN,
        "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":40}}"#,
        &[],
    )
    .await;
    assert_eq!(res_gem_next.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. Translated response (OpenAI chat -> Anthropic upstream with x-gateway-translate: 1)
    // forwards upstream usage and enforces the 100-token cap.
    let anthropic_upstream = MockUpstream::start(|_| {
        axum::Json(json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-5",
            "content": [{"type": "text", "text": "translated"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 55, "output_tokens": 35}
        }))
        .into_response()
    })
    .await;
    let cfg_tr = test_config(vec![
        anthropic_upstream.config("anthropic-tr", ProviderKind::Anthropic)
    ]);
    let state_tr = AppState::new(cfg_tr);
    setup_app(&state_tr, "c1-tr", APP_TOKEN, Some(100)).await;
    let router_tr = build_router(state_tr.clone());

    let res = send_proxy(
        &router_tr,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"claude-sonnet-4-5","max_tokens":40,"messages":[{"role":"user","content":"hi"}]}"#,
        &[("x-gateway-translate", "1")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = res.into_body().collect().await.unwrap();
    let rows_tr = state_tr
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows_tr.len(), 1);
    assert_eq!(rows_tr[0].usage.input_tokens, 55);
    assert_eq!(rows_tr[0].usage.output_tokens, 35);
    assert_eq!(rows_tr[0].charged_tokens, 90);
}

#[tokio::test]
async fn h3_honest_dialect_aware_estimation_blocks_decoy_and_omitted_limits() {
    let mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5}
        }))
        .into_response()
    })
    .await;
    let cfg = test_config(vec![
        mock.config("openai-local", ProviderKind::OpenAi),
        mock.config("gemini-local", ProviderKind::Gemini),
    ]);
    let state = AppState::new(cfg);
    setup_app(&state, "h3-app", APP_TOKEN, Some(100)).await;
    let router = build_router(state);

    // 1. Decoy `"max_output_tokens": 0` alongside `"max_tokens": 100000` must NOT understate.
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_output_tokens":0,"max_tokens":100000,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "100000 max_tokens must exceed 100-token daily cap even with max_output_tokens: 0"
    );

    // 2. Omitted output limit falls back to default_max_output_tokens (4096 > 100), not 0.
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "omitted max_tokens must reserve conservative default, not 0"
    );

    // 3. `n: 3` multiplier on OpenAI chat: 40 * 3 = 120 > 100 cap -> refused.
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":40,"n":3,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 4. Gemini snake_case `generation_config.max_output_tokens` * `candidate_count`: 40 * 3 = 120 > 100.
    let res = send_proxy(
        &router,
        APP_TOKEN,
        "/v1beta/models/gemini-2.5-flash:generateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}],"generation_config":{"max_output_tokens":40,"candidate_count":3}}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn h4_cache_and_reasoning_tokens_are_metered_and_enforced() {
    // 1. Anthropic cache_creation_input_tokens (200k) + input_tokens (8).
    let anthropic_mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "id": "msg_cache",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "ok"}],
            "usage": {
                "input_tokens": 8,
                "output_tokens": 5,
                "cache_creation_input_tokens": 200000,
                "cache_read_input_tokens": 1000
            }
        }))
        .into_response()
    })
    .await;
    let cfg_anth = test_config(vec![
        anthropic_mock.config("anthropic-local", ProviderKind::Anthropic)
    ]);
    let state_anth = AppState::new(cfg_anth);
    setup_app(&state_anth, "h4-anth", APP_TOKEN, Some(1000)).await;
    let router_anth = build_router(state_anth.clone());

    let res = send_proxy(
        &router_anth,
        APP_TOKEN,
        "/v1/messages",
        r#"{"model":"claude-sonnet-4-5","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = res.into_body().collect().await.unwrap();
    let rows = state_anth
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].usage.input_tokens, 8);
    assert_eq!(rows[0].usage.output_tokens, 5);
    assert_eq!(rows[0].usage.cache_write_tokens, 200_000);
    assert_eq!(rows[0].usage.cache_read_tokens, 1_000);
    assert!(
        rows[0].charged_tokens >= 200_013,
        "cache_write_tokens must count toward charged_tokens, got {}",
        rows[0].charged_tokens
    );

    // Next call is blocked because 200k cache_write tokens blew past the 1000-token daily cap.
    let res2 = send_proxy(
        &router_anth,
        APP_TOKEN,
        "/v1/messages",
        r#"{"model":"claude-sonnet-4-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res2.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Gemini thoughtsTokenCount (8000) + candidatesTokenCount (8).
    let gemini_mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "candidates": [{"content": {"parts": [{"text": "thought"}]}}],
            "usageMetadata": {
                "promptTokenCount": 20,
                "candidatesTokenCount": 8,
                "thoughtsTokenCount": 8000,
                "cachedContentTokenCount": 5
            }
        }))
        .into_response()
    })
    .await;
    let cfg_gem = test_config(vec![
        gemini_mock.config("gemini-local", ProviderKind::Gemini)
    ]);
    let state_gem = AppState::new(cfg_gem);
    setup_app(&state_gem, "h4-gem", APP_TOKEN, Some(1000)).await;
    let router_gem = build_router(state_gem.clone());

    let res = send_proxy(
        &router_gem,
        APP_TOKEN,
        "/v1beta/models/gemini-2.5-flash:generateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":50}}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = res.into_body().collect().await.unwrap();
    let rows_gem = state_gem
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows_gem.len(), 1);
    assert_eq!(rows_gem[0].usage.input_tokens, 15);
    assert_eq!(rows_gem[0].usage.cache_read_tokens, 5);
    assert_eq!(rows_gem[0].usage.output_tokens, 8);
    assert_eq!(rows_gem[0].usage.reasoning_tokens, 8_000);
    assert!(
        rows_gem[0].charged_tokens >= 8_023,
        "thoughtsTokenCount must count toward charged_tokens, got {}",
        rows_gem[0].charged_tokens
    );

    let res2 = send_proxy(
        &router_gem,
        APP_TOKEN,
        "/v1beta/models/gemini-2.5-flash:generateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":10}}"#,
        &[],
    )
    .await;
    assert_eq!(res2.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn m1_config_policy_defaults_enforced_identically_on_proxy_and_admin_dry_run() {
    let mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5}
        }))
        .into_response()
    })
    .await;

    let mut cfg = test_config(vec![mock.config("openai-local", ProviderKind::OpenAi)]);
    cfg.apply_env_lookup(|key| match key {
        "GATEWAY_ALLOWED_PROVIDERS" => Some("anthropic".to_string()),
        "GATEWAY_DENY_BY_DEFAULT_MODELS" => Some("true".to_string()),
        _ => None,
    })
    .expect("env overrides apply");

    let state = AppState::new(cfg).with_admin_token(AdminToken::new(ADMIN_TOKEN));
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "m1-app".to_string(),
            new_token_hash: hash_token(APP_TOKEN),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Allowlist),
            allowed_models: Some(Vec::new()),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: Utc::now(),
        })
        .await
        .expect("register m1 app");
    let router = build_router(state.clone());

    // Live proxy refuses openai due to GATEWAY_ALLOWED_PROVIDERS=anthropic.
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":10}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(res).await["error"]["code"],
        "provider_not_allowed"
    );

    // Admin StoreAdminProvider shares the exact same AppPolicy logic for dry-run.
    let admin_provider = gateway_admin::StoreAdminProvider::new(
        state.app_store.clone(),
        state.usage_store.clone(),
        gateway_admin::LocalReplica::new("r1", state.drain.clone()),
    )
    .with_policy_defaults(
        state.allowed_providers.clone(),
        state.deny_by_default_models,
    )
    .with_pools(Arc::new(gateway_admin::MemoryPools::new(
        gateway_admin::PoolEventBus::default(),
    )));
    let admin_router =
        gateway_admin::AdminApi::new(Arc::new(admin_provider), AdminToken::new(ADMIN_TOKEN))
            .router();

    let dry_run = send_admin(
        &admin_router,
        Method::POST,
        "/v1/admin/dry-run/route",
        Some(json!({
            "app_name": "m1-app",
            "provider": "openai",
            "model": "gpt-4o-mini"
        })),
    )
    .await;
    assert_eq!(dry_run.status(), StatusCode::OK);
    let body = response_json(dry_run).await;
    assert_eq!(body["outcome"], "rejected");
    let checks = body["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "provider" && c["status"] == "fail"),
        "dry-run must reject disallowed provider: {body}"
    );
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "model_allowlist" && c["status"] == "fail"),
        "dry-run must reject empty allowlist under deny_by_default: {body}"
    );
}

#[tokio::test]
async fn m3_upstream_timeout_bills_interrupted_and_charges_reservation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_router = Router::new().fallback(any(|| async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        axum::Json(json!({"ok": true})).into_response()
    }));
    let _task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let mut cfg = test_config(vec![UpstreamConfig {
        name: "timeout-openai".to_string(),
        provider: ProviderKind::OpenAi,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: Some("api_key".to_string()),
        api_key: Some("test-key".to_string()),
        base_url: Some(format!("http://{addr}")),
        headers: BTreeMap::new(),
        enabled: true,
    }]);
    cfg.limits.upstream_read_timeout_secs = 1;
    cfg.limits.upstream_total_timeout_secs = 1;

    let state = AppState::new(cfg);
    setup_app(&state, "m3-app", APP_TOKEN, Some(100)).await;
    let router = build_router(state.clone());

    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":60,"messages":[{"role":"user","content":"slow"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);

    let rows = state
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].estimated,
        "504 timeout must settle as interrupted/estimated"
    );
    assert!(
        rows[0].charged_tokens >= 60,
        "504 timeout must charge reservation, got {}",
        rows[0].charged_tokens
    );
}

#[tokio::test]
async fn m4_sigterm_stream_cancel_settles_active_stream_before_drain() {
    let stream_started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&stream_started);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_router = Router::new().fallback(any(move || {
        let started = Arc::clone(&started_clone);
        async move {
            let body = Body::from_stream(stream::unfold(Some(started), |state| async move {
                if let Some(notify) = state {
                    notify.notify_one();
                    Some((
                        Ok::<Bytes, Infallible>(Bytes::from(
                            "data: {\"choices\":[{\"delta\":{\"content\":\"chunk1\"}}]}\n\n",
                        )),
                        None,
                    ))
                } else {
                    std::future::pending::<
                            Option<(Result<Bytes, Infallible>, Option<Arc<Notify>>)>,
                        >()
                        .await
                }
            }));
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream")
                .body(body)
                .unwrap()
        }
    }));
    let _task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let cfg = test_config(vec![UpstreamConfig {
        name: "stream-openai".to_string(),
        provider: ProviderKind::OpenAi,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: Some("api_key".to_string()),
        api_key: Some("test-key".to_string()),
        base_url: Some(format!("http://{addr}")),
        headers: BTreeMap::new(),
        enabled: true,
    }]);

    let state = AppState::new(cfg);
    setup_app(&state, "m4-app", APP_TOKEN, None).await;
    let router = build_router(state.clone());

    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","stream":true,"max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let mut body = res.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("first SSE frame")
        .expect("stream has frame")
        .expect("frame ok");
    assert!(first.is_data());

    // Simulate SIGTERM cancelling active proxy streams before CircuitBreaker::drain().
    state.stream_cancel.cancel();

    let next = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("stream must terminate promptly on stream_cancel");
    assert!(matches!(next, Some(Err(_)) | None));
    drop(body);

    assert!(drain_breaker_bounded(&state.breaker, Duration::from_secs(2)).await);
    let rows = state
        .report_ledger
        .rows(&UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].settled_at.is_some());
    assert!(rows[0].estimated);
}

#[tokio::test]
async fn m5_and_low_usage_range_single_bound_and_breaker_ordering_and_reason() {
    let state =
        AppState::new(GatewayConfig::default()).with_admin_token(AdminToken::new(ADMIN_TOKEN));
    let router = build_router(state.clone());

    // M5: `since=2001-01-01T00:00:00Z` alone (> 90 days before now) must be rejected with 400.
    let res = send_admin(
        &router,
        Method::GET,
        "/v1/admin/usage/summary?since=2001-01-01T00:00:00Z",
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // M5: omitted both `since` and `until` defaults to bounded 30-day window and returns 200.
    let res = send_admin(&router, Method::GET, "/v1/admin/usage/summary", None).await;
    assert_eq!(res.status(), StatusCode::OK);

    // Low #1 & #2: Trip one breaker with a custom reason AND create 505 idle sessions before it
    // alphabetically (`aaa-...`). Tripped breaker must still appear first with its custom reason!
    let now = Utc::now();
    for i in 0..505 {
        let scope = Scope {
            app_id: "aaa-flood".to_string(),
            session_id: Some(format!("sess-{i:04}")),
            agent_id: None,
        };
        let _turn = state
            .breaker
            .start(scope, format!("t-{i}"), None, now)
            .await
            .unwrap();
    }

    let trip_res = send_admin(
        &router,
        Method::POST,
        "/v1/admin/runaway/trip",
        Some(json!({
            "scope_key": "zzz-tripped",
            "duration_secs": 300,
            "reason": "runaway loop detected by oncall"
        })),
    )
    .await;
    assert_eq!(trip_res.status(), StatusCode::OK);

    let list_res = send_admin(&router, Method::GET, "/v1/admin/runaway", None).await;
    assert_eq!(list_res.status(), StatusCode::OK);
    let listed = response_json(list_res).await;
    let breakers = listed["breakers"].as_array().unwrap();
    assert_eq!(breakers.len(), 500);
    assert_eq!(
        breakers[0]["scope_key"], "zzz-tripped",
        "tripped breaker must be prioritized before the 500-row cap"
    );
    assert_eq!(
        breakers[0]["reason"], "runaway loop detected by oncall",
        "operator trip reason must persist across ListRunawayBreakers"
    );
}

#[tokio::test]
async fn r2_m4_serve_shutdown_settles_active_stream_without_manual_body_poll() {
    use tokio::sync::Notify;

    let started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let mock_router = Router::new().fallback(any(move || {
        let started = Arc::clone(&started_clone);
        async move {
            let body = Body::from_stream(stream::unfold(Some(started), |state| async move {
                match state {
                    Some(notify) => {
                        notify.notify_one();
                        Some((
                            Ok::<_, std::io::Error>(axum::body::Bytes::from(
                                "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                            )),
                            None,
                        ))
                    }
                    None => std::future::pending().await,
                }
            }));
            axum::response::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(body)
                .unwrap()
        }
    }));
    let _upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, mock_router).await;
    });

    let cfg = test_config(vec![UpstreamConfig {
        name: "sse-openai".to_string(),
        provider: ProviderKind::OpenAi,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: Some("api_key".to_string()),
        api_key: Some("test-key".to_string()),
        base_url: Some(format!("http://{upstream_addr}")),
        headers: BTreeMap::new(),
        enabled: true,
    }]);
    let limits = cfg.limits.clone();
    let state = AppState::new(cfg);
    setup_app(&state, "r2-m4-app", APP_TOKEN, None).await;
    let router = build_router(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_wait = Arc::clone(&shutdown_notify);
    let stream_cancel = state.stream_cancel.clone();

    let mut serve_fut = std::pin::pin!(gateway_server::serve::serve(
        listener,
        router,
        &limits,
        async move { shutdown_wait.notified().await },
    ));

    // Open a real TCP streaming request and do NOT poll its body to completion from the client.
    let client_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let payload = r#"{"model":"gpt-4o-mini","stream":true,"max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#;
        let req = format!(
            "POST {CHAT_PATH} HTTP/1.1\r\nHost: {server_addr}\r\nAuthorization: Bearer {APP_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let mut tcp = tokio::net::TcpStream::connect(server_addr).await.unwrap();
        tcp.write_all(req.as_bytes()).await.unwrap();
        // Hold the TCP connection open without reading the response body until dropped.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    tokio::select! {
        () = &mut serve_fut => panic!("serve exited before shutdown"),
        () = started.notified() => {}
    }

    // Trigger graceful shutdown, cancel active streams, and give &mut serve a bounded settle wait
    // (mirroring main.rs).
    shutdown_notify.notify_one();
    stream_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), &mut serve_fut)
        .await
        .expect("serve must finish settling cancelled streams within 2s");

    client_task.abort();

    let rows = state
        .report_ledger
        .rows(&gateway_metering::UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].settled_at.is_some(),
        "active stream must settle before serve returns on shutdown"
    );
}

#[tokio::test]
async fn r2_h3_output_limit_multiplies_default_and_blocks_non_integer_decoy() {
    let mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5}
        }))
        .into_response()
    })
    .await;

    let mut cfg = test_config(vec![
        mock.config("openai-local", ProviderKind::OpenAi),
        mock.config("gemini-local", ProviderKind::Gemini),
    ]);
    cfg.limits.default_max_output_tokens = 4096;

    // 1. OpenAI `n: 128` with no output limit must reserve 4096 * 128 = 524_288 output tokens,
    //    exceeding a 10_000-token cap.
    let state = AppState::new(cfg.clone());
    setup_app(&state, "r2-h3-n", APP_TOKEN, Some(10_000)).await;
    let router = build_router(state);
    let res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","n":128,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 2. Gemini `candidateCount: 8` with no output limit must reserve 4096 * 8 = 32_768 output
    //    tokens, exceeding a 10_000-token cap.
    let state_gem = AppState::new(cfg.clone());
    setup_app(&state_gem, "r2-h3-gem", APP_TOKEN, Some(10_000)).await;
    let router_gem = build_router(state_gem);
    let res = send_proxy(
        &router_gem,
        APP_TOKEN,
        "/v1beta/models/gemini-2.5-flash:generateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"candidateCount":8}}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 3. Non-integer `max_tokens: 100000.0` or `"100000"` alongside decoy `max_output_tokens: 1`
    //    must reserve >= 100_000 tokens, not 1.
    for body in [
        r#"{"model":"gpt-4o-mini","max_tokens":100000.0,"max_output_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#,
        r#"{"model":"gpt-4o-mini","max_tokens":"100000","max_output_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#,
    ] {
        let state_decoy = AppState::new(cfg.clone());
        setup_app(&state_decoy, "r2-h3-decoy", APP_TOKEN, Some(500)).await;
        let router_decoy = build_router(state_decoy);
        let res = send_proxy(&router_decoy, APP_TOKEN, CHAT_PATH, body, &[]).await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "non-integer output limit must not be bypassed by decoy: {body}"
        );
    }
}

#[tokio::test]
async fn r2_m3_all_upstreams_failed_refused_and_response_translation_failure_interrupted() {
    // Part A: Closed port causes pre-connect AllUpstreamsFailed -> settled as refused (0 charged).
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let cfg_closed = test_config(vec![UpstreamConfig {
        name: "dead-openai".to_string(),
        provider: ProviderKind::OpenAi,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: Some("api_key".to_string()),
        api_key: Some("test-key".to_string()),
        base_url: Some(format!("http://{closed_addr}")),
        headers: BTreeMap::new(),
        enabled: true,
    }]);
    let state_closed = AppState::new(cfg_closed);
    setup_app(&state_closed, "r2-m3-refused", APP_TOKEN, Some(10_000)).await;
    let router_closed = build_router(state_closed.clone());

    for _ in 0..3 {
        let res = send_proxy(
            &router_closed,
            APP_TOKEN,
            CHAT_PATH,
            r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}"#,
            &[],
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    }
    let rows = state_closed
        .report_ledger
        .rows(&gateway_metering::UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter().all(|r| r.charged_tokens == 0),
        "pre-connect AllUpstreamsFailed must not burn daily token cap: {rows:?}"
    );

    // Part B: Post-send response translation failure returns 502 and charges reservation.
    let bad_reply_mock = MockUpstream::start(|_| {
        // Anthropic reply with an unsupported content block type that triggers TranslationFailed.
        axum::Json(json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4",
            "content": [{"type": "audio_blob", "data": "abc"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 20}
        }))
        .into_response()
    })
    .await;

    let cfg_tx = test_config(vec![
        bad_reply_mock.config("anthropic-tx", ProviderKind::Anthropic)
    ]);
    let state_tx = AppState::new(cfg_tx);
    setup_app(&state_tx, "r2-m3-tx", APP_TOKEN, Some(10_000)).await;
    let router_tx = build_router(state_tx.clone());

    let res = send_proxy(
        &router_tx,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"claude-sonnet-4","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#,
        &[("x-gateway-translate", "1")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let rows_tx = state_tx
        .report_ledger
        .rows(&gateway_metering::UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows_tx.len(), 1);
    assert!(
        rows_tx[0].charged_tokens >= 50,
        "post-send response translation failure must charge reservation, got {}",
        rows_tx[0].charged_tokens
    );
}

#[tokio::test]
async fn r2_c1_gemini_count_tokens_is_free_and_does_not_burn_cap() {
    let mock =
        MockUpstream::start(|_| axum::Json(json!({ "totalTokens": 123 })).into_response()).await;

    let cfg = test_config(vec![mock.config("gemini-local", ProviderKind::Gemini)]);
    let state = AppState::new(cfg);
    setup_app(&state, "r2-count-app", APP_TOKEN, Some(5_000)).await;
    let router = build_router(state.clone());

    for _ in 0..3 {
        let res = send_proxy(
            &router,
            APP_TOKEN,
            "/v1beta/models/gemini-2.5-flash:countTokens",
            r#"{"contents":[{"parts":[{"text":"hello world"}]}]}"#,
            &[],
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    let rows = state
        .report_ledger
        .rows(&gateway_metering::UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter().all(|r| r.charged_tokens == 0 && !r.estimated),
        "free countTokens calls must settle as Bill::Nothing (0 charged): {rows:?}"
    );
}

#[tokio::test]
async fn r2_h4_admin_usage_and_dry_run_match_live_charged_tokens() {
    // Upstream returns 10 input + 5 output + 85 reasoning = 100 charged tokens.
    let mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "completion_tokens_details": {"reasoning_tokens": 85}
            }
        }))
        .into_response()
    })
    .await;

    let cfg = test_config(vec![mock.config("openai-local", ProviderKind::OpenAi)]);
    let state = AppState::new(cfg).with_admin_token(AdminToken::new(ADMIN_TOKEN));
    setup_app(&state, "r2-h4-app", APP_TOKEN, Some(100)).await;
    let router = build_router(state.clone());

    // Live turn succeeds and charges 100 tokens (reaching the 100-token cap).
    let res1 = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res1.status(), StatusCode::OK);

    // Live second turn is rejected with 429.
    let res2 = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(res2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Admin usage summary must report total_tokens == 100 and reasoning_tokens == 85.
    let summary_res = send_admin(&router, Method::GET, "/v1/admin/usage/summary", None).await;
    assert_eq!(summary_res.status(), StatusCode::OK);
    let summary = response_json(summary_res).await;
    assert_eq!(summary["totals"]["total_tokens"], 100);
    assert_eq!(summary["totals"]["reasoning_tokens"], 85);

    // Admin dry-run must also fail `daily_caps` to match live enforcement.
    let dry_run = send_admin(
        &router,
        Method::POST,
        "/v1/admin/dry-run/route",
        Some(json!({
            "app_name": "r2-h4-app",
            "provider": "openai",
            "model": "gpt-4o-mini"
        })),
    )
    .await;
    assert_eq!(dry_run.status(), StatusCode::OK);
    let body = response_json(dry_run).await;
    assert_eq!(body["outcome"], "rejected");
    let checks = body["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "daily_caps" && c["status"] == "fail"),
        "dry-run daily_caps must match live cap enforcement: {body}"
    );
}

#[test]
fn r2_blank_allowed_providers_rejected_at_config_load() {
    for raw in ["", "   ", ",", " , , "] {
        let mut cfg = test_config(vec![]);
        let err = cfg
            .apply_env_lookup(|key| match key {
                "GATEWAY_ALLOWED_PROVIDERS" => Some(raw.to_string()),
                _ => None,
            })
            .expect_err("blank GATEWAY_ALLOWED_PROVIDERS must fail");
        assert!(
            err.to_string().contains("GATEWAY_ALLOWED_PROVIDERS"),
            "unexpected error for {raw:?}: {err}"
        );
    }
}

#[tokio::test]
async fn r3_c1_large_gemini_count_tokens_streaming_reply_settles_as_nothing() {
    // Return a > 256 KiB JSON document so gateway-proxy relays it via ProxyResponseBody::Streaming.
    let padding = "a".repeat(300 * 1024);
    let body_str = format!(r#"{{"totalTokens":123,"extra":"{padding}"}}"#);
    let mock = MockUpstream::start(move |_| {
        axum::response::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from(body_str.clone()))
            .unwrap()
    })
    .await;

    let cfg = test_config(vec![mock.config("gemini-local", ProviderKind::Gemini)]);
    let state = AppState::new(cfg);
    setup_app(&state, "r3-count-stream", APP_TOKEN, Some(5_000)).await;
    let router = build_router(state.clone());

    let res = send_proxy(
        &router,
        APP_TOKEN,
        "/v1beta/models/gemini-2.5-flash:countTokens",
        r#"{"contents":[{"parts":[{"text":"hello world"}]}]}"#,
        &[],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = axum::body::to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap();

    let rows = state
        .report_ledger
        .rows(&gateway_metering::UsageFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].charged_tokens, 0);
    assert!(
        !rows[0].estimated,
        "streaming countTokens reply must settle as Bill::Nothing (estimated=false)"
    );
}

#[tokio::test]
async fn r3_h4_dry_run_daily_caps_counts_active_reservations() {
    let mock = MockUpstream::start(|_| {
        axum::Json(json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5}
        }))
        .into_response()
    })
    .await;

    let cfg = test_config(vec![mock.config("openai-local", ProviderKind::OpenAi)]);
    let state = AppState::new(cfg).with_admin_token(AdminToken::new(ADMIN_TOKEN));
    setup_app(&state, "r3-res-app", APP_TOKEN, Some(75)).await;
    let router = build_router(state.clone());

    // Reserve all 75 tokens in an active unsettled turn.
    let policy = gateway_metering::AppPolicy {
        daily: gateway_metering::Caps {
            tokens: Some(75),
            usd_micros: None,
        },
        ..gateway_metering::AppPolicy::allow_all()
    };
    let active_turn = state
        .meter
        .admit(
            gateway_metering::TurnRequest {
                attribution: gateway_metering::Attribution::new(
                    gateway_core::RequestAttribution::from_raw_headers(
                        "r3-res-app",
                        None,
                        None,
                        None,
                        Some("s1"),
                    )
                    .unwrap(),
                    ProviderKind::OpenAi,
                    "gpt-4o-mini",
                    gateway_metering::Modality::Text,
                    Track::DirectHttp,
                ),
                estimate: gateway_metering::Usage {
                    input_tokens: 25,
                    output_tokens: 50,
                    ..gateway_metering::Usage::default()
                },
                fingerprint: None,
            },
            &policy,
            Utc::now(),
        )
        .await
        .expect("initial 75-token reservation succeeds");

    // Live proxy refuses with 429 while the 75-token reservation is active.
    let live_res = send_proxy(
        &router,
        APP_TOKEN,
        CHAT_PATH,
        r#"{"model":"gpt-4o-mini","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(live_res.status(), StatusCode::TOO_MANY_REQUESTS);

    // Dry-run must also fail `daily_caps` because active reservations count toward the cap.
    let dry_run = send_admin(
        &router,
        Method::POST,
        "/v1/admin/dry-run/route",
        Some(json!({
            "app_name": "r3-res-app",
            "provider": "openai",
            "model": "gpt-4o-mini"
        })),
    )
    .await;
    assert_eq!(dry_run.status(), StatusCode::OK);
    let body = response_json(dry_run).await;
    assert_eq!(body["outcome"], "rejected");
    let checks = body["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "daily_caps" && c["status"] == "fail"),
        "dry-run daily_caps must include active reservations: {body}"
    );

    // Settle the active turn cleanly.
    let _ = active_turn
        .settle(gateway_metering::TurnReport::refused(200), Utc::now())
        .await;
}
