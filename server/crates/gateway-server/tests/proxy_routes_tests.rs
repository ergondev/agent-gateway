use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use gateway_core::{
    hash_token, AppToken, CredentialKind, GatewayConfig, ProviderKind, Track, UpstreamConfig,
};
use gateway_proxy::{CooldownPolicy, CooldownTracker, DirectHttpProxy};
use gateway_server::{build_router, AppState};
use gateway_store::UpsertAppTokenRequest;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;

async fn spawn_mock(app: Router) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, handle)
}

async fn read_body_string(resp: Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn make_upstream(
    name: &str,
    provider: ProviderKind,
    api_key: &str,
    base_url: String,
) -> UpstreamConfig {
    UpstreamConfig {
        name: name.to_string(),
        provider,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: Some("api_key".to_string()),
        api_key: Some(api_key.to_string()),
        base_url: Some(base_url),
        headers: BTreeMap::new(),
        enabled: true,
    }
}

async fn seed_app_token(state: &AppState) -> String {
    let generated = AppToken::generate().unwrap();
    let raw = generated.expose().to_string();
    let hash = hash_token(&raw);
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "test-app".to_string(),
            new_token_hash: hash,
            rotate: false,
            overlap_secs: 60,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Denylist),
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: chrono::Utc::now(),
        })
        .await
        .unwrap();
    raw
}

#[tokio::test]
async fn c1_proxy_routes_require_valid_app_bearer_token() {
    let app = build_router(AppState::new(GatewayConfig::default()));
    for route in [
        "/v1/messages",
        "/v1/chat/completions",
        "/v1/responses",
        "/v1beta/models/gemini-2.0-flash:generateContent",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(route)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"model":"gpt-4o-mini"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 on {route} without app token"
        );
    }
}

#[tokio::test]
async fn native_passthrough_strips_caller_auth_injects_gateway_key_and_redacts_errors() {
    let anthropic_app = Router::new().route(
        "/v1/messages",
        post(|headers: HeaderMap, Json(body): Json<Value>| async move {
            assert_eq!(
                headers.get("x-api-key").unwrap(),
                "sk-ant-api-gateway-secret"
            );
            assert!(headers.get(AUTHORIZATION).is_none());
            assert!(headers.get(COOKIE).is_none());
            assert!(headers.get("anthropic-version").is_some());
            Json(json!({
                "id": "msg_ok",
                "type": "message",
                "role": "assistant",
                "model": body["model"],
                "content": [{ "type": "text", "text": "hello from mock anthropic" }]
            }))
        }),
    );

    let openai_app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                assert_eq!(
                    headers.get(AUTHORIZATION).unwrap(),
                    "Bearer sk-proj-gateway-openai-secret"
                );
                assert!(headers.get("x-api-key").is_none());
                assert!(headers.get(COOKIE).is_none());
                if body["model"] == "trigger-error" {
                    return (
                        StatusCode::BAD_REQUEST,
                        "bad key sk-proj-gateway-openai-secret leaked in error",
                    )
                        .into_response();
                }
                Json(json!({
                    "id": "chatcmpl_1",
                    "object": "chat.completion",
                    "model": body["model"],
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "hello from mock openai" },
                        "finish_reason": "stop"
                    }]
                }))
                .into_response()
            }),
        )
        .route(
            "/v1/responses",
            post(|headers: HeaderMap| async move {
                assert_eq!(
                    headers.get(AUTHORIZATION).unwrap(),
                    "Bearer sk-proj-gateway-openai-secret"
                );
                Json(json!({ "id": "resp_1", "object": "response", "output_text": "ok" }))
            }),
        );

    let gemini_app = Router::new().route(
        "/v1beta/models/{*path}",
        post(|headers: HeaderMap| async move {
            assert_eq!(
                headers.get("x-goog-api-key").unwrap(),
                "AIzaSyMockGatewayKey123456"
            );
            assert!(headers.get(AUTHORIZATION).is_none());
            Json(json!({
                "candidates": [{
                    "content": { "role": "model", "parts": [{ "text": "hello from mock gemini" }] },
                    "finishReason": "STOP"
                }]
            }))
        }),
    );

    let (anth_addr, h1) = spawn_mock(anthropic_app).await;
    let (oai_addr, h2) = spawn_mock(openai_app).await;
    let (gem_addr, h3) = spawn_mock(gemini_app).await;

    let cfg = GatewayConfig {
        upstreams: vec![
            make_upstream(
                "anth",
                ProviderKind::Anthropic,
                "sk-ant-api-gateway-secret",
                format!("http://{anth_addr}"),
            ),
            make_upstream(
                "oai",
                ProviderKind::OpenAi,
                "sk-proj-gateway-openai-secret",
                format!("http://{oai_addr}"),
            ),
            make_upstream(
                "gem",
                ProviderKind::Gemini,
                "AIzaSyMockGatewayKey123456",
                format!("http://{gem_addr}"),
            ),
        ],
        allow_local_upstreams_for_tests: true,
        ..Default::default()
    };

    let state = AppState::new(cfg);
    let app_token = seed_app_token(&state).await;
    let bearer = format!("Bearer {app_token}");
    let app = build_router(state);

    // 1. /v1/messages
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .header("x-api-key", "caller-key-should-be-stripped")
                .header(COOKIE, "session=caller-cookie")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "model": "claude-sonnet-4",
                        "max_tokens": 32,
                        "messages": [{"role": "user", "content": "hi"}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
    assert_eq!(body["content"][0]["text"], "hello from mock anthropic");

    // 2. /v1/chat/completions
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .header("x-api-key", "caller-key")
                .header(COOKIE, "sid=xyz")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": "hi"}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
    assert_eq!(
        body["choices"][0]["message"]["content"],
        "hello from mock openai"
    );

    // 3. /v1/responses
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/responses")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .body(Body::from(
                    serde_json::to_vec(&json!({ "model": "gpt-4o-mini", "input": "hi" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
    assert_eq!(body["output_text"], "ok");

    // 4. /v1beta/models/...
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1beta/models/gemini-2.0-flash:generateContent")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "contents": [{"role": "user", "parts": [{"text": "hi"}]}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
    assert_eq!(
        body["candidates"][0]["content"]["parts"][0]["text"],
        "hello from mock gemini"
    );

    // 5. Upstream 4xx error secret redaction
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "model": "trigger-error",
                        "messages": [{"role": "user", "content": "hi"}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err_text = read_body_string(resp).await;
    assert!(!err_text.contains("sk-proj-gateway-openai-secret"));
    assert!(err_text.contains("[REDACTED]"));

    h1.abort();
    h2.abort();
    h3.abort();
}

#[tokio::test]
async fn oauth_aisg_and_retired_models_are_hard_blocked_on_every_proxy_route() {
    let state = AppState::new(GatewayConfig::default());
    let app_token = seed_app_token(&state).await;
    let bearer = format!("Bearer {app_token}");
    let app = build_router(state);

    let routes = [
        "/v1/messages",
        "/v1/chat/completions",
        "/v1/responses",
        "/v1beta/models/gemini-2.0-flash:generateContent",
    ];

    for route in routes {
        // aisg_ token blocked via x-api-key
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(route)
                    .header(CONTENT_TYPE, "application/json")
                    .header(AUTHORIZATION, bearer.as_str())
                    .header("x-api-key", "aisg_secret_token_value")
                    .body(Body::from(r#"{"model":"gpt-4o-mini"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for aisg_ on {route}"
        );

        // OAuth Anthropic token blocked
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(route)
                    .header(CONTENT_TYPE, "application/json")
                    .header(AUTHORIZATION, bearer.as_str())
                    .header("x-api-key", "sk-ant-oat01-abcdef123456")
                    .body(Body::from(r#"{"model":"claude-sonnet-4"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for oauth on {route}"
        );

        // Retired kimi/moonshot model blocked
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(route)
                    .header(CONTENT_TYPE, "application/json")
                    .header(AUTHORIZATION, bearer.as_str())
                    .body(Body::from(r#"{"model":"moonshot-v1-8k"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for retired moonshot model on {route}"
        );
    }

    // Metrics recorded guard rejections
    let metrics_resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let metrics_text = read_body_string(metrics_resp).await;
    assert!(metrics_text.contains("agent_gateway_guard_rejections_total"));
}

#[tokio::test]
async fn sse_streaming_passes_through_and_counts_http_200_mid_stream_errors() {
    let sse_app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let payload = concat!(
                "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                "event: error\ndata: {\"error\":{\"message\":\"upstream hiccup\"}}\n\n",
                "data: {\"id\":\"c1\",\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":22,\"total_tokens\":33}}\n\n",
                "data: [DONE]\n\n"
            );
            let mut resp = Response::new(Body::from(payload));
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
            resp
        }),
    );
    let (addr, handle) = spawn_mock(sse_app).await;

    let cfg = GatewayConfig {
        upstreams: vec![make_upstream(
            "oai-sse",
            ProviderKind::OpenAi,
            "sk-proj-sse-key",
            format!("http://{addr}"),
        )],
        allow_local_upstreams_for_tests: true,
        ..Default::default()
    };
    let state = AppState::new(cfg);
    let app_token = seed_app_token(&state).await;
    let bearer = format!("Bearer {app_token}");
    let proxy = Arc::clone(&state.proxy);
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .body(Body::from(r#"{"model":"gpt-4o-mini","stream":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_string(resp).await;
    assert!(body.contains("upstream hiccup"));
    assert!(body.contains("[DONE]"));

    assert_eq!(
        proxy
            .sse_metrics()
            .stream_errors_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        proxy
            .sse_metrics()
            .input_tokens_total
            .load(Ordering::Relaxed),
        11
    );
    assert_eq!(
        proxy
            .sse_metrics()
            .output_tokens_total
            .load(Ordering::Relaxed),
        22
    );

    let metrics_resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let metrics_text = read_body_string(metrics_resp).await;
    assert!(metrics_text.contains("agent_gateway_stream_errors_total{provider=\"openai\"} 1"));
    assert!(!metrics_text.contains("oai-sse"));

    handle.abort();
}

#[tokio::test]
async fn pre_stream_failover_from_429_primary_to_healthy_secondary() {
    let primary_hits = Arc::new(AtomicUsize::new(0));
    let primary_hits_cl = Arc::clone(&primary_hits);

    let primary_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let hits = Arc::clone(&primary_hits_cl);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
                resp.headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from_static("30"));
                resp
            }
        }),
    );

    let secondary_app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "id": "chatcmpl_secondary",
                "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "served by secondary" },
                    "finish_reason": "stop"
                }]
            }))
        }),
    );

    let (primary_addr, h1) = spawn_mock(primary_app).await;
    let (secondary_addr, h2) = spawn_mock(secondary_app).await;

    let cfg = Arc::new(GatewayConfig {
        upstreams: vec![
            make_upstream(
                "primary",
                ProviderKind::OpenAi,
                "sk-proj-primary",
                format!("http://{primary_addr}"),
            ),
            make_upstream(
                "secondary",
                ProviderKind::OpenAi,
                "sk-proj-secondary",
                format!("http://{secondary_addr}"),
            ),
        ],
        allow_local_upstreams_for_tests: true,
        ..Default::default()
    });

    let base_state = AppState::new((*cfg).clone());
    let app_token = seed_app_token(&base_state).await;
    let bearer = format!("Bearer {app_token}");
    let tracker = CooldownTracker::new(CooldownPolicy {
        rate_limit_cooldown: Duration::from_secs(30),
        server_error_cooldown: Duration::from_secs(15),
        min_retry_after: Duration::from_secs(1),
        max_retry_after: Duration::from_secs(60),
        server_error_threshold: 3,
        server_error_window: Duration::from_secs(60),
    });
    let proxy = Arc::new(
        DirectHttpProxy::new(Arc::clone(&cfg), Some(Arc::clone(&base_state.metrics)))
            .unwrap()
            .with_cooldown_tracker(tracker.clone()),
    );
    let app = build_router(base_state.with_proxy(proxy));

    // First call hits primary (429), fails over to secondary (200)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .body(Body::from(r#"{"model":"gpt-4o-mini"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-gateway-upstream").unwrap(),
        "secondary"
    );
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
    assert!(tracker.is_model_cooling_down(
        "primary",
        Some("gpt-4o-mini"),
        std::time::Instant::now()
    ));

    // Second call skips cooling-down primary directly to secondary
    let resp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .body(Body::from(r#"{"model":"gpt-4o-mini"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);

    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn opt_in_cross_dialect_translation_route_works_and_rejects_oauth_target() {
    let openai_app = Router::new().route(
        "/v1/chat/completions",
        post(|State(_): State<()>, Json(body): Json<Value>| async move {
            assert_eq!(body["messages"][0]["role"], "system");
            assert_eq!(body["messages"][1]["role"], "user");
            Json(json!({
                "id": "chatcmpl_tr",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "translated reply" },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 5, "completion_tokens": 7, "total_tokens": 12 }
            }))
        }),
    );
    let (addr, handle) = spawn_mock(openai_app.with_state(())).await;

    let cfg = GatewayConfig {
        upstreams: vec![
            make_upstream(
                "oai-target",
                ProviderKind::OpenAi,
                "sk-proj-tr-key",
                format!("http://{addr}"),
            ),
            UpstreamConfig {
                name: "anth-oauth".to_string(),
                provider: ProviderKind::Anthropic,
                track: Track::OAuthOfficialSdkCli,
                credential_kind: CredentialKind::OAuth,
                auth_mode: Some("oauth".to_string()),
                api_key: None,
                base_url: None,
                headers: BTreeMap::new(),
                enabled: true,
            },
        ],
        allow_local_upstreams_for_tests: true,
        ..Default::default()
    };
    let state = AppState::new(cfg);
    let app_token = seed_app_token(&state).await;
    let bearer = format!("Bearer {app_token}");
    let app = build_router(state);

    // Caller hits /v1/messages with x-gateway-translate: true -> routed & translated to OpenAI
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .header("x-gateway-translate", "true")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "model": "gpt-4o-mini",
                        "system": "Be concise",
                        "max_tokens": 64,
                        "messages": [{"role": "user", "content": "Say hi"}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
    assert_eq!(body["type"], "message");
    assert_eq!(body["content"][0]["text"], "translated reply");
    assert_eq!(body["stop_reason"], "end_turn");
    assert_eq!(body["usage"]["input_tokens"], 5);
    assert_eq!(body["usage"]["output_tokens"], 7);

    // Explicitly targeting OAuth upstream with translation MUST be rejected (403)
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer.as_str())
                .header("x-gateway-translate", "true")
                .header("x-gateway-upstream", "anth-oauth")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "model": "claude-sonnet-4",
                        "messages": [{"role": "user", "content": "Say hi"}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    handle.abort();
}
