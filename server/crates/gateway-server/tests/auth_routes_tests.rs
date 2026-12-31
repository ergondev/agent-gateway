use axum::body::Body;
use axum::extract::Extension;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use gateway_core::{
    hash_token, AdminToken, GatewayConfig, RequestAttribution, HEADER_GATEWAY_AGENT,
    HEADER_GATEWAY_ISSUE, HEADER_GATEWAY_PROJECT, HEADER_GATEWAY_SESSION,
};
use gateway_server::{
    app_auth_middleware, build_router, AppState, AuthenticatedApp, UpsertAppResponse,
};
use gateway_store::UpsertAppTokenRequest;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json")
}

#[test]
fn upsert_app_response_debug_redacts_token() {
    let now = Utc::now();
    let resp = UpsertAppResponse {
        app_name: "planner".to_string(),
        token: Some("agw_super_secret_value".to_string()),
        created: true,
        rotated: false,
        overlap_secs: 0,
        previous_expires_at: None,
        model_policy_mode: gateway_core::ModelPolicyMode::Allowlist,
        allowed_models: vec![],
        daily_token_cap: None,
        daily_usd_micros_cap: None,
        default_project: None,
        require_explicit_project: false,
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    let dbg = format!("{resp:?}");
    assert!(!dbg.contains("agw_super_secret_value"));
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn admin_routes_fail_closed_without_configured_token() {
    let state = AppState::new(GatewayConfig::default());
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/admin/apps")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn admin_routes_crud_policy_update_conflict_force_and_null_cap_clearing() {
    let admin = AdminToken::new("adm_test_secret_token").unwrap();
    let state = AppState::new(GatewayConfig::default()).with_admin_token(Some(admin));
    let app = build_router(state);

    // Wrong token -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/apps")
                .header(AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Duplicate Authorization header -> 400
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/apps")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Create app -> 201 + Cache-Control: no-store + token minted
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "overlap_secs": 300,
                        "allowed_models": ["gpt-5"],
                        "daily_token_cap": 50000,
                        "daily_usd_micros_cap": 2000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    let created = read_json(resp).await;
    let first_token = created["token"].as_str().unwrap().to_string();
    assert!(first_token.starts_with("agw_"));
    assert_eq!(created["created"], true);
    assert_eq!(created["rotated"], false);
    assert_eq!(created["daily_token_cap"], 50000);

    // Policy-only update (rotate omitted) -> 200, omits token, preserves cap when omitted, clears cap on explicit null
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "allowed_models": ["gpt-5", "gpt-5-mini"],
                        "daily_token_cap": null
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let policy_updated = read_json(resp).await;
    assert!(policy_updated.get("token").is_none());
    assert_eq!(policy_updated["created"], false);
    assert_eq!(policy_updated["rotated"], false);
    assert!(policy_updated["daily_token_cap"].is_null());
    assert_eq!(policy_updated["daily_usd_micros_cap"], 2000);

    // Overflowing overlap_secs rejected with 400 before mutating state
    for bad_overlap in [json!(i64::MAX), json!(9_000_000_000_000_u64)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/admin/apps/planner")
                    .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "rotate": true,
                            "overlap_secs": bad_overlap
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Explicit rotate -> 200 + previous_expires_at + new token
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "rotate": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    let rotated = read_json(resp).await;
    let second_token = rotated["token"].as_str().unwrap().to_string();
    assert_ne!(first_token, second_token);
    assert_eq!(rotated["created"], false);
    assert_eq!(rotated["rotated"], true);
    assert!(rotated["previous_expires_at"].is_string());

    // Second rotate while overlap is active without force -> 409 Conflict
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "rotate": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Forced rotate -> 200 + third token
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "rotate": true, "force": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let forced = read_json(resp).await;
    let third_token = forced["token"].as_str().unwrap().to_string();
    assert_ne!(second_token, third_token);

    // List apps -> metadata only, never leaks tokens or hashes
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/apps")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let listed_text = serde_json::to_string(&read_json(resp).await).unwrap();
    assert!(listed_text.contains("planner"));
    assert!(!listed_text.contains(&first_token));
    assert!(!listed_text.contains(&second_token));
    assert!(!listed_text.contains(&third_token));
    assert!(!listed_text.contains(hash_token(&first_token).as_str()));
    assert!(!listed_text.contains(hash_token(&second_token).as_str()));
    assert!(!listed_text.contains(hash_token(&third_token).as_str()));
    assert!(!listed_text.contains("token_hash"));

    // Delete app -> 200, second delete -> 404
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn app_auth_middleware_strips_auth_checks_rotation_disabled_and_attribution() {
    let state = AppState::new(GatewayConfig::default());
    let now = Utc::now();

    // Seed old token then rotate so overlap window is active
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "worker-app".to_string(),
            new_token_hash: hash_token("agw_old"),
            overlap_secs: 300,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "worker-app".to_string(),
            new_token_hash: hash_token("agw_new"),
            overlap_secs: 300,
            rotate: true,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();

    // Seed disabled app with an expired previous token (L6)
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "disabled-app".to_string(),
            new_token_hash: hash_token("agw_disabled_old"),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(false),
            now: now - Duration::seconds(600),
        })
        .await
        .unwrap();
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "disabled-app".to_string(),
            new_token_hash: hash_token("agw_disabled"),
            overlap_secs: 60,
            rotate: true,
            force: true,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(false),
            now: now - Duration::seconds(300),
        })
        .await
        .unwrap();

    // Seed expired overlap app
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "expired-app".to_string(),
            new_token_hash: hash_token("agw_exp_old"),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: now - Duration::seconds(600),
        })
        .await
        .unwrap();
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "expired-app".to_string(),
            new_token_hash: hash_token("agw_exp_new"),
            overlap_secs: 60,
            rotate: true,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: now - Duration::seconds(300),
        })
        .await
        .unwrap();

    let protected = Router::new()
        .route(
            "/proxy/test",
            get(
                |headers: HeaderMap,
                 Extension(app): Extension<AuthenticatedApp>,
                 Extension(attr): Extension<RequestAttribution>| async move {
                    Json(json!({
                        "auth_header_present": headers.contains_key(AUTHORIZATION),
                        "app_name": app.app_name,
                        "used_previous_token": app.used_previous_token,
                        "project": attr.project,
                        "issue": attr.issue,
                        "agent": attr.agent,
                        "session": attr.session,
                    }))
                },
            ),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            app_auth_middleware,
        ))
        .with_state(state);

    // Non-agw_ shape fast-rejected with 401
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer not_an_app_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Duplicate Authorization header rejected with 400
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_new")
                .header(AUTHORIZATION, "Bearer agw_old")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Old token works during overlap window and Authorization header is stripped
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_old")
                .header(HEADER_GATEWAY_PROJECT, "ergondev/agent-gateway")
                .header(HEADER_GATEWAY_ISSUE, "issue-123")
                .header(HEADER_GATEWAY_AGENT, "agent-1")
                .header(HEADER_GATEWAY_SESSION, "sess-42")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["auth_header_present"], false);
    assert_eq!(body["app_name"], "worker-app");
    assert_eq!(body["used_previous_token"], true);
    assert_eq!(body["project"], "ergondev/agent-gateway");
    assert_eq!(body["issue"], "issue-123");

    // New token works immediately
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_new")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["used_previous_token"], false);

    // Expired previous token rejected with 401
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_exp_old")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Expired token on disabled app returns 401 (not 403)
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_disabled_old")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid token on disabled app rejected with 403
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_disabled")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Duplicate attribution header rejected with 400
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_new")
                .header(HEADER_GATEWAY_PROJECT, "proj-a")
                .header(HEADER_GATEWAY_PROJECT, "proj-b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Invalid attribution header rejected
    let resp = protected
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_new")
                .header(HEADER_GATEWAY_PROJECT, "bad\"quote")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn project_attribution_policy_resolution_and_metrics() {
    let now = Utc::now();
    let state = AppState::new(GatewayConfig::default());

    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "default-proj-app".to_string(),
            new_token_hash: hash_token("agw_def_proj"),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: Some(Some("ergondev/default".to_string())),
            require_explicit_project: Some(false),
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();

    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "fallback-app".to_string(),
            new_token_hash: hash_token("agw_fallback"),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: Some(false),
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();

    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "strict-app".to_string(),
            new_token_hash: hash_token("agw_strict"),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: Some(Some("ergondev/ignored".to_string())),
            require_explicit_project: Some(true),
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();

    let protected = Router::new()
        .route(
            "/proxy/test",
            get(
                |Extension(app): Extension<AuthenticatedApp>,
                 Extension(attr): Extension<RequestAttribution>| async move {
                    Json(json!({
                        "app_name": app.app_name,
                        "default_project": app.default_project,
                        "require_explicit_project": app.require_explicit_project,
                        "project": attr.project,
                    }))
                },
            ),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            app_auth_middleware,
        ))
        .with_state(state.clone());

    // 1. Explicit header overrides default_project
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_def_proj")
                .header(HEADER_GATEWAY_PROJECT, "ergondev/explicit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["project"], "ergondev/explicit");

    // 2. App default_project used when header absent
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_def_proj")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["project"], "ergondev/default");

    // 3. Fallback to app_name when header and default_project are absent
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_fallback")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["project"], "fallback-app");

    // 4. require_explicit_project rejects missing header with 400 missing_project_attribution
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_strict")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "missing_project_attribution");

    // 5. require_explicit_project rejects blank header with 400 missing_project_attribution
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_strict")
                .header(HEADER_GATEWAY_PROJECT, "   ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "missing_project_attribution");

    // 6. require_explicit_project allows explicit header
    let resp = protected
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_strict")
                .header(HEADER_GATEWAY_PROJECT, "ergondev/strict-proj")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["project"], "ergondev/strict-proj");

    let metrics = state.metrics.render_prometheus(&state.drain);
    assert!(
        metrics.contains("agent_gateway_project_attribution_total{source=\"header\"} 2"),
        "expected header=2 in metrics:\n{metrics}"
    );
    assert!(
        metrics.contains("agent_gateway_project_attribution_total{source=\"app_default\"} 1"),
        "expected app_default=1 in metrics:\n{metrics}"
    );
    assert!(
        metrics.contains("agent_gateway_project_attribution_total{source=\"app_id\"} 1"),
        "expected app_id=1 in metrics:\n{metrics}"
    );
    assert!(
        metrics.contains("agent_gateway_project_attribution_total{source=\"rejected_missing\"} 2"),
        "expected rejected_missing=2 in metrics:\n{metrics}"
    );
}
