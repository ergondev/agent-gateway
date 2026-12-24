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
use gateway_server::{app_auth_middleware, build_router, AppState, AuthenticatedApp};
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
async fn admin_routes_reject_wrong_token_and_support_crud_with_no_store() {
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

    // Create app -> 201 + Cache-Control: no-store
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
                        "daily_token_cap": 50000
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

    // Rotate app -> 200 + previous_expires_at
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/apps/planner")
                .header(AUTHORIZATION, "Bearer adm_test_secret_token")
                .body(Body::empty())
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
    assert!(rotated["previous_expires_at"].is_string());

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
    assert!(!listed_text.contains(hash_token(&first_token).as_str()));
    assert!(!listed_text.contains(hash_token(&second_token).as_str()));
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
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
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
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();

    // Seed disabled app
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "disabled-app".to_string(),
            new_token_hash: hash_token("agw_disabled"),
            overlap_secs: 0,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            enabled: Some(false),
            now,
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
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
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
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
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

    // Old token works during overlap window and Authorization header is stripped
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/proxy/test")
                .header(AUTHORIZATION, "Bearer agw_old")
                .header(HEADER_GATEWAY_PROJECT, "ergondev/agent-gateway")
                .header(HEADER_GATEWAY_ISSUE, "mo-pqpfit")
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
    assert_eq!(body["issue"], "mo-pqpfit");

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

    // Expired previous token rejected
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

    // Disabled app rejected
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
