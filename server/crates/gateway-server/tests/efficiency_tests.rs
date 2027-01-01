//! Integration tests for `/v1/efficiency/*` and `/v1/admin/efficiency/*` (mo-h3vr5g).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header::AUTHORIZATION, header::CONTENT_TYPE, Method, Request, StatusCode};
use chrono::Utc;
use gateway_admin::rbac_allowed;
use gateway_core::{AdminToken, AppToken, GatewayConfig, ProviderKind, RequestAttribution, Track};
use gateway_metering::{
    Attribution, Caps, InMemoryMeteringStore, LedgerStore, Modality, NewTurn, Receipt, Usage,
};
use gateway_server::{build_router, AppState};
use gateway_store::{AdminRole, UpsertAppTokenRequest};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "agw_admin_efficiency_test_secret_1234567890";

async fn send_json(
    router: &axum::Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(tok) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let body = match body {
        Some(val) => {
            builder = builder.header(CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&val).unwrap())
        }
        None => Body::empty(),
    };
    let req = builder.body(body).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[test]
fn viewer_rbac_allows_admin_efficiency_scores_get_only() {
    assert!(rbac_allowed(
        AdminRole::Viewer,
        &Method::GET,
        "/v1/admin/efficiency/scores"
    ));
    assert!(!rbac_allowed(
        AdminRole::Viewer,
        &Method::POST,
        "/v1/admin/efficiency/outcomes"
    ));
    assert!(rbac_allowed(
        AdminRole::Admin,
        &Method::POST,
        "/v1/admin/efficiency/outcomes"
    ));
}

#[tokio::test]
async fn efficiency_app_and_admin_endpoints_end_to_end() {
    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let now = Utc::now();
    let req_attr =
        RequestAttribution::from_raw_headers("router-app", Some("router-proj"), None, None, None)
            .unwrap();
    let ledger_id = metering_store
        .reserve(
            &NewTurn {
                attribution: Attribution::new(
                    req_attr,
                    ProviderKind::Anthropic,
                    "claude-sonnet",
                    Modality::Text,
                    Track::DirectHttp,
                ),
                admitted_at: now - chrono::TimeDelta::seconds(30),
                reserved: Default::default(),
            },
            &Caps::default(),
        )
        .await
        .unwrap()
        .unwrap();
    metering_store
        .settle(
            "router-app",
            ledger_id,
            &Receipt {
                settled_at: now - chrono::TimeDelta::seconds(28),
                provider: ProviderKind::Anthropic,
                account_id: None,
                model: "claude-sonnet".to_string(),
                usage: Usage::default(),
                cost_usd_micros: Some(50_000),
                charged_tokens: 1_000,
                unpriced: false,
                estimated: false,
                status_code: Some(200),
            },
        )
        .await
        .unwrap();

    let state = AppState::new(GatewayConfig::default())
        .with_admin_token(Some(AdminToken::new(ADMIN_TOKEN).unwrap()))
        .with_metering(
            gateway_metering::Meter::with_live_prices(
                gateway_metering::LivePriceCatalog::empty(),
                metering_store.clone(),
                gateway_metering::CircuitBreaker::new(
                    metering_store.clone(),
                    gateway_metering::RunawayLimits::default(),
                ),
            ),
            gateway_metering::CircuitBreaker::new(
                metering_store.clone(),
                gateway_metering::RunawayLimits::default(),
            ),
            metering_store.clone(),
        )
        .with_outcome_store(metering_store);

    let app_token = AppToken::generate().unwrap();
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "router-app".to_string(),
            new_token_hash: app_token.hash(),
            overlap_secs: 300,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Denylist),
            allowed_models: Some(vec![]),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: Some(Some("router-proj".to_string())),
            require_explicit_project: Some(false),
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();

    let router = build_router(state);

    // Unauthenticated requests are rejected with 401.
    let (status, _) = send_json(&router, Method::GET, "/v1/efficiency/scores", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send_json(
        &router,
        Method::GET,
        "/v1/admin/efficiency/scores",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Record a verification outcome with the app bearer token.
    let (status, created) = send_json(
        &router,
        Method::POST,
        "/v1/efficiency/outcomes",
        Some(app_token.expose()),
        Some(json!({
            "ledger_id": ledger_id,
            "provider": "anthropic",
            "model": "claude-sonnet",
            "task_type": "code_review",
            "outcome": "passed",
            "verification_score": 0.95,
            "rework_count": 0
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["app_id"], "router-app");
    assert_eq!(created["outcome"], "passed");

    // Reject invalid verification_score > 1.0.
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/efficiency/outcomes",
        Some(app_token.expose()),
        Some(json!({
            "provider": "anthropic",
            "model": "claude-sonnet",
            "outcome": "passed",
            "verification_score": 1.5
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // App-scoped scores query returns the recorded rollup.
    let (status, scores) = send_json(
        &router,
        Method::GET,
        "/v1/efficiency/scores?group_by=provider,model",
        Some(app_token.expose()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let arr = scores["scores"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["provider"], "anthropic");
    assert_eq!(arr[0]["model"], "claude-sonnet");
    assert_eq!(arr[0]["quality_source"], "verification");
    assert_eq!(arr[0]["outcome_samples"], 1);
    assert!(arr[0]["efficiency_score"].as_f64().unwrap() > 0.0);
    assert_eq!(arr[0]["reward_score"], arr[0]["efficiency_score"]);

    // Admin endpoint returns the same rollup.
    let (status, admin_scores) = send_json(
        &router,
        Method::GET,
        "/v1/admin/efficiency/scores?provider=anthropic",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(admin_scores["scores"].as_array().unwrap().len(), 1);

    // Admin can also record an outcome directly.
    let (status, _) = send_json(
        &router,
        Method::POST,
        "/v1/admin/efficiency/outcomes",
        Some(ADMIN_TOKEN),
        Some(json!({
            "app_id": "router-app",
            "provider": "gemini",
            "model": "gemini-helium",
            "outcome": "partial",
            "rework_count": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Prometheus metrics expose low-cardinality outcome counters.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("agent_gateway_efficiency_outcomes_total{outcome=\"passed\"} 1"));
    assert!(body.contains("agent_gateway_efficiency_outcomes_total{outcome=\"partial\"} 1"));

    // Extreme negative date returns 400 cleanly instead of panicking.
    let (status, _) = send_json(
        &router,
        Method::GET,
        "/v1/efficiency/scores?until=-262143-01-01T00:00:00Z",
        Some(app_token.expose()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Admin route also rejects extreme dates and windows > 90 days.
    let (status, _) = send_json(
        &router,
        Method::GET,
        "/v1/admin/efficiency/scores?until=-262143-01-01T00:00:00Z",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Nonexistent ledger_id returns 400 with generic message (no existence oracle).
    let (status, err_body) = send_json(
        &router,
        Method::POST,
        "/v1/efficiency/outcomes",
        Some(app_token.expose()),
        Some(json!({
            "ledger_id": 999999,
            "provider": "anthropic",
            "model": "claude-sonnet",
            "outcome": "passed"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err_body["message"], "invalid ledger_id");
}
