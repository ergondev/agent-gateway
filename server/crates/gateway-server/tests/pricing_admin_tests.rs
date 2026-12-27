//! Integration tests for `/v1/admin/pricing` and `/v1/admin/pricing/refresh`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header::AUTHORIZATION, Method, Request, StatusCode};
use gateway_core::{AdminToken, GatewayConfig};
use gateway_metering::{LivePriceCatalog, PriceCatalogSyncer, PriceSyncConfig};
use gateway_server::{build_router, AppState};
use http_body_util::BodyExt;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "agw_admin_pricing_test_secret_1234567890";

async fn spawn_mock_pricing_server(
    handler: impl Fn(usize) -> (u16, String) + Send + Sync + 'static,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let seq = counter.fetch_add(1, Ordering::SeqCst);
                let (status, body) = handler(seq);
                let reason = match status {
                    200 => "OK",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    (
        format!("http://{addr}/model_prices_and_context_window.json"),
        handle,
    )
}

async fn send(
    router: &axum::Router,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(tok) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = builder.body(Body::empty()).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn admin_pricing_endpoints_require_auth_refresh_and_retain_last_good() {
    let litellm_body = r#"{
        "claude-admin-test": {
            "litellm_provider": "anthropic",
            "input_cost_per_token": 0.000004,
            "output_cost_per_token": 0.000020
        },
        "gemini/gemini-admin-test": {
            "litellm_provider": "gemini",
            "input_cost_per_token": 0.0000015,
            "output_cost_per_token": 0.0000075
        }
    }"#;

    let (url, server) = spawn_mock_pricing_server(move |seq| match seq {
        0 => (200, litellm_body.to_string()),
        _ => (500, "upstream failure".to_string()),
    })
    .await;

    let url_with_secret_query = format!("{url}?token=super_secret_token_value");
    let live = LivePriceCatalog::empty();
    let syncer = Arc::new(
        PriceCatalogSyncer::new(
            PriceSyncConfig {
                source_url: Some(url_with_secret_query),
                cache_path: None,
                overlay_path: None,
                refresh_interval: Duration::from_secs(3600),
                retry_interval: Duration::from_secs(60),
                request_timeout: Duration::from_secs(5),
                manual_refresh_cooldown: Duration::ZERO,
                allow_local_url_for_tests: true,
                ..PriceSyncConfig::default()
            },
            live.clone(),
        )
        .unwrap(),
    );

    let state = AppState::new(GatewayConfig::default())
        .with_admin_token(Some(AdminToken::new(ADMIN_TOKEN).unwrap()))
        .with_pricing(live, Some(syncer));
    let router = build_router(state);

    // Unauthenticated requests are rejected with 401.
    let (status, _) = send(&router, Method::GET, "/v1/admin/pricing", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&router, Method::POST, "/v1/admin/pricing/refresh", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Initially empty and stale (source_url configured, never fetched).
    let (status, initial) =
        send(&router, Method::GET, "/v1/admin/pricing", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["source_url"], url);
    assert_eq!(initial["entry_count"], 0);
    assert_eq!(initial["stale"], true);
    assert_eq!(initial["prices"].as_array().unwrap().len(), 0);

    // Refresh populates live catalog from mock upstream.
    let (status, refreshed) = send(
        &router,
        Method::POST,
        "/v1/admin/pricing/refresh",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refreshed["entry_count"], 2);
    assert_eq!(refreshed["stale"], false);
    assert!(refreshed["last_error"].is_null());

    // Subsequent GET returns the synced entries.
    let (status, snapshot) =
        send(&router, Method::GET, "/v1/admin/pricing", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snapshot["entry_count"], 2);
    let prices = snapshot["prices"].as_array().unwrap();
    assert_eq!(prices.len(), 2);
    assert!(prices
        .iter()
        .any(|p| p["provider"] == "anthropic" && p["models"][0] == "claude-admin-test"));
    assert!(prices
        .iter()
        .any(|p| p["provider"] == "gemini" && p["models"][0] == "gemini-admin-test"));

    // Failed refresh returns sanitized 502 while retaining last-good catalog and recording sanitized last_error.
    let (status, err_body) = send(
        &router,
        Method::POST,
        "/v1/admin/pricing/refresh",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(err_body["error"], "bad_gateway");
    assert_eq!(err_body["message"], "upstream dependency failed to answer");
    assert!(!err_body["message"]
        .as_str()
        .unwrap()
        .contains("super_secret_token_value"));

    let (status, retained) =
        send(&router, Method::GET, "/v1/admin/pricing", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(retained["entry_count"], 2);
    assert_eq!(retained["source_url"], url);
    assert!(!retained["source_url"]
        .as_str()
        .unwrap()
        .contains("super_secret_token_value"));
    assert!(retained["last_error"].as_str().unwrap().contains("500"));

    server.abort();
}

#[tokio::test]
async fn admin_pricing_refresh_returns_503_when_disabled() {
    let live = LivePriceCatalog::empty();
    let syncer = Arc::new(
        PriceCatalogSyncer::new(
            PriceSyncConfig {
                source_url: None,
                ..PriceSyncConfig::default()
            },
            live.clone(),
        )
        .unwrap(),
    );
    let state = AppState::new(GatewayConfig::default())
        .with_admin_token(Some(AdminToken::new(ADMIN_TOKEN).unwrap()))
        .with_pricing(live, Some(syncer));
    let router = build_router(state);

    let (status, body) = send(
        &router,
        Method::POST,
        "/v1/admin/pricing/refresh",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "pricing_sync_disabled");
    assert_eq!(body["message"], "remote pricing sync is disabled");
}

#[tokio::test]
async fn admin_pricing_refresh_enforces_cooldown_with_429() {
    let body = r#"{
        "claude-cooldown-test": {
            "litellm_provider": "anthropic",
            "input_cost_per_token": 0.000004
        }
    }"#;
    let (url, server) = spawn_mock_pricing_server(move |_| (200, body.to_string())).await;

    let live = LivePriceCatalog::empty();
    let syncer = Arc::new(
        PriceCatalogSyncer::new(
            PriceSyncConfig {
                source_url: Some(url),
                manual_refresh_cooldown: Duration::from_secs(30),
                allow_local_url_for_tests: true,
                ..PriceSyncConfig::default()
            },
            live.clone(),
        )
        .unwrap(),
    );
    let state = AppState::new(GatewayConfig::default())
        .with_admin_token(Some(AdminToken::new(ADMIN_TOKEN).unwrap()))
        .with_pricing(live, Some(syncer));
    let router = build_router(state);

    let (status, _) = send(
        &router,
        Method::POST,
        "/v1/admin/pricing/refresh",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, err_body) = send(
        &router,
        Method::POST,
        "/v1/admin/pricing/refresh",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err_body["error"], "rate_limited");

    server.abort();
}
