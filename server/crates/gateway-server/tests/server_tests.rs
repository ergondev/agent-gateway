use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Request, StatusCode};
use gateway_core::{GatewayConfig, METRIC_NAMES, PROMETHEUS_CONTENT_TYPE};
use gateway_server::{build_router, AppState};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

async fn get_body_string(resp: axum::response::Response) -> String {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8 body")
}

#[tokio::test]
async fn healthz_readyz_meta_and_metrics_when_serving() {
    let cfg = GatewayConfig::default();
    let app = build_router(AppState::new(cfg));

    // /healthz
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&get_body_string(resp).await).unwrap();
    assert_eq!(body["status"], "ok");

    // /readyz
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&get_body_string(resp).await).unwrap();
    assert_eq!(body["status"], "ready");
    assert_eq!(body["phase"], "serving");

    // /v1/meta
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/meta")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&get_body_string(resp).await).unwrap();
    assert_eq!(body["admin_ui_enabled"], false);
    assert_eq!(body["upstreams_configured"], 0);
    assert!(body.get("version").is_some());

    // /metrics
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        PROMETHEUS_CONTENT_TYPE
    );
    let metrics_text = get_body_string(resp).await;
    for name in METRIC_NAMES {
        assert!(
            metrics_text.contains(name),
            "expected /metrics to contain {name}"
        );
    }
    assert!(metrics_text.contains("agent_gateway_requests_total"));
    assert!(metrics_text.contains("route=\"/healthz\""));
}

#[tokio::test]
async fn drain_flips_readyz_to_503_with_retry_after_while_healthz_stays_200() {
    let cfg = GatewayConfig {
        retry_after_secs: 7,
        ..Default::default()
    };
    let state = AppState::new(cfg);
    let drain = state.drain.clone();
    let app = build_router(state);

    drain.begin_readiness_drain();

    // /readyz -> 503 + Retry-After: 7
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers().get(RETRY_AFTER).unwrap(), "7");
    let body: Value = serde_json::from_str(&get_body_string(resp).await).unwrap();
    assert_eq!(body["status"], "not_ready");
    assert_eq!(body["phase"], "draining_readiness");

    // /healthz stays 200 during drain
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // /healthz becomes 503 when stopped
    drain.mark_stopped();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}
