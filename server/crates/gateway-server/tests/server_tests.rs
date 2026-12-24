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

#[tokio::test]
async fn h1_custom_http_method_collapses_to_other_in_metrics() {
    let app = build_router(AppState::new(GatewayConfig::default()));

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("XCUSTOMMETHOD")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let metrics_text = get_body_string(resp).await;
    assert!(!metrics_text.contains("XCUSTOMMETHOD"));
    assert!(metrics_text.contains("method=\"OTHER\""));
}

#[tokio::test]
async fn m5_inflight_guard_held_until_streaming_body_dropped_or_consumed() {
    use axum::body::{Bytes, HttpBody};
    use axum::middleware;
    use axum::routing::get;
    use axum::Router;
    use http_body::Frame;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct PendingOnceBody {
        yielded: bool,
    }

    impl HttpBody for PendingOnceBody {
        type Data = Bytes;
        type Error = axum::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            if !this.yielded {
                this.yielded = true;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk1")))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    let state = AppState::new(GatewayConfig::default());
    let drain = state.drain.clone();
    let app = Router::new()
        .route(
            "/stream",
            get(|| async { Body::new(PendingOnceBody { yielded: false }) }),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            gateway_server::track_inflight_and_metrics,
        ))
        .with_state(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Body has not been consumed or dropped yet -> still inflight
    assert_eq!(drain.inflight_count(), 1);

    // Drop the unread body -> inflight drops to 0
    drop(resp);
    assert_eq!(drain.inflight_count(), 0);
}
