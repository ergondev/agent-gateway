//! End-to-end HTTP integration tests for `/v1/admin/transcripts*` routes.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    Method, Request, StatusCode,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gateway_core::{AdminToken, GatewayConfig};
use gateway_server::{build_router, AppState};
use gateway_transcripts::{
    sha256_hex, ExternalTranscriptIngest, InMemoryTranscriptStore, RawCapture, TranscriptDialect,
    TranscriptExportItem, TranscriptModality, TranscriptRecorder, TranscriptRecorderConfig,
    TranscriptUsage,
};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "agw_admin_transcript_test_secret_1234567890";

async fn send(
    router: &axum::Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Vec<u8>>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(tok) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Body::from(body.unwrap_or_default())).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
async fn admin_transcript_routes_enforce_auth_preserve_raw_and_deduplicate_dual_track() {
    let store = Arc::new(InMemoryTranscriptStore::new());
    let recorder = TranscriptRecorder::new(store, TranscriptRecorderConfig::default());

    let raw_req = br#"{"model":"gpt-5","messages":[{"role":"user","content":"Hello gateway"}]}"#;
    let raw_resp = br#"{"choices":[{"message":{"role":"assistant","content":"Hi there!"},"finish_reason":"stop"}]}"#;
    let mut headers = BTreeMap::new();
    headers.insert(
        "authorization".to_string(),
        vec!["Bearer sk-live-secret".to_string()],
    );

    let now = Utc::now();
    let outcome = recorder
        .record_now(RawCapture {
            source_record_id: Some("proxy:turn-001".to_string()),
            usage_ledger_v2_id: None,
            recorded_at: now,
            completed_at: Some(now),
            app_id: "app-one".to_string(),
            project: Some("proj-alpha".to_string()),
            issue_id: Some("mo-jd4400".to_string()),
            agent_id: Some("agent-a".to_string()),
            session_id: Some("sess-a".to_string()),
            provider: "openai".to_string(),
            account_id: Some("acct-1".to_string()),
            model: "gpt-5".to_string(),
            requested_model: Some("gpt-5".to_string()),
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::OpenAiChat,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/chat/completions".to_string()),
            request_query: Some("api_key=leak-me".to_string()),
            status_code: Some(200),
            latency_ms: Some(95),
            streaming: false,
            usage: TranscriptUsage {
                input_tokens: 10,
                output_tokens: 5,
                cost_usd_micros: Some(120),
                ..TranscriptUsage::default()
            },
            raw_request_headers: headers,
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(raw_req.to_vec()),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(raw_resp.to_vec()),
            raw_response_content_type: Some("application/json".to_string()),
        })
        .await
        .unwrap();
    assert!(outcome.inserted);

    let state = AppState::new(GatewayConfig::default())
        .with_admin_token(Some(AdminToken::new(ADMIN_TOKEN).unwrap()))
        .with_transcripts(recorder.clone());
    let router = build_router(state);

    // 1. Auth is required on ALL SIX transcript admin endpoints (M9).
    for (method, path) in [
        (Method::GET, "/v1/admin/transcripts".to_string()),
        (Method::GET, "/v1/admin/transcripts/stats".to_string()),
        (Method::GET, "/v1/admin/transcripts/export".to_string()),
        (Method::POST, "/v1/admin/transcripts/ingest".to_string()),
        (Method::GET, format!("/v1/admin/transcripts/{}", outcome.id)),
        (
            Method::GET,
            format!("/v1/admin/transcripts/{}/raw/request", outcome.id),
        ),
    ] {
        let (status, _, _) = send(&router, method.clone(), &path, None, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} must require admin auth"
        );
    }

    // 2. List transcripts returns the captured turn.
    let (status, _, body) = send(
        &router,
        Method::GET,
        "/v1/admin/transcripts?app_id=app-one",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["id"], outcome.id);

    // 3. Get full normalised transcript verifies redaction + normalised content.
    let (status, _, body) = send(
        &router,
        Method::GET,
        &format!("/v1/admin/transcripts/{}", outcome.id),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rec: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rec["raw_request_headers"]["authorization"][0], "[REDACTED]");
    assert!(
        !rec["request_path"].as_str().unwrap().contains("leak-me"),
        "query secret must be redacted"
    );
    assert_eq!(rec["normalised"]["messages"][0]["role"], "user");
    assert!(!rec["normalised"]["output"]["parts"]
        .as_array()
        .unwrap()
        .is_empty());

    // 4. Get raw request/response bytes returns exact bytes + X-Transcript-Sha256 + Content-Disposition: attachment (L2).
    let (status, resp_headers, bytes) = send(
        &router,
        Method::GET,
        &format!("/v1/admin/transcripts/{}/raw/request", outcome.id),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, raw_req);
    assert!(
        resp_headers
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("attachment;")),
        "L2: raw download must set Content-Disposition: attachment"
    );
    assert_eq!(
        resp_headers
            .get("x-transcript-sha256")
            .and_then(|v| v.to_str().ok()),
        Some(sha256_hex(raw_req).as_str())
    );

    let (status, resp_headers, bytes) = send(
        &router,
        Method::GET,
        &format!("/v1/admin/transcripts/{}/raw/response", outcome.id),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, raw_resp);
    assert_eq!(
        resp_headers
            .get("x-transcript-sha256")
            .and_then(|v| v.to_str().ok()),
        Some(sha256_hex(raw_resp).as_str())
    );

    // 5. Dual-track external ingest: 201 on first insert, 200 on idempotent replay.
    let ingest = ExternalTranscriptIngest {
        source_gateway: "ergon-gateway-legacy".to_string(),
        source_record_id: "legacy-99".to_string(),
        usage_ledger_v2_id: Some(77),
        recorded_at: now + chrono::Duration::seconds(5),
        completed_at: Some(now + chrono::Duration::seconds(6)),
        app_id: "app-legacy".to_string(),
        project: Some("proj-cutover".to_string()),
        issue_id: None,
        agent_id: None,
        session_id: Some("sess-legacy".to_string()),
        provider: "anthropic".to_string(),
        account_id: None,
        model: "claude-sonnet-4-5".to_string(),
        requested_model: Some("claude-sonnet-4-5".to_string()),
        modality: TranscriptModality::Text,
        track: "direct_http".to_string(),
        api_dialect: "anthropic_messages".to_string(),
        http_method: Some("POST".to_string()),
        request_path: Some("/v1/messages".to_string()),
        status_code: Some(200),
        latency_ms: Some(150),
        streaming: false,
        finish_reason: Some("end_turn".to_string()),
        usage: TranscriptUsage::default(),
        normalised: None,
        raw_request_headers: BTreeMap::new(),
        raw_response_headers: BTreeMap::new(),
        raw_request_base64: Some(STANDARD.encode(raw_req)),
        raw_request_content_type: Some("application/json".to_string()),
        raw_response_base64: Some(STANDARD.encode(raw_resp)),
        raw_response_content_type: Some("application/json".to_string()),
    };
    let ingest_json = serde_json::to_vec(&ingest).unwrap();

    let (status, _, body) = send(
        &router,
        Method::POST,
        "/v1/admin/transcripts/ingest",
        Some(ADMIN_TOKEN),
        Some(ingest_json.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(created["inserted"], true);

    let (status, _, body) = send(
        &router,
        Method::POST,
        "/v1/admin/transcripts/ingest",
        Some(ADMIN_TOKEN),
        Some(ingest_json),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let replayed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(replayed["inserted"], false);
    assert_eq!(replayed["id"], created["id"]);

    // 5b. M4: Same (source_gateway, source_record_id) with different content returns 409 Conflict.
    let mut conflicting = ingest.clone();
    conflicting.raw_request_base64 = Some(STANDARD.encode(b"{\"tampered\":true}"));
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/admin/transcripts/ingest",
        Some(ADMIN_TOKEN),
        Some(serde_json::to_vec(&conflicting).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // 5c. L3: Oversized ID or negative usage returns 400 Bad Request (never 500).
    let mut bad_id = ingest.clone();
    bad_id.source_record_id = "x".repeat(512);
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/admin/transcripts/ingest",
        Some(ADMIN_TOKEN),
        Some(serde_json::to_vec(&bad_id).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut neg_usage = ingest.clone();
    neg_usage.source_record_id = "legacy-neg".to_string();
    neg_usage.usage.input_tokens = -5;
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/admin/transcripts/ingest",
        Some(ADMIN_TOKEN),
        Some(serde_json::to_vec(&neg_usage).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 5d. H2: /metrics exposes transcript health counters.
    let (status, _, metrics_body) = send(&router, Method::GET, "/metrics", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let metrics_text = String::from_utf8(metrics_body).unwrap();
    assert!(metrics_text.contains("agent_gateway_transcripts_persisted_total"));
    assert!(metrics_text.contains("agent_gateway_transcripts_spooled_total"));
    assert!(metrics_text.contains("agent_gateway_transcripts_dropped_total"));
    assert!(metrics_text.contains("agent_gateway_transcripts_queued_bytes"));
    assert!(metrics_text.contains("agent_gateway_transcripts_spool_queued_bytes"));

    // 6. Export NDJSON includes both records and round-trips raw payloads.
    let (status, resp_headers, body) = send(
        &router,
        Method::GET,
        "/v1/admin/transcripts/export?include_raw=true",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        resp_headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/x-ndjson")
    );
    let ndjson = String::from_utf8(body).unwrap();
    let lines: Vec<&str> = ndjson.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 2);
    for line in lines {
        let item: TranscriptExportItem = serde_json::from_str(line).unwrap();
        assert!(item.raw_request_base64.is_some());
        assert!(item.raw_response_base64.is_some());
    }

    // 7. Stats report both source gateways without double-counting.
    let (status, _, body) = send(
        &router,
        Method::GET,
        "/v1/admin/transcripts/stats",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let stats: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(stats["total_records"], 2);
    assert_eq!(stats["by_source_gateway"].as_array().unwrap().len(), 2);

    // 8. Forever retention: DELETE is not permitted.
    let (status, _, _) = send(
        &router,
        Method::DELETE,
        &format!("/v1/admin/transcripts/{}", outcome.id),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    recorder.drain(Duration::from_secs(2)).await;
}
