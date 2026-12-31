use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::ws::{Message as AxumMessage, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use gateway_core::{
    hash_token, CredentialKind, GatewayConfig, ProviderKind, Track, UpstreamConfig, VoiceConfig,
    VoiceLimitsConfig, VoiceRouteConfig,
};
use gateway_metering::{Scope, UsageFilter};
use gateway_server::serve::serve;
use gateway_server::{build_router, AppState};
use gateway_store::UpsertAppTokenRequest;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::Message as ClientMessage;

const APP_TOKEN: &str = "agw_voice_test_app_token";
const MODEL: &str = "gpt-realtime-test";

fn test_voice_limits() -> VoiceLimitsConfig {
    VoiceLimitsConfig {
        max_request_bytes: 65_536,
        max_upload_bytes: 1_048_576,
        max_response_bytes: 1_048_576,
        max_frame_bytes: 1_048_576,
        max_message_bytes: 1_048_576,
        max_concurrent: 16,
        max_concurrent_per_app: 8,
        connect_timeout_secs: 5,
        response_timeout_secs: 10,
        idle_timeout_secs: 30,
        request_timeout_secs: 10,
        max_session_secs: 60,
        max_messages_per_second: 100,
        budget_step_secs: 1,
    }
}

fn test_voice_config() -> VoiceConfig {
    VoiceConfig {
        limits: test_voice_limits(),
        routes: vec![VoiceRouteConfig {
            models: vec![MODEL.to_string(), "gpt-realtime-*".to_string()],
            upstream: "openai-voice".to_string(),
        }],
        public_headers: vec!["openai-beta".to_string()],
    }
}

struct MockWsUpstream {
    base_url: String,
    _task: tokio::task::JoinHandle<()>,
}

impl MockWsUpstream {
    async fn start_echo() -> Self {
        let router = Router::new().route(
            "/v1/realtime",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    let _ = socket
                        .send(AxumMessage::Text(
                            json!({ "type": "session.created", "session": {} })
                                .to_string()
                                .into(),
                        ))
                        .await;
                    while let Some(Ok(msg)) = socket.next().await {
                        match msg {
                            AxumMessage::Close(_) => break,
                            AxumMessage::Ping(p) => {
                                let _ = socket.send(AxumMessage::Pong(p)).await;
                            }
                            other => {
                                let _ = socket.send(other).await;
                            }
                        }
                    }
                })
            }),
        );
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

    fn upstream_config(&self, name: &str, provider: ProviderKind) -> UpstreamConfig {
        UpstreamConfig {
            name: name.to_string(),
            provider,
            track: Track::DirectHttp,
            credential_kind: CredentialKind::Local,
            auth_mode: None,
            api_key: None,
            base_url: Some(self.base_url.clone()),
            headers: BTreeMap::new(),
            enabled: true,
        }
    }
}

fn gateway_config(upstream: UpstreamConfig) -> GatewayConfig {
    GatewayConfig {
        upstreams: vec![upstream],
        voice: Some(test_voice_config()),
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    }
}

async fn setup_app(
    state: &AppState,
    name: &str,
    token: &str,
    allowed_models: Vec<String>,
    daily_token_cap: Option<i64>,
) {
    state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: name.to_string(),
            new_token_hash: hash_token(token),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: Some(if allowed_models.is_empty() {
                gateway_core::ModelPolicyMode::Denylist
            } else {
                gateway_core::ModelPolicyMode::Allowlist
            }),
            allowed_models: Some(allowed_models),
            daily_token_cap: Some(daily_token_cap),
            daily_usd_micros_cap: Some(None),
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: Utc::now(),
        })
        .await
        .expect("register voice test app");
}

async fn spawn_gateway(
    state: AppState,
) -> (
    std::net::SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let limits = state.config.limits.clone();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        serve(listener, app, &limits, async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });
    (addr, shutdown_tx, task)
}

async fn connect_realtime(
    addr: std::net::SocketAddr,
    token: &str,
    model: &str,
    session_header: Option<&str>,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let url = format!("ws://{addr}/v1/realtime?model={model}");
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    if let Some(session) = session_header {
        req.headers_mut()
            .insert("x-gateway-session", HeaderValue::from_str(session).unwrap());
    }
    let (ws, _) = connect_async(req)
        .await
        .expect("websocket upgrade succeeds");
    ws
}

async fn wait_for_close(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> (CloseCode, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = ws.next().await {
            if let Ok(ClientMessage::Close(Some(close))) = frame {
                return (close.code, close.reason.to_string());
            }
        }
        panic!("websocket ended without a close frame");
    })
    .await
    .expect("timed out waiting for close frame")
}

async fn wait_for_settled_rows(
    state: &AppState,
    expected: usize,
) -> Vec<gateway_metering::LedgerRow> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let rows = state
                .report_ledger
                .rows(&UsageFilter::default(), None, 20)
                .await
                .unwrap();
            if rows.len() == expected && rows.iter().all(|r| r.settled_at.is_some()) {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for voice ledger rows to settle")
}

#[tokio::test]
async fn live_websocket_closes_with_1008_daily_cap_reached_and_settles() {
    let upstream = MockWsUpstream::start_echo().await;
    // Initial estimate for realtime with budget_step_secs = 1 is:
    //   audio_input_tokens: 1 + 25 = 26.
    // A 100-token daily cap admits the session, then rejects a 1-second audio buffer that pushes
    // usage past 100 tokens.
    let cfg = gateway_config(upstream.upstream_config("openai-voice", ProviderKind::LocalLlm));
    let state = AppState::new(cfg);
    setup_app(&state, "cap-app", APP_TOKEN, Vec::new(), Some(100)).await;
    let (addr, shutdown_tx, server_task) = spawn_gateway(state.clone()).await;

    let mut ws = connect_realtime(addr, APP_TOKEN, MODEL, Some("sess-cap")).await;
    let created = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.is_text());

    // Send ~12 seconds of PCM16 24kHz audio (12 * 10 = 120 audio input tokens > 100 daily cap).
    let pcm_12s = "A".repeat(12 * 64_000);
    let append = json!({
        "type": "input_audio_buffer.append",
        "audio": pcm_12s,
    });
    ws.send(ClientMessage::Text(append.to_string().into()))
        .await
        .unwrap();

    let (code, reason) = wait_for_close(&mut ws).await;
    assert_eq!(
        code,
        CloseCode::Policy,
        "expected 1008 Policy, got {code:?}"
    );
    assert!(
        reason.starts_with("daily_cap_reached"),
        "expected close reason starting with daily_cap_reached, got {reason:?}"
    );

    let rows = wait_for_settled_rows(&state, 1).await;
    assert_eq!(rows[0].app_id, "cap-app");
    assert_eq!(rows[0].session_id.as_deref(), Some("sess-cap"));
    assert!(rows[0].settled_at.is_some());

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
}

async fn assert_ws_forbidden(state: AppState, expected_code: &str) {
    let (addr, shutdown_tx, server_task) = spawn_gateway(state).await;
    let url = format!("ws://{addr}/v1/realtime?model={MODEL}");
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {APP_TOKEN}")).unwrap(),
    );
    let err = connect_async(req)
        .await
        .expect_err("expected websocket upgrade to be rejected");
    let tokio_tungstenite::tungstenite::Error::Http(resp) = err else {
        panic!("expected HTTP error response, got {err:?}");
    };
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = serde_json::from_slice(resp.body().as_deref().unwrap_or_default()).unwrap();
    assert_eq!(body["error"], expected_code);
    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
}

#[tokio::test]
async fn voice_enforces_global_and_per_app_allowlist_parity() {
    let upstream = MockWsUpstream::start_echo().await;
    let cfg = gateway_config(upstream.upstream_config("openai-voice", ProviderKind::LocalLlm));

    // 1. Global allowed_providers blocks LocalLlm voice route.
    let state_provider =
        AppState::new(cfg.clone()).with_allowed_providers(vec![ProviderKind::Anthropic]);
    setup_app(&state_provider, "prov-app", APP_TOKEN, Vec::new(), None).await;
    assert_ws_forbidden(state_provider, "provider_not_allowed").await;

    // 2. Empty allowlist mode blocks all models by default.
    let state_deny = AppState::new(cfg.clone()).with_deny_by_default_models(true);
    state_deny
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "deny-app".to_string(),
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
        .expect("register deny-app");
    assert_ws_forbidden(state_deny, "model_not_allowed").await;

    // 3. Per-app allowed_models blocks unpermitted model.
    let state_app = AppState::new(cfg);
    setup_app(
        &state_app,
        "allow-app",
        APP_TOKEN,
        vec!["claude-*".to_string()],
        None,
    )
    .await;
    assert_ws_forbidden(state_app, "model_not_allowed").await;
}

#[tokio::test]
async fn runaway_breaker_trip_closes_active_voice_session_and_settles() {
    let upstream = MockWsUpstream::start_echo().await;
    let cfg = gateway_config(upstream.upstream_config("openai-voice", ProviderKind::LocalLlm));
    let state = AppState::new(cfg);
    setup_app(&state, "breaker-app", APP_TOKEN, Vec::new(), None).await;
    let (addr, shutdown_tx, server_task) = spawn_gateway(state.clone()).await;

    let mut ws = connect_realtime(addr, APP_TOKEN, MODEL, Some("sess-runaway")).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Trip the runaway breaker while the voice session is open.
    let now = Utc::now();
    state
        .breaker
        .trip(
            &Scope::app("breaker-app"),
            Some(now + ChronoDuration::seconds(60)),
            now,
        )
        .await
        .expect("trip breaker");

    let (code, reason) = wait_for_close(&mut ws).await;
    assert_eq!(
        code,
        CloseCode::Policy,
        "expected 1008 Policy, got {code:?}"
    );
    assert!(
        reason.starts_with("runaway_circuit_open"),
        "expected close reason starting with runaway_circuit_open, got {reason:?}"
    );

    let rows = wait_for_settled_rows(&state, 1).await;
    assert_eq!(rows[0].app_id, "breaker-app");
    assert_eq!(rows[0].session_id.as_deref(), Some("sess-runaway"));
    assert!(rows[0].settled_at.is_some());

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
}

#[tokio::test]
async fn normal_close_and_shutdown_settle_without_leaking_reservations() {
    let upstream = MockWsUpstream::start_echo().await;
    let cfg = gateway_config(upstream.upstream_config("openai-voice", ProviderKind::LocalLlm));
    let state = AppState::new(cfg);
    setup_app(&state, "drain-app", APP_TOKEN, Vec::new(), Some(10_000)).await;
    let (addr, shutdown_tx, server_task) = spawn_gateway(state.clone()).await;

    // 1. Normal client close settles cleanly with zero leftover reservation.
    let mut ws1 = connect_realtime(addr, APP_TOKEN, MODEL, Some("sess-normal")).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), ws1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    ws1.close(None).await.unwrap();
    let rows = wait_for_settled_rows(&state, 1).await;
    assert_eq!(rows[0].session_id.as_deref(), Some("sess-normal"));

    // 2. Active session during shutdown drain closes cleanly and settles.
    let mut ws2 = connect_realtime(addr, APP_TOKEN, MODEL, Some("sess-shutdown")).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), ws2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    state.stream_cancel.cancel();
    state.drain.begin_inflight_drain();
    let _ = shutdown_tx.send(());

    let (code, _reason) = wait_for_close(&mut ws2).await;
    assert!(
        matches!(code, CloseCode::Policy | CloseCode::Restart),
        "unexpected shutdown close code: {code:?}"
    );

    let rows = wait_for_settled_rows(&state, 2).await;
    assert!(
        rows.iter().all(|r| r.settled_at.is_some()),
        "every voice session must settle without leaking reservations"
    );

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server should exit cleanly after voice sessions settle")
        .unwrap();
}

#[test]
fn gateway_config_parses_voice_section_and_rejects_zero_limits() {
    let toml_cfg = r#"
[[upstreams]]
name = "openai-voice"
provider = "openai"
track = "direct_http"
credential_kind = "api_key"
api_key = "sk-test-key"

[voice]
public_headers = ["openai-beta"]

[voice.limits]
max_request_bytes = 65536
max_upload_bytes = 1048576
max_response_bytes = 1048576
max_frame_bytes = 1048576
max_message_bytes = 1048576
max_concurrent = 16
max_concurrent_per_app = 8
connect_timeout_secs = 5
response_timeout_secs = 10
idle_timeout_secs = 30
request_timeout_secs = 10
max_session_secs = 60
max_messages_per_second = 100
budget_step_secs = 5

[[voice.routes]]
models = ["gpt-realtime-*", "whisper-1"]
upstream = "openai-voice"
"#;
    let parsed = GatewayConfig::from_toml_str(toml_cfg).expect("valid voice config");
    assert!(parsed.voice.is_some());

    let zero_limit = toml_cfg.replace("budget_step_secs = 5", "budget_step_secs = 0");
    assert!(GatewayConfig::from_toml_str(&zero_limit).is_err());

    let missing_upstream = toml_cfg.replace("upstream = \"openai-voice\"", "upstream = \"nope\"");
    assert!(GatewayConfig::from_toml_str(&missing_upstream).is_err());
}

#[tokio::test]
async fn live_websocket_captures_bidirectional_realtime_transcript_frames() {
    use gateway_transcripts::{
        InMemoryTranscriptStore, RawPayloadDirection, TranscriptFilter, TranscriptRecorder,
        TranscriptRecorderConfig, TranscriptStore,
    };
    use std::sync::Arc;

    let upstream = MockWsUpstream::start_echo().await;
    let cfg = gateway_config(upstream.upstream_config("openai-voice", ProviderKind::LocalLlm));
    let transcript_store = Arc::new(InMemoryTranscriptStore::new());
    let recorder = TranscriptRecorder::new(
        transcript_store.clone(),
        TranscriptRecorderConfig::default(),
    );
    let state =
        AppState::new(cfg).with_transcript_stores(recorder.clone(), transcript_store.clone());
    setup_app(&state, "rt-cap-app", APP_TOKEN, Vec::new(), None).await;
    let (addr, shutdown_tx, server_task) = spawn_gateway(state.clone()).await;

    let mut ws = connect_realtime(addr, APP_TOKEN, MODEL, Some("sess-rt-cap")).await;
    let created = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.is_text());

    let client_msg = json!({
        "type": "conversation.item.create",
        "item": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello realtime"}]}
    });
    ws.send(ClientMessage::Text(client_msg.to_string().into()))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(echoed.is_text());
    ws.close(None).await.unwrap();

    let _rows = wait_for_settled_rows(&state, 1).await;
    recorder.drain(Duration::from_secs(5)).await;

    let page = transcript_store
        .list(&TranscriptFilter::default())
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let summary = &page.items[0];
    let rec = transcript_store
        .get(&summary.id)
        .await
        .unwrap()
        .expect("full transcript record present");
    assert_eq!(rec.app_id, "rt-cap-app");
    assert_eq!(rec.http_method.as_deref(), Some("GET"));
    assert_eq!(rec.api_dialect, "voice_realtime");
    assert!(
        !rec.raw_request_headers
            .contains_key("x-gateway-raw-request-reconstructed"),
        "realtime transcript captures live wire frames, not reconstructed HTTP bodies"
    );

    let (req_bytes, req_ct) = transcript_store
        .get_raw_payload(&rec.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .expect("realtime client frames recorded");
    assert_eq!(req_ct.as_deref(), Some("application/x-ndjson"));
    let req_text = String::from_utf8(req_bytes).unwrap();
    assert!(req_text.contains("hello realtime"));
    assert!(req_text.contains("\"direction\":\"client\""));

    let (resp_bytes, resp_ct) = transcript_store
        .get_raw_payload(&rec.id, RawPayloadDirection::Response)
        .await
        .unwrap()
        .expect("realtime upstream frames recorded");
    assert_eq!(resp_ct.as_deref(), Some("application/x-ndjson"));
    let resp_text = String::from_utf8(resp_bytes).unwrap();
    assert!(resp_text.contains("session.created"));
    assert!(resp_text.contains("\"direction\":\"upstream\""));

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
}

#[tokio::test]
async fn live_websocket_realtime_segments_over_16mib_without_truncation() {
    use gateway_transcripts::{
        InMemoryTranscriptStore, RawPayloadDirection, TranscriptFilter, TranscriptRecorder,
        TranscriptRecorderConfig, TranscriptStore,
    };
    use std::sync::Arc;

    let upstream = MockWsUpstream::start_echo().await;
    let cfg = gateway_config(upstream.upstream_config("openai-voice", ProviderKind::LocalLlm));
    let transcript_store = Arc::new(InMemoryTranscriptStore::new());
    let recorder = TranscriptRecorder::new(
        transcript_store.clone(),
        TranscriptRecorderConfig {
            max_queued_bytes: 128 * 1024 * 1024,
            ..TranscriptRecorderConfig::default()
        },
    );
    let state =
        AppState::new(cfg).with_transcript_stores(recorder.clone(), transcript_store.clone());
    setup_app(&state, "rt-seg-app", APP_TOKEN, Vec::new(), None).await;
    let (addr, shutdown_tx, server_task) = spawn_gateway(state.clone()).await;

    let mut ws = connect_realtime(addr, APP_TOKEN, MODEL, Some("sess-rt-seg")).await;
    let _created = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Send 20 x ~900 KiB frames (~18 MiB client + ~18 MiB echoed upstream = ~36 MiB total > 16 MiB).
    let filler = "x".repeat(900 * 1024);
    for idx in 0..20usize {
        let msg = json!({
            "type": "input_audio_buffer.append",
            "seq": idx,
            "audio": filler,
        });
        ws.send(ClientMessage::Text(msg.to_string().into()))
            .await
            .unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(echoed.is_text());
    }
    ws.close(None).await.unwrap();

    let _rows = wait_for_settled_rows(&state, 1).await;
    recorder.drain(Duration::from_secs(10)).await;

    let page = transcript_store
        .list(&TranscriptFilter {
            limit: 100,
            ..TranscriptFilter::default()
        })
        .await
        .unwrap();
    assert!(
        page.items.len() >= 10,
        "expected >= 10 segments for ~36 MiB session, got {}",
        page.items.len()
    );

    let mut total_req_bytes = 0usize;
    let mut total_resp_bytes = 0usize;
    let mut saw_final = false;
    for summary in &page.items {
        let rec = transcript_store
            .get(&summary.id)
            .await
            .unwrap()
            .expect("segment record");
        assert!(
            !rec.raw_request_headers
                .contains_key("x-gateway-transcript-request-truncated"),
            "long realtime session must segment instead of truncating request"
        );
        assert!(
            !rec.raw_response_headers
                .contains_key("x-gateway-transcript-response-truncated"),
            "long realtime session must segment instead of truncating response"
        );
        assert!(
            !rec.raw_request_headers
                .contains_key("x-gateway-transcript-segment-gap"),
            "no gap expected under healthy budget"
        );
        if rec
            .raw_request_headers
            .get("x-gateway-realtime-segment-final")
            .and_then(|v| v.first())
            .map(String::as_str)
            == Some("true")
        {
            saw_final = true;
        }
        if let Some((b, _)) = transcript_store
            .get_raw_payload(&rec.id, RawPayloadDirection::Request)
            .await
            .unwrap()
        {
            total_req_bytes += b.len();
        }
        if let Some((b, _)) = transcript_store
            .get_raw_payload(&rec.id, RawPayloadDirection::Response)
            .await
            .unwrap()
        {
            total_resp_bytes += b.len();
        }
    }
    assert!(saw_final, "expected final realtime segment marker");
    assert!(
        total_req_bytes > 16 * 1024 * 1024,
        "expected >16 MiB total request bytes captured across segments, got {total_req_bytes}"
    );
    assert!(
        total_resp_bytes > 16 * 1024 * 1024,
        "expected >16 MiB total response bytes captured across segments, got {total_resp_bytes}"
    );

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
}

#[tokio::test]
async fn live_websocket_realtime_recovers_after_temporary_live_budget_pressure() {
    use gateway_transcripts::{
        InMemoryTranscriptStore, RawPayloadDirection, TranscriptFilter, TranscriptRecorder,
        TranscriptRecorderConfig, TranscriptStore,
    };
    use std::sync::Arc;

    let upstream = MockWsUpstream::start_echo().await;
    let cfg = gateway_config(upstream.upstream_config("openai-voice", ProviderKind::LocalLlm));
    let transcript_store = Arc::new(InMemoryTranscriptStore::new());
    let recorder = TranscriptRecorder::new(
        transcript_store.clone(),
        TranscriptRecorderConfig {
            max_live_bytes: 128 * 1024,
            max_live_bytes_per_app: 128 * 1024,
            ..TranscriptRecorderConfig::default()
        },
    );
    let state =
        AppState::new(cfg).with_transcript_stores(recorder.clone(), transcript_store.clone());
    setup_app(&state, "rt-recover-app", APP_TOKEN, Vec::new(), None).await;
    let (addr, shutdown_tx, server_task) = spawn_gateway(state.clone()).await;

    let mut ws = connect_realtime(addr, APP_TOKEN, MODEL, Some("sess-rt-rec")).await;
    let _created = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // 1. Send initial frame under normal budget.
    ws.send(ClientMessage::Text(
        json!({
            "type": "conversation.item.create",
            "item": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "before-pressure"}]}
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let reply1 = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(reply1.is_text());

    // 2. Exhaust almost all global live budget from another app so a 16 KiB frame cannot fit
    // even after flushing the current segment.
    assert!(recorder.try_reserve_live_bytes_for_app("other-app", 120 * 1024));
    let pressure_msg = json!({
        "type": "input_audio_buffer.append",
        "audio": "p".repeat(16 * 1024),
    });
    ws.send(ClientMessage::Text(pressure_msg.to_string().into()))
        .await
        .unwrap();
    let reply2 = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(reply2.is_text());

    // 3. Release external pressure and send a follow-up frame; capture must resume cleanly.
    recorder.release_live_bytes_for_app("other-app", 120 * 1024);
    ws.send(ClientMessage::Text(
        json!({
            "type": "conversation.item.create",
            "item": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "after-pressure-recovered"}]}
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let reply3 = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(reply3.is_text());

    ws.close(None).await.unwrap();
    let _rows = wait_for_settled_rows(&state, 1).await;
    recorder.drain(Duration::from_secs(5)).await;

    let page = transcript_store
        .list(&TranscriptFilter {
            limit: 50,
            ..TranscriptFilter::default()
        })
        .await
        .unwrap();
    assert!(
        page.items.len() >= 2,
        "expected pressure flush to emit >= 2 segments, got {}",
        page.items.len()
    );

    let mut saw_before = false;
    let mut saw_after_recovered = false;
    let mut saw_gap_header = false;
    for summary in &page.items {
        let rec = transcript_store
            .get(&summary.id)
            .await
            .unwrap()
            .expect("segment record");
        assert!(
            !rec.raw_request_headers
                .contains_key("x-gateway-transcript-request-truncated"),
            "realtime must not permanently latch request truncation on transient budget pressure"
        );
        assert!(
            !rec.raw_response_headers
                .contains_key("x-gateway-transcript-response-truncated"),
            "realtime must not permanently latch response truncation on transient budget pressure"
        );
        if rec
            .raw_request_headers
            .get("x-gateway-transcript-segment-gap")
            .and_then(|v| v.first())
            .map(String::as_str)
            == Some("true")
        {
            saw_gap_header = true;
        }
        if let Some((b, _)) = transcript_store
            .get_raw_payload(&rec.id, RawPayloadDirection::Request)
            .await
            .unwrap()
        {
            let text = String::from_utf8_lossy(&b);
            if text.contains("before-pressure") {
                saw_before = true;
            }
            if text.contains("after-pressure-recovered") {
                saw_after_recovered = true;
            }
        }
    }
    assert!(saw_before, "initial frame before pressure must be captured");
    assert!(
        saw_after_recovered,
        "frame after pressure subsided must be captured (no latched truncation)"
    );
    assert!(
        saw_gap_header,
        "segment following dropped pressure frame must carry x-gateway-transcript-segment-gap: true"
    );

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
}
