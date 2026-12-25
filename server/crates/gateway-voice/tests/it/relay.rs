//! Live sessions.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{self, WebSocket};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use gateway_core::ProviderKind;
use gateway_voice::{VoiceBill, VoiceLimits, VoiceModality, VoiceRefusal, VoiceUsage};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

use crate::support::{
    cap_reached, closed, gateway_with, send, soon, Budget, Client, Gateway, Mock, KEY, LIMITS,
};

pub const REALTIME: &str = "/v1/realtime?model=gpt-realtime-2.1";
pub const GEMINI: &str =
    "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
pub const DEEPGRAM: &str = "/v1/listen?model=nova-3&encoding=linear16&sample_rate=16000";
pub const ELEVENLABS: &str =
    "/v1/text-to-speech/voice_1/stream-input?model_id=eleven_flash_v2_5&output_format=pcm_24000";

/// A running session, with both of its ends.
pub struct Live {
    pub mock: Mock,
    pub budget: Arc<Budget>,
    pub gateway: Gateway,
    pub client: Client,
    pub upstream: WebSocket,
}

impl Live {
    pub async fn openai(budget: Arc<Budget>) -> Self {
        Self::open(ProviderKind::OpenAi, REALTIME, budget, LIMITS).await
    }

    pub async fn open(
        provider: ProviderKind,
        target: &str,
        budget: Arc<Budget>,
        limits: VoiceLimits,
    ) -> Self {
        let mock = Mock::sockets().await;
        let gateway = gateway_with(&[mock.upstream(provider)], &budget, limits, "*").await;
        let headers = [("traceparent", "00-1-2-01"), ("cookie", "session=private")];
        let client = gateway.connect_with(target, &headers).await.unwrap();
        let upstream = mock.accept().await;
        Self {
            mock,
            budget,
            gateway,
            client,
            upstream,
        }
    }

    /// Sends a message of the client. The upstream must get the same.
    async fn up(&mut self, message: Value) {
        send(&mut self.client, message.clone()).await;
        assert_eq!(received(&mut self.upstream).await, message);
    }

    /// Sends a message of the upstream. The client must get the same.
    async fn down(&mut self, message: Value) {
        answer(&mut self.upstream, &message).await;
        let received = soon(self.client.next()).await.unwrap().unwrap();
        assert_eq!(received, Message::text(message.to_string()));
    }
}

pub async fn answer(upstream: &mut WebSocket, message: &Value) {
    let message = ws::Message::text(message.to_string());
    upstream.send(message).await.unwrap();
}

/// The next message that the upstream gets.
async fn received(upstream: &mut WebSocket) -> Value {
    match soon(upstream.recv()).await {
        Some(Ok(ws::Message::Text(text))) => serde_json::from_str(&text).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// Checks that the upstream gets no other message, and a close frame without a reason.
pub async fn upstream_closes(upstream: &mut WebSocket) {
    match soon(upstream.recv()).await {
        Some(Ok(ws::Message::Close(Some(frame)))) => {
            assert_eq!((frame.code, frame.reason.as_str()), (1000, ""));
        }
        other => panic!("{other:?}"),
    }
}

/// Raw audio at 24 kHz in base64.
fn audio(seconds: usize) -> String {
    STANDARD.encode(vec![0; seconds * 48_000])
}

fn append(seconds: usize) -> Value {
    json!({ "type": "input_audio_buffer.append", "audio": audio(seconds) })
}

fn speak(seconds: usize) -> Value {
    json!({ "type": "response.output_audio.delta", "delta": audio(seconds) })
}

#[tokio::test]
async fn openai_realtime_relays_both_ways_and_bills_both_models() {
    let mut live = Live::openai(Budget::unlimited()).await;
    let request = live.mock.request();
    assert_eq!(request.target, REALTIME);
    assert_eq!(request.header("authorization"), format!("Bearer {KEY}"));
    assert_eq!(request.header("traceparent"), "00-1-2-01");
    assert_eq!(request.header("cookie"), "");

    let transcription = json!({ "input": { "transcription": { "model": "whisper-1" } } });
    let session = json!({ "type": "realtime", "audio": transcription });
    let update = json!({ "type": "session.update", "session": session });
    live.up(update.clone()).await;
    live.up(append(1)).await;
    live.down(json!({ "type": "response.created" })).await;
    live.down(speak(2)).await;
    live.down(json!({
        "type": "response.done",
        "response": { "usage": {
            "input_tokens": 15, "output_tokens": 45,
            "input_token_details": { "audio_tokens": 10 },
            "output_token_details": { "audio_tokens": 40 },
        }},
    }))
    .await;
    live.down(json!({
        "type": "conversation.item.input_audio_transcription.completed",
        "transcript": "hello",
        "usage": { "type": "duration", "seconds": 1 },
    }))
    .await;
    live.client.close(None).await.unwrap();
    upstream_closes(&mut live.upstream).await;

    let opened = live.budget.opened();
    let models: Vec<_> = opened
        .iter()
        .map(|opened| (opened.model.as_str(), opened.modality))
        .collect();
    let expected = [
        ("gpt-realtime-2.1", VoiceModality::Realtime),
        ("whisper-1", VoiceModality::Transcription),
    ];
    assert_eq!(models, expected);

    let settled = live.budget.settled(2).await;
    let usage = |at: usize| match settled[at].1.bill {
        VoiceBill::Usage(usage) => usage,
        other => panic!("{other:?}"),
    };
    let main = usage(0);
    assert_eq!((main.input_tokens, main.audio_input_tokens), (5, 10));
    assert_eq!((main.output_tokens, main.audio_output_tokens), (5, 40));
    let sent = update.to_string().len() + append(1).to_string().len();
    assert_eq!(main.input_bytes, sent as u64);
    assert_eq!(usage(1).audio_input_ms, 1_000);
    assert_eq!(settled[0].1.failed, Some(false));
    assert_eq!(settled[0].1.status_code, Some(101));
}

#[tokio::test]
async fn gemini_live_takes_the_model_from_the_first_message() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::Gemini)];
    let gateway = gateway_with(&upstreams, &budget, LIMITS, "gemini-*").await;
    // The Google SDKs send their key in the query.
    let mut client = gateway.connect(&format!("{GEMINI}?key=agw_app")).await;
    let setup = json!({ "setup": { "model": "models/gemini-live" } });
    send(&mut client, setup.clone()).await;
    let mut upstream = mock.accept().await;
    assert_eq!(received(&mut upstream).await, setup);
    let request = mock.request();
    assert_eq!(request.target, GEMINI);
    assert_eq!(request.header("x-goog-api-key"), KEY);
    assert_eq!(budget.opened()[0].model, "gemini-live");

    let blob = json!({ "mimeType": "audio/pcm;rate=24000", "data": audio(1) });
    let input = json!({ "realtimeInput": { "audio": blob } });
    send(&mut client, input.clone()).await;
    assert_eq!(received(&mut upstream).await, input);
    // Gemini sends its JSON in binary frames.
    let done = json!({
        "serverContent": { "turnComplete": true },
        "usageMetadata": { "promptTokenCount": 25, "responseTokenCount": 50 },
    });
    let frame = ws::Message::binary(done.to_string());
    upstream.send(frame).await.unwrap();
    let received = soon(client.next()).await.unwrap().unwrap();
    assert_eq!(received, Message::binary(done.to_string()));
    client.close(None).await.unwrap();
    let usage = budget.usage().await;
    assert_eq!(usage.audio_input_tokens, 25);
    assert_eq!(usage.audio_output_tokens, 50);
}

#[tokio::test]
async fn deepgram_bills_the_length_of_the_provider() {
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::Deepgram, DEEPGRAM, budget, LIMITS).await;
    let request = live.mock.request();
    assert_eq!(request.target, DEEPGRAM);
    assert_eq!(request.header("authorization"), format!("Token {KEY}"));

    let audio = vec![1; 32_000];
    let frame = Message::binary(audio.clone());
    live.client.send(frame).await.unwrap();
    match soon(live.upstream.recv()).await {
        Some(Ok(ws::Message::Binary(received))) => assert_eq!(received, audio),
        other => panic!("{other:?}"),
    }
    live.up(json!({ "type": "Finalize" })).await;
    live.down(json!({ "type": "Results", "start": 0.0, "duration": 1.0 }))
        .await;
    live.down(json!({ "type": "Metadata", "duration": 1.25 }))
        .await;
    let frame = ws::CloseFrame {
        code: 1000,
        reason: "done".into(),
    };
    let frame = ws::Message::Close(Some(frame));
    live.upstream.send(frame).await.unwrap();
    let (messages, code, reason) = closed(&mut live.client).await;
    assert!(messages.is_empty());
    // The reason of a self-hosted upstream is in the log only.
    assert_eq!((code, reason.as_str()), (1000, ""));
    assert_eq!(live.budget.usage().await.audio_input_ms, 1_250);
}

#[tokio::test]
async fn elevenlabs_bills_characters() {
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::ElevenLabs, ELEVENLABS, budget, LIMITS).await;
    let request = live.mock.request();
    assert_eq!(request.target, ELEVENLABS);
    assert_eq!(request.header("xi-api-key"), KEY);
    live.up(json!({ "text": " " })).await;
    live.up(json!({ "text": "Grüße! ", "flush": true })).await;
    live.down(json!({ "audio": audio(1) })).await;
    live.client.close(None).await.unwrap();
    let usage = live.budget.usage().await;
    assert_eq!((usage.tts_characters, usage.audio_output_ms), (8, 1_000));
}

#[tokio::test]
async fn the_frame_over_the_cap_never_leaves_the_gateway() {
    // One second of input is ten tokens.
    let budget = Budget::capped(|usage| usage.audio_input_tokens > 35);
    let mut live = Live::openai(budget).await;
    live.up(append(1)).await;
    live.up(append(1)).await;
    live.up(append(1)).await;
    send(&mut live.client, append(1)).await;
    let (messages, code, reason) = closed(&mut live.client).await;
    assert!(messages.is_empty());
    assert_eq!((code, reason.as_str()), (1008, "daily_cap_reached"));
    upstream_closes(&mut live.upstream).await;
    assert_eq!(live.budget.usage().await.audio_input_tokens, 30);
}

#[tokio::test]
async fn an_answer_over_the_cap_stops_the_session() {
    // One second of output is twenty tokens.
    let budget = Budget::capped(|usage| usage.audio_output_tokens > 45);
    let mut live = Live::openai(budget).await;
    live.down(speak(1)).await;
    live.down(speak(1)).await;
    answer(&mut live.upstream, &speak(1)).await;
    let (messages, code, reason) = closed(&mut live.client).await;
    assert!(messages.is_empty());
    assert_eq!((code, reason.as_str()), (1008, "daily_cap_reached"));
    upstream_closes(&mut live.upstream).await;
    // The provider made the third second too, so it is on the bill.
    assert_eq!(live.budget.usage().await.audio_output_tokens, 60);
}

#[tokio::test]
async fn a_quiet_session_stops_when_the_breaker_trips() {
    let mut live = Live::openai(Budget::unlimited()).await;
    live.budget.stop(VoiceRefusal::Refused {
        code: "runaway_breaker",
        message: "the app started 900 sessions in one minute".to_string(),
        retry_after_secs: None,
    });
    let (_, code, reason) = closed(&mut live.client).await;
    // The numbers of the guard are not for the client.
    assert_eq!((code, reason.as_str()), (1008, "runaway_breaker"));
    upstream_closes(&mut live.upstream).await;
}

#[tokio::test]
async fn a_quiet_session_stops_when_another_process_uses_the_budget() {
    for (refusal, expected) in [
        (cap_reached(), (1008, "daily_cap_reached")),
        (VoiceRefusal::Unavailable, (1013, "budget_unavailable")),
    ] {
        let ended = Arc::new(AtomicBool::new(false));
        let ends = Arc::clone(&ended);
        let budget = Budget::new(move |_| ends.load(Ordering::SeqCst).then(|| refusal.clone()));
        let mut live = Live::openai(budget).await;
        live.up(append(1)).await;
        ended.store(true, Ordering::SeqCst);
        let (_, code, reason) = closed(&mut live.client).await;
        assert_eq!((code, reason.as_str()), expected);
        assert_eq!(live.budget.usage().await.audio_input_tokens, 10);
    }
}

#[tokio::test]
async fn the_budget_reserves_ahead() {
    let mut live = Live::openai(Budget::unlimited()).await;
    // A session starts only with budget for one token and one second more.
    assert_eq!(live.budget.opened()[0].estimate.audio_input_tokens, 26);
    live.up(append(2)).await;
    assert!(live.budget.covered().is_empty());
    for _ in 0..10 {
        live.up(append(1)).await;
    }
    let covered: Vec<_> = live
        .budget
        .covered()
        .iter()
        .map(|usage| usage.audio_input_tokens)
        .collect();
    // Each step reserves 25 tokens more than the session needs, so most frames fit without a call.
    assert_eq!(covered, [55, 85, 115, 145]);
}

#[tokio::test]
async fn a_session_without_a_budget_never_reaches_the_upstream() {
    let mock = Mock::sockets().await;
    let budget = Budget::new(|_| Some(cap_reached()));
    let upstreams = [ProviderKind::OpenAi, ProviderKind::Gemini].map(|kind| mock.upstream(kind));
    let gateway = gateway_with(&upstreams, &budget, LIMITS, "*").await;
    let refused = gateway.connect_with(REALTIME, &[]).await.unwrap_err();
    assert_eq!(refused, (429, "daily_cap_reached".to_string()));

    let mut client = gateway.connect(GEMINI).await;
    send(&mut client, json!({ "setup": { "model": "models/m" } })).await;
    let (_, code, reason) = closed(&mut client).await;
    assert_eq!((code, reason.as_str()), (1008, "daily_cap_reached"));
    assert!(mock.seen().is_empty());
}

#[tokio::test]
async fn an_upstream_that_refuses_gives_an_http_error() {
    let mock = Mock::http(|_| (StatusCode::UNAUTHORIZED, "no").into_response()).await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, LIMITS, "*").await;
    let refused = gateway.connect_with(REALTIME, &[]).await.unwrap_err();
    assert_eq!(refused, (502, "upstream_auth_failed".to_string()));
    assert_eq!(budget.settled(1).await[0].1.bill, VoiceBill::Nothing);
}

#[tokio::test]
async fn an_idle_session_closes() {
    let limits = VoiceLimits {
        idle_timeout_secs: 1,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::OpenAi, REALTIME, budget, limits).await;
    // A ping does not keep a session open.
    let ping = Message::Ping(Default::default());
    live.client.send(ping).await.unwrap();
    let (messages, code, reason) = closed(&mut live.client).await;
    assert!(messages.iter().all(Message::is_pong), "{messages:?}");
    assert_eq!((code, reason.as_str()), (1001, "idle_timeout"));
    upstream_closes(&mut live.upstream).await;
    assert_eq!(live.budget.usage().await, VoiceUsage::default());
}

#[tokio::test]
async fn frames_have_a_limit_in_both_directions() {
    let limits = VoiceLimits {
        max_frame_bytes: 1_000,
        max_message_bytes: 1_000,
        ..LIMITS
    };
    let open = || Live::open(ProviderKind::OpenAi, REALTIME, Budget::unlimited(), limits);
    let mut live = open().await;
    let large = "a".repeat(1_001);
    let frame = Message::text(large.clone());
    live.client.send(frame).await.unwrap();
    let (_, code, reason) = closed(&mut live.client).await;
    assert_eq!((code, reason.as_str()), (1009, "request_too_large"));
    upstream_closes(&mut live.upstream).await;

    let mut live = open().await;
    let frame = ws::Message::text(large);
    live.upstream.send(frame).await.unwrap();
    let (messages, code, reason) = closed(&mut live.client).await;
    assert!(messages.is_empty());
    assert_eq!((code, reason.as_str()), (1011, "upstream_error"));
}

#[tokio::test]
async fn messages_that_the_gateway_cannot_bill_are_refused() {
    let unknown = json!({ "type": "response.create.v2" }).to_string();
    let other_model = json!({ "type": "session.update", "session": { "model": "x" } });
    for (message, reason) in [
        (Message::text(unknown), "the event type is unknown"),
        (
            Message::text(other_model.to_string()),
            "a session cannot change its model",
        ),
        (
            Message::text("{"),
            "a message must be JSON without duplicate names",
        ),
        (
            Message::binary(vec![0; 9]),
            "a message must be a text frame",
        ),
    ] {
        let mut live = Live::openai(Budget::unlimited()).await;
        live.client.send(message).await.unwrap();
        let (_, code, actual) = closed(&mut live.client).await;
        assert_eq!(code, 1008);
        assert_eq!(actual, format!("invalid_request: {reason}"));
        upstream_closes(&mut live.upstream).await;
        let (_, report) = live.budget.settled(1).await.remove(0);
        assert_eq!(report.bill, VoiceBill::Usage(VoiceUsage::default()));
        assert_eq!(report.failed, Some(true));
    }
}

#[tokio::test]
async fn the_upstream_gets_the_text_of_the_client() {
    let mut live = Live::openai(Budget::unlimited()).await;
    // The names are not in alphabetical order, and there is white space.
    let text = r#"{ "type": "response.create", "response": { "b": 1.0, "a": 2 } }"#;
    live.client.send(Message::text(text)).await.unwrap();
    match soon(live.upstream.recv()).await {
        Some(Ok(ws::Message::Text(received))) => assert_eq!(received, text),
        other => panic!("{other:?}"),
    }
    // The gateway and the provider could read this in two ways.
    let twice = r#"{"type":"unknown.event","type":"input_audio_buffer.clear"}"#;
    live.client.send(Message::text(twice)).await.unwrap();
    assert_eq!(closed(&mut live.client).await.1, 1008);
    upstream_closes(&mut live.upstream).await;
}

#[tokio::test]
async fn a_client_that_leaves_during_the_handshake_settles() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, LIMITS, "*").await;
    let mut stream = TcpStream::connect(&gateway.address).await.unwrap();
    let request = format!(
        "GET {REALTIME} HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
         sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    drop(stream);
    let (_, report) = budget.settled(1).await.remove(0);
    assert!(
        matches!(
            report.bill,
            VoiceBill::Nothing
                | VoiceBill::Usage(VoiceUsage {
                    audio_input_tokens: 0,
                    ..
                })
        ),
        "{report:?}"
    );
    assert_eq!(budget.dropped(), 0);
}

#[tokio::test]
async fn a_budget_guard_that_hangs_cannot_keep_a_session() {
    let limits = VoiceLimits {
        connect_timeout_secs: 1,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::OpenAi, REALTIME, budget, limits).await;
    live.budget.hang();
    let refused = live.gateway.connect_with(REALTIME, &[]).await.unwrap_err();
    assert_eq!(refused, (503, "budget_unavailable".to_string()));
    let (_, code, reason) = closed(&mut live.client).await;
    assert_eq!((code, reason.as_str()), (1013, "budget_unavailable"));
    upstream_closes(&mut live.upstream).await;
    live.budget.settled(1).await;
}

#[tokio::test]
async fn the_time_limit_of_http_answers_does_not_cut_a_quiet_session() {
    let limits = VoiceLimits {
        response_timeout_secs: 1,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::OpenAi, REALTIME, budget, limits).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    live.up(append(1)).await;
    live.down(speak(1)).await;
}

#[tokio::test]
async fn a_transcription_model_needs_a_route_too() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, LIMITS, "gpt-realtime-2.1").await;
    let mut client = gateway.connect(REALTIME).await;
    let audio = json!({ "input": { "transcription": { "model": "whisper-1" } } });
    let update = json!({ "type": "session.update", "session": { "audio": audio } });
    send(&mut client, update).await;
    let (_, code, reason) = closed(&mut client).await;
    assert_eq!((code, reason.as_str()), (1008, "model_not_found"));
    upstream_closes(&mut mock.accept().await).await;
}

#[tokio::test]
async fn a_client_that_vanishes_still_pays() {
    let mut live = Live::openai(Budget::unlimited()).await;
    live.up(append(1)).await;
    drop(live.client);
    upstream_closes(&mut live.upstream).await;
    assert_eq!(live.budget.usage().await.audio_input_tokens, 10);
    assert_eq!(live.budget.dropped(), 0);
}

#[tokio::test]
async fn an_upstream_that_vanishes_is_an_error() {
    let mut live = Live::openai(Budget::unlimited()).await;
    live.up(append(1)).await;
    drop(live.upstream);
    let (_, code, reason) = closed(&mut live.client).await;
    assert_eq!((code, reason.as_str()), (1011, "upstream_error"));
    let (_, report) = live.budget.settled(1).await.remove(0);
    // The client did nothing wrong.
    assert_eq!(report.failed, None);
}

#[tokio::test]
async fn sessions_end_when_the_process_stops() {
    let mut live = Live::openai(Budget::unlimited()).await;
    live.gateway.drain.begin_readiness_drain();
    let refused = live.gateway.connect_with(REALTIME, &[]).await.unwrap_err();
    assert_eq!(refused, (503, "draining".to_string()));
    // The session continues until the process waits for it.
    live.up(append(1)).await;
    assert_eq!(live.gateway.drain.inflight_count(), 1);
    live.gateway.drain.begin_inflight_drain();
    let (_, code, reason) = closed(&mut live.client).await;
    assert_eq!((code, reason.as_str()), (1012, "draining"));
    upstream_closes(&mut live.upstream).await;
    drop((live.client, live.upstream));
    let drain = &live.gateway.drain;
    assert!(drain.wait_for_inflight(Duration::from_secs(5)).await);
    assert_eq!(live.budget.usage().await.audio_input_tokens, 10);
}

#[tokio::test]
async fn the_number_of_sessions_is_limited() {
    let limits = VoiceLimits {
        max_concurrent_per_app: 1,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let live = Live::open(ProviderKind::OpenAi, REALTIME, budget, limits).await;
    let refused = live.gateway.connect_with(REALTIME, &[]).await.unwrap_err();
    assert_eq!(refused, (429, "too_many_sessions".to_string()));
    let other = [("x-test-app", "other")];
    assert!(live.gateway.connect_with(REALTIME, &other).await.is_ok());
    drop((live.client, live.upstream));
    soon(async {
        while live.gateway.connect_with(REALTIME, &[]).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}
