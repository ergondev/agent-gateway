//! Credentials, blocked addresses and leaks.

use std::time::Duration;

use axum::extract::ws::{self};
use futures_util::StreamExt;
use gateway_core::{CredentialKind, ProviderKind};
use gateway_voice::VoiceBill;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

use crate::relay::{answer, upstream_closes, Live, DEEPGRAM, ELEVENLABS, GEMINI, REALTIME};
use crate::support::{closed, gateway, logs, send, soon, upstream, Budget, Gateway, Mock, KEY};

const TOKENS: [&str; 3] = [
    "aisg_abcdefghijklmnop",
    "sk-ant-oat01-abcdefghijklmnop",
    "ya29.a0AfB_byC1234567890",
];
const POSTS: [&str; 3] = [
    "/v1/audio/speech",
    "/v1/audio/transcriptions",
    "/v1/voice/design",
];
const SESSIONS: [&str; 4] = [REALTIME, GEMINI, DEEPGRAM, ELEVENLABS];

/// A gateway where one mock is the upstream of every provider.
async fn every_provider(mock: &Mock, budget: &std::sync::Arc<Budget>) -> Gateway {
    let upstreams = [
        ProviderKind::OpenAi,
        ProviderKind::Gemini,
        ProviderKind::Deepgram,
        ProviderKind::ElevenLabs,
    ]
    .map(|provider| mock.upstream(provider));
    gateway(&upstreams, budget).await
}

async fn post(gateway: &Gateway, path: &str, header: (&str, &str)) -> (u16, Value) {
    let request = gateway.post(path).header(header.0, header.1);
    let response = request.send().await.unwrap();
    (response.status().as_u16(), response.json().await.unwrap())
}

fn with_query(target: &str, pair: &str) -> String {
    let separator = if target.contains('?') { '&' } else { '?' };
    format!("{target}{separator}{pair}")
}

fn refusals(gateway: &Gateway, reason: &str) -> u64 {
    let metrics = gateway.metrics.render_prometheus(&gateway.drain);
    let name = format!(
        "agent_gateway_guard_rejections_total{{track=\"direct_http\",reason=\"{reason}\"}} "
    );
    let count = metrics.lines().find_map(|line| line.strip_prefix(&name));
    count.map_or(0, |count| count.parse().unwrap())
}

#[tokio::test]
async fn oauth_tokens_in_a_request_never_reach_an_upstream() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let gateway = every_provider(&mock, &budget).await;
    let mut count = 0;
    for token in TOKENS {
        let bearer = format!("Bearer {token}");
        let protocols = format!("realtime, openai-insecure-api-key.{token}");
        let headers = [
            ("authorization", bearer.as_str()),
            ("x-api-key", token),
            ("xi-api-key", token),
            ("x-goog-api-key", token),
            ("sec-websocket-protocol", protocols.as_str()),
        ];
        let query = format!("key={token}");
        for path in POSTS {
            for header in headers {
                let (status, body) = post(&gateway, path, header).await;
                assert_eq!(
                    (status, &body["error"]),
                    (403, &json!("oauth_on_direct_http"))
                );
                assert!(!body.to_string().contains(token), "{body}");
                count += 1;
            }
            let header = ("x-test-app", "app");
            let (status, _) = post(&gateway, &with_query(path, &query), header).await;
            assert_eq!(status, 403, "{path}");
            count += 1;
        }
        let refused = (403, "oauth_on_direct_http".to_string());
        for target in SESSIONS {
            for header in headers {
                let result = gateway.connect_with(target, &[header]).await;
                assert_eq!(result.unwrap_err(), refused, "{target} {}", header.0);
                count += 1;
            }
            let result = gateway.connect_with(&with_query(target, &query), &[]).await;
            assert_eq!(result.unwrap_err(), refused, "{target}");
            count += 1;
        }
    }
    assert!(mock.seen().is_empty());
    assert!(budget.opened().is_empty());
    assert_eq!(refusals(&gateway, "oauth_on_direct_http"), count);
}

#[tokio::test]
async fn oauth_tokens_in_the_first_message_never_reach_an_upstream() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let gateway = every_provider(&mock, &budget).await;
    for token in TOKENS {
        let secret = json!({ "client_secret": { "value": token } });
        let bearer = format!("Bearer {token}");
        for (target, message) in [
            (
                REALTIME,
                json!({ "type": "session.update", "session": secret }),
            ),
            (
                GEMINI,
                json!({ "setup": { "model": "m", "accessToken": token } }),
            ),
            (DEEPGRAM, json!({ "type": "KeepAlive", "token": token })),
            (ELEVENLABS, json!({ "text": " ", "authorization": bearer })),
        ] {
            let mut client = gateway.connect(target).await;
            send(&mut client, message).await;
            let (_, code, reason) = closed(&mut client).await;
            let expected = (1008, "oauth_on_direct_http");
            assert_eq!((code, reason.as_str()), expected, "{target}");
            // Gemini needs the first message to connect, so that upstream got no connection.
            if target != GEMINI {
                upstream_closes(&mut mock.accept().await).await;
            }
        }
    }
    let seen = mock.seen();
    assert_eq!(seen.len(), TOKENS.len() * 3);
    for token in TOKENS {
        assert!(!format!("{seen:?}").contains(token));
    }
    assert_eq!(refusals(&gateway, "oauth_on_direct_http"), 12);
}

#[tokio::test]
async fn other_credentials_in_a_session_are_refused() {
    let budget = Budget::unlimited();
    let limits = crate::support::LIMITS;
    let mut live = Live::open(ProviderKind::ElevenLabs, ELEVENLABS, budget, limits).await;
    send(&mut live.client, json!({ "text": "hello " })).await;
    let message = json!({ "text": "a", "xi_api_key": "sk_key_of_another_account" });
    send(&mut live.client, message).await;
    let (_, code, reason) = closed(&mut live.client).await;
    assert_eq!(code, 1008);
    assert!(reason.contains("must not have a credential"), "{reason}");
    match soon(live.upstream.recv()).await {
        Some(Ok(ws::Message::Text(text))) => assert_eq!(text, r#"{"text":"hello "}"#),
        other => panic!("{other:?}"),
    }
    upstream_closes(&mut live.upstream).await;
}

#[tokio::test]
async fn requests_without_an_app_are_refused() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let gateway = every_provider(&mock, &budget).await;
    let nobody = ("x-test-app", "nobody");
    for path in POSTS {
        assert_eq!(post(&gateway, path, nobody).await.0, 401, "{path}");
    }
    for target in SESSIONS {
        let refused = gateway.connect_with(target, &[nobody]).await.unwrap_err();
        assert_eq!(refused, (401, "unauthorized".to_string()), "{target}");
    }
    assert!(mock.seen().is_empty());
}

#[tokio::test]
async fn unsafe_query_parameters_are_refused() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let gateway = every_provider(&mock, &budget).await;
    for (target, pair) in [
        // Deepgram would send the transcript to this address.
        (DEEPGRAM, "callback=https%3A%2F%2Fexample.com"),
        (DEEPGRAM, "diarize=true"),
        (DEEPGRAM, "model=nova-2"),
        (ELEVENLABS, "authorization=abc"),
        (ELEVENLABS, "single_use_token=abc"),
        (REALTIME, "call_id=abc"),
        (GEMINI, "alt=sse"),
    ] {
        let target = with_query(target, pair);
        let refused = gateway.connect_with(&target, &[]).await.unwrap_err();
        assert_eq!(refused, (400, "invalid_request".to_string()), "{target}");
    }
    assert!(mock.seen().is_empty());
}

#[tokio::test]
async fn a_name_in_the_private_network_is_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("https://localhost:{port}");
    let mut openai = upstream(ProviderKind::OpenAi, &base_url);
    openai.credential_kind = CredentialKind::ApiKey;
    let budget = Budget::unlimited();
    let gateway = gateway(&[openai], &budget).await;

    let speech = json!({ "model": "tts-1", "input": "a", "voice": "alloy" });
    let request = gateway.post("/v1/audio/speech").json(&speech);
    let response = request.send().await.unwrap();
    assert_eq!(response.status().as_u16(), 403);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "ssrf_blocked");
    // The client must not learn about the network.
    for text in ["localhost", "127.0.0.1", "::1"] {
        assert!(!body.to_string().contains(text), "{body}");
    }
    let refused = gateway.connect_with(REALTIME, &[]).await.unwrap_err();
    assert_eq!(refused, (403, "ssrf_blocked".to_string()));

    let connection = tokio::time::timeout(Duration::from_millis(100), listener.accept());
    assert!(connection.await.is_err(), "the gateway opened a connection");
    for (_, report) in budget.settled(2).await {
        assert_eq!(report.bill, VoiceBill::Nothing);
    }
    assert_eq!(refusals(&gateway, "ssrf_blocked"), 2);
}

#[tokio::test]
async fn the_key_of_the_gateway_never_reaches_a_client_or_a_log() {
    let mut live = Live::openai(Budget::unlimited()).await;
    let message = |key: &str| json!({ "type": "notice", "message": format!("bad key {key}") });
    let clean = message("[REDACTED]").to_string();
    answer(&mut live.upstream, &message(KEY)).await;
    let received = soon(live.client.next()).await.unwrap().unwrap();
    assert_eq!(received, Message::text(clean.clone()));
    let frame = ws::Message::binary(message(KEY).to_string());
    live.upstream.send(frame).await.unwrap();
    let received = soon(live.client.next()).await.unwrap().unwrap();
    assert_eq!(received, Message::binary(clean));

    // Content of the client goes to the upstream, and not to a log.
    let text = json!({ "type": "input_text", "text": "a private sentence" });
    let item = json!({ "type": "message", "role": "user", "content": [text] });
    let create = json!({ "type": "conversation.item.create", "item": item });
    send(&mut live.client, create).await;
    assert!(soon(live.upstream.recv()).await.unwrap().is_ok());

    let frame = ws::CloseFrame {
        code: 4001,
        reason: format!("key {KEY} and {} expired", TOKENS[1]).into(),
    };
    let frame = ws::Message::Close(Some(frame));
    live.upstream.send(frame).await.unwrap();
    let (_, code, reason) = closed(&mut live.client).await;
    assert_eq!(code, 4001);
    assert_eq!(reason, "");
    live.budget.settled(1).await;

    // The mock is a self-hosted upstream, so its reason is in the log only.
    let logs = logs();
    let reason = "key [REDACTED] and [REDACTED] expired";
    assert!(logs.contains(reason), "{logs}");
    assert!(logs.contains("a live voice session ended"), "{logs}");
    for secret in [KEY, "a private sentence"].into_iter().chain(TOKENS) {
        assert!(!logs.contains(secret), "{logs}");
    }
}
