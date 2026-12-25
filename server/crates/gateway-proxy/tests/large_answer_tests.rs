//! Answers that are larger than the part that the gateway holds, and answers that arrive slowly.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::Router;
use bytes::Bytes;
use futures_util::{stream, StreamExt};
use gateway_core::{CredentialKind, GatewayConfig, ProviderKind, Track, UpstreamConfig};
use gateway_proxy::{DirectHttpProxy, ProxyRequest, ProxyResponse, ProxyResponseBody};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Notify;

const CHAT: &str = "/v1/chat/completions";
const RESPONSES: &str = "/v1/responses";
const GEMINI_STREAM: &str = "/v1beta/models/gemini-x:streamGenerateContent";
const JSON: &str = "application/json";
const EVENTS: &str = "text/event-stream";
const KEY: &str = "opaque-gateway-key-1234567890";
/// The gateway holds an answer up to this size.
const HELD: usize = 256 * 1024;

/// A gateway with one upstream that gives the same answer to each request.
async fn gateway(
    provider: ProviderKind,
    headers: &[(&str, &str)],
    content_type: &'static str,
    answer: impl Fn() -> Body + Clone + Send + Sync + 'static,
) -> DirectHttpProxy {
    let app = Router::new().fallback(move || {
        let answer = answer();
        async move { ([(CONTENT_TYPE, content_type)], answer).into_response() }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let upstream = UpstreamConfig {
        name: "u".to_string(),
        provider,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::ApiKey,
        auth_mode: None,
        api_key: Some(KEY.to_string()),
        base_url: Some(url),
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect::<BTreeMap<_, _>>(),
        enabled: true,
    };
    let config = GatewayConfig {
        upstreams: vec![upstream],
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    };
    DirectHttpProxy::new(Arc::new(config), None).unwrap()
}

/// Sends `body` in parts of `size` bytes.
fn in_parts(body: &str, size: usize) -> Body {
    let parts: Vec<_> = body
        .as_bytes()
        .chunks(size)
        .map(|part| Ok::<_, io::Error>(Bytes::copy_from_slice(part)))
        .collect();
    Body::from_stream(stream::iter(parts))
}

async fn send(proxy: &DirectHttpProxy, path: &str) -> ProxyResponse {
    let response = proxy
        .forward(ProxyRequest {
            method: Method::POST,
            path: path.to_string(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::from(r#"{"contents":[]}"#),
            source_dialect: None,
            preferred_providers: vec![ProviderKind::OpenAi, ProviderKind::Gemini],
            translate_opt_in: false,
        })
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    response
}

async fn text(response: ProxyResponse) -> String {
    let body = match response.body {
        ProxyResponseBody::Buffered(body) => body.to_vec(),
        ProxyResponseBody::Streaming(mut parts) => {
            let mut body = Vec::new();
            while let Some(part) = parts.next().await {
                body.extend_from_slice(&part.unwrap());
            }
            body
        }
    };
    String::from_utf8(body).unwrap()
}

/// Sends `body` through the gateway in parts of `size` bytes. Also returns the input tokens it counted.
async fn relay(
    headers: &[(&str, &str)],
    content_type: &'static str,
    path: &str,
    body: &str,
    size: usize,
) -> (String, u64) {
    let sent = body.to_string();
    let proxy = gateway(ProviderKind::OpenAi, headers, content_type, move || {
        in_parts(&sent, size)
    })
    .await;
    let received = text(send(&proxy, path).await).await;
    let tokens = &proxy.sse_metrics().input_tokens_total;
    (received, tokens.load(Ordering::Relaxed))
}

/// A JSON answer of exactly `len` bytes. Each part of it is different, so a lost part shows.
fn answer_of(len: usize) -> String {
    let frame = r#"{"choices":[{"message":{"content":""}}]}"#;
    let text: String = (0..=len / 6).map(|i| format!("{i:05} ")).collect();
    frame.replace(
        r#""content":"""#,
        &format!(r#""content":"{}""#, &text[..len - frame.len()]),
    )
}

#[tokio::test]
async fn a_large_json_answer_loses_no_byte() {
    for len in [
        64 * 1024 - 1,
        64 * 1024,
        64 * 1024 + 1,
        HELD - 1,
        HELD,
        HELD + 1,
        1_000_000,
    ] {
        let body = answer_of(len);
        assert_eq!(body.len(), len);
        for size in [len, 4097, 64 * 1024, HELD, HELD - 1] {
            let (received, _) = relay(&[], JSON, CHAT, &body, size).await;
            assert_eq!(received.len(), len, "part size {size}");
            assert!(received == body, "{len} bytes in parts of {size}");
        }
    }
}

#[tokio::test]
async fn a_large_json_error_shows_no_short_secret_and_no_internal_address() {
    let headers = [("x-tenant-key", "Bearer short-1")];
    let leak = format!("short-1 {KEY} http://10.1.2.3:8000");
    for pad in [70_000, HELD, 600_000] {
        let filler = "word ".repeat(pad / 5);
        for body in [
            format!(r#"{{"error":{{"message":"{leak} {filler} {leak}"}}}}"#),
            format!(
                r#"{{"detail":"{leak} {}","error":{{"message":"{filler}","at":"{leak}"}}}}"#,
                &filler[..60_000]
            ),
            format!(r#"{{"type":"error","message":"{filler} {leak}"}}"#),
        ] {
            for size in [body.len(), 4097] {
                let (received, _) = relay(&headers, JSON, CHAT, &body, size).await;
                assert!(received.contains("[REDACTED]"), "{pad} {size}");
                for secret in ["short-1", "10.1.2.3", "opaque"] {
                    assert!(!received.contains(secret), "{secret} {pad} {size}");
                }
                assert!(serde_json::from_str::<Value>(&received).is_ok());
            }
        }
    }
}

#[tokio::test]
async fn a_large_json_answer_loses_only_the_key() {
    let filler = "x ".repeat(HELD);
    let body = json!({ "text": format!("{filler} {KEY} http://localhost:3000/?a=1 {filler}"), "store": true });
    let body = body.to_string();
    let expected = body.replace(KEY, "[REDACTED]");
    for size in [body.len(), 4097] {
        let (received, _) = relay(&[("x-flag", "true")], JSON, CHAT, &body, size).await;
        assert!(received == expected, "part size {size}");
    }
}

/// Text that looks like the base64 data of an image.
fn base64_text(len: usize) -> String {
    let characters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            char::from(characters[(state >> 58) as usize])
        })
        .collect()
}

#[tokio::test]
async fn a_large_event_that_is_no_error_passes_unchanged() {
    let image = |len| {
        json!({
            "type": "response.image_generation_call.partial_image",
            "partial_image_b64": base64_text(len),
        })
    };
    let long = |len| "x".repeat(len);
    let link = "open http://localhost:3000/?a=1 or 10.1.2.3 now";
    for data in [
        image(100_000),
        image(2 * 1024 * 1024),
        json!({ "type": "response.completed", "response": { "t": format!("{} {link}", long(70_000)) } }),
        json!({ "type": "response.completed", "response": { "t": format!("{link} {} {link}", long(HELD)) } }),
        json!({ "type": "response.completed", "response": { "t": long(70_000), "store": true } }),
        json!({ "type": "response.completed", "response": { "a": long(HELD), "store": true, "z": long(HELD) } }),
    ] {
        let body = format!("data: {data}\n\ndata: [DONE]\n\n");
        for size in [body.len(), 4097] {
            let headers = [("cf-aig-skip-cache", "true")];
            let (received, _) = relay(&headers, EVENTS, RESPONSES, &body, size).await;
            assert!(received == body, "{data:.60} in parts of {size}");
        }
    }
}

#[tokio::test]
async fn a_large_last_event_still_gives_the_usage() {
    let usage = json!({ "input_tokens": 5, "output_tokens": 7, "input_tokens_details": { "cached_tokens": 3 } });
    let long = |len: usize| "say \"usage\": {} ".repeat(len / 16);
    for len in [10, 70_000, 2 * HELD] {
        for response in [
            json!({ "instructions": long(len), "usage": usage }),
            json!({ "a_usage": usage, "usage": usage, "z_tools": [{ "usage": { "input_tokens": 9 }, "d": long(len) }] }),
        ] {
            let data = json!({ "type": "response.completed", "response": response });
            let body = format!("event: response.completed\ndata: {data}\n\n");
            for size in [body.len(), 4097] {
                let (received, tokens) = relay(&[], EVENTS, RESPONSES, &body, size).await;
                assert!(received == body);
                assert_eq!(tokens, 5, "{len} in parts of {size}");
            }
        }
    }
}

#[tokio::test]
async fn a_stream_of_json_values_arrives_while_the_upstream_sends_it() {
    for (provider, path, content_type, parts) in [
        (
            ProviderKind::Gemini,
            GEMINI_STREAM,
            "application/json; charset=UTF-8",
            ["[{\"a\":1}", ",{\"a\":2}]"],
        ),
        (
            ProviderKind::OpenAi,
            CHAT,
            "application/x-ndjson",
            ["{\"a\":1}\n", "{\"a\":2}\n"],
        ),
        (
            ProviderKind::OpenAi,
            CHAT,
            "application/jsonl",
            ["{\"a\":1}\n", "{\"a\":2}\n"],
        ),
    ] {
        // The upstream sends the second part only after the client has the first one.
        let next = Arc::new(Notify::new());
        let gate = Arc::clone(&next);
        let proxy = gateway(provider, &[], content_type, move || {
            let gate = Arc::clone(&gate);
            Body::from_stream(stream::iter(0..2).then(move |index| {
                let gate = Arc::clone(&gate);
                async move {
                    if index == 1 {
                        gate.notified().await;
                    }
                    Ok::<_, io::Error>(Bytes::from(parts[index]))
                }
            }))
        })
        .await;
        let exchange = async {
            let ProxyResponseBody::Streaming(mut body) = send(&proxy, path).await.body else {
                panic!("{content_type} must stream");
            };
            assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
            next.notify_one();
            assert_eq!(body.next().await.unwrap().unwrap(), parts[1]);
            assert!(body.next().await.is_none());
        };
        let result = tokio::time::timeout(Duration::from_secs(10), exchange).await;
        assert!(result.is_ok(), "{content_type} waits for the whole body");
    }
}

#[tokio::test]
async fn an_error_in_a_stream_of_json_values_is_cleaned() {
    let headers = [("x-tenant-key", "Bearer short-1"), ("x-flag", "true")];
    let answer = json!({ "text": "see http://localhost:3000/?a=1", "ok": true }).to_string();
    let error = json!({ "error": { "message": "short-1 at 10.1.2.3:8000", "retry": true } });
    let clean = json!({ "error": { "message": "[REDACTED] at [REDACTED]", "retry": true } });
    for (content_type, body, expected) in [
        (
            "application/x-ndjson",
            format!("{answer}\n{error}\n{answer}\n"),
            format!("{answer}\n{clean}\n{answer}\n"),
        ),
        (
            "application/jsonl",
            format!("[{answer},\n{error},{answer}]"),
            format!("[{answer},\n{clean},{answer}]"),
        ),
    ] {
        for size in [1, 7, body.len()] {
            let (received, _) = relay(&headers, content_type, CHAT, &body, size).await;
            assert_eq!(received, expected, "part size {size}");
        }
    }
}
