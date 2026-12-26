//! Speech, transcription and voice design.

use axum::http::StatusCode;
use axum::response::IntoResponse;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gateway_core::ProviderKind;
use gateway_voice::{VoiceBill, VoiceLimits, VoiceModality, VoiceRefusal, VoiceUsage};
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};

use crate::support::{
    answer_with, chunked, gateway, gateway_with, Budget, Mock, Plan, KEY, LIMITS,
};

/// Raw PCM at 24 kHz.
fn pcm(seconds: usize) -> Vec<u8> {
    (0..seconds * 48_000).map(|at| at as u8).collect()
}

/// One second of 16-bit mono audio at 16 kHz.
fn wav() -> Vec<u8> {
    let mut file = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
    file.extend_from_slice(&16_000u32.to_le_bytes());
    file.extend_from_slice(&32_000u32.to_le_bytes());
    file.extend_from_slice(b"\x02\0\x10\0data");
    file.extend_from_slice(&32_000u32.to_le_bytes());
    file.resize(file.len() + 32_000, 0);
    file
}

fn speech(model: &str) -> Value {
    json!({ "model": model, "input": "Grüße!", "voice": "alloy", "response_format": "pcm" })
}

async fn error(response: reqwest::Response) -> (u16, String, String) {
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap();
    let text = |name: &str| body[name].as_str().unwrap().to_string();
    (status, text("error"), text("message"))
}

#[tokio::test]
async fn speech_streams_unchanged_and_is_metered() {
    let audio = pcm(2);
    let chunks: Vec<_> = audio.chunks(10_001).map(<[u8]>::to_vec).collect();
    let mock = Mock::http(move |_| chunked("audio/pcm", chunks.clone())).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
    let response = gateway
        .post("/v1/audio/speech")
        .header("traceparent", "00-1-2-01")
        .header("cookie", "session=private")
        .header("x-api-key", "key-of-the-client")
        .json(&speech("tts-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "audio/pcm");
    assert_eq!(response.bytes().await.unwrap(), audio);

    let request = mock.request();
    assert_eq!(request.target, "/v1/audio/speech");
    assert_eq!(request.json(), speech("tts-1"));
    assert_eq!(request.header("authorization"), format!("Bearer {KEY}"));
    assert_eq!(request.header("traceparent"), "00-1-2-01");
    assert_eq!(request.header("cookie"), "");
    assert_eq!(request.header("x-api-key"), "");

    let opened = budget.opened().remove(0);
    assert_eq!(opened.app, "app");
    assert_eq!(opened.upstream, "openai");
    assert_eq!(opened.model, "tts-1");
    assert_eq!(opened.modality, VoiceModality::Speech);
    assert_eq!(opened.estimate.tts_characters, 6);
    assert_eq!(opened.plan, Some(Plan(42)));
    let expected = VoiceUsage {
        tts_characters: 6,
        audio_output_ms: 2_000,
        input_bytes: 8,
        output_bytes: 96_000,
        ..VoiceUsage::default()
    };
    assert_eq!(budget.usage().await, expected);
}

#[tokio::test]
async fn speech_events_report_tokens() {
    let audio = STANDARD.encode(pcm(1));
    let delta = json!({ "type": "speech.audio.delta", "audio": audio });
    let done = json!({
        "type": "speech.audio.done",
        "usage": { "input_tokens": 4, "output_tokens": 20, "total_tokens": 24 },
    });
    let events = format!("data: {delta}\n\ndata: {done}\n\n");
    let expected = events.clone();
    let chunks: Vec<_> = events
        .as_bytes()
        .chunks(5_000)
        .map(<[u8]>::to_vec)
        .collect();
    let mock = Mock::http(move |_| chunked("text/event-stream", chunks.clone())).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::LocalLlm)], &budget).await;
    let mut request = speech("gpt-4o-mini-tts");
    request["stream_format"] = json!("sse");
    let response = gateway.post("/v1/audio/speech").json(&request);
    let response = response.send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), expected);
    let usage = budget.usage().await;
    assert_eq!((usage.input_tokens, usage.audio_output_tokens), (4, 20));
    assert_eq!(usage.audio_output_ms, 1_000);
}

#[tokio::test]
async fn speech_translates_to_other_providers() {
    let cases = [
        (
            ProviderKind::ElevenLabs,
            "/v1/text-to-speech/alloy/stream?output_format=pcm_24000",
            ("xi-api-key", KEY.to_string()),
            json!({ "text": "Grüße!", "model_id": "m", "voice_settings": { "speed": 1.5 } }),
        ),
        (
            ProviderKind::Deepgram,
            "/v1/speak?model=m-alloy&sample_rate=24000&encoding=linear16&container=none&speed=1.5",
            ("authorization", format!("Token {KEY}")),
            json!({ "text": "Grüße!" }),
        ),
    ];
    for (provider, target, (name, credential), body) in cases {
        let mock = Mock::http(|_| answer_with("audio/pcm", pcm(1))).await;
        let budget = Budget::unlimited();
        let gateway = gateway(&[mock.upstream(provider)], &budget).await;
        let mut request = speech("m");
        request["speed"] = json!(1.5);
        let response = gateway.post("/v1/audio/speech").json(&request);
        let response = response.send().await.unwrap();
        assert_eq!(response.bytes().await.unwrap(), pcm(1));
        let seen = mock.request();
        assert_eq!(seen.target, target);
        assert_eq!(seen.header(name), credential);
        assert_eq!(seen.json(), body);
        let usage = budget.usage().await;
        assert_eq!((usage.tts_characters, usage.audio_output_ms), (6, 1_000));

        for (field, value) in [
            ("voice", json!("../../v1/user")),
            ("voice", json!({ "id": "voice_1" })),
            ("instructions", json!("whisper")),
            ("stream_format", json!("sse")),
            ("response_format", json!("flac")),
        ] {
            let mut request = speech("m");
            request[field] = value;
            let response = gateway.post("/v1/audio/speech").json(&request);
            let (status, code, _) = error(response.send().await.unwrap()).await;
            assert_eq!((status, code.as_str()), (400, "invalid_request"), "{field}");
        }
        assert_eq!(mock.seen().len(), 1);
    }
}

#[tokio::test]
async fn a_refused_budget_never_reaches_the_upstream() {
    let refused = |retry_after_secs| VoiceRefusal::Refused {
        code: "cap",
        message: "no money".to_string(),
        retry_after_secs,
    };
    for (refusal, status, code, retry_after) in [
        (refused(Some(90)), 429, "cap", Some("90")),
        (refused(None), 403, "cap", None),
        (VoiceRefusal::Unavailable, 503, "budget_unavailable", None),
    ] {
        let mock = Mock::http(|_| answer_with("audio/pcm", pcm(1))).await;
        let budget = Budget::new(move |_| Some(refusal.clone()));
        let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
        let response = gateway.post("/v1/audio/speech").json(&speech("tts-1"));
        let response = response.send().await.unwrap();
        let header = response.headers().get("retry-after").cloned();
        assert_eq!(header.as_ref().map(|v| v.to_str().unwrap()), retry_after);
        let (actual_status, actual_code, _) = error(response).await;
        assert_eq!((actual_status, actual_code.as_str()), (status, code));
        assert!(mock.seen().is_empty());
    }
}

#[tokio::test]
async fn speech_stops_when_the_budget_ends() {
    let chunks = vec![pcm(1); 10];
    let mock = Mock::http(move |_| chunked("audio/pcm", chunks.clone())).await;
    let budget = Budget::capped(|usage| usage.audio_output_ms > 3_000);
    let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
    let response = gateway.post("/v1/audio/speech").json(&speech("tts-1"));
    let mut response = response.send().await.unwrap();
    let mut received = 0;
    let cut = loop {
        match response.chunk().await {
            Ok(Some(chunk)) => received += chunk.len(),
            Ok(None) => break false,
            Err(_) => break true,
        }
    };
    assert!(cut, "the client must see that the audio is not complete");
    assert!(received <= 3 * 48_000, "{received}");
    assert_eq!(budget.usage().await.tts_characters, 6);
}

#[tokio::test]
async fn speech_counts_when_the_client_goes_away() {
    let chunks = vec![pcm(1); 200];
    let mock = Mock::http(move |_| chunked("audio/pcm", chunks.clone())).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
    let response = gateway.post("/v1/audio/speech").json(&speech("tts-1"));
    let mut response = response.send().await.unwrap();
    response.chunk().await.unwrap();
    drop(response);
    let usage = budget.usage().await;
    assert_eq!(usage.tts_characters, 6);
    assert!(usage.audio_output_ms < 200_000);
    assert_eq!(budget.dropped(), 0);
}

fn upload(file: Vec<u8>) -> Form {
    let file = Part::bytes(file).file_name("speech.wav");
    Form::new()
        .text("model", "whisper-1")
        .part("file", file.mime_str("audio/wav").unwrap())
}

#[tokio::test]
async fn transcription_forwards_the_form_and_reads_the_usage() {
    let transcript = json!({
        "text": "hello",
        "usage": {
            "type": "tokens", "input_tokens": 14, "output_tokens": 3,
            "input_token_details": { "text_tokens": 4, "audio_tokens": 10 },
        },
    });
    let expected = transcript.clone();
    let mock = Mock::http(move |_| answer_with("application/json", transcript.to_string())).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
    let form = upload(wav())
        .text("language", "en")
        .text("timestamp_granularities[]", "word");
    let response = gateway.post("/v1/audio/transcriptions").multipart(form);
    let response: Value = response.send().await.unwrap().json().await.unwrap();
    assert_eq!(response, expected);

    let request = mock.request();
    assert_eq!(request.target, "/v1/audio/transcriptions");
    let body = String::from_utf8_lossy(&request.body).into_owned();
    for part in [
        "name=\"model\"\r\n\r\nwhisper-1\r\n",
        "name=\"language\"\r\n\r\nen\r\n",
        "name=\"timestamp_granularities[]\"\r\n\r\nword\r\n",
        "name=\"file\"; filename=\"speech.wav\"\r\nContent-Type: audio/wav",
    ] {
        assert!(body.contains(part), "{part}");
    }
    assert_eq!(budget.opened()[0].estimate.audio_input_ms, 1_000);
    let usage = budget.usage().await;
    assert_eq!(usage.audio_input_ms, 1_000);
    assert_eq!((usage.input_tokens, usage.audio_input_tokens), (4, 10));
    assert_eq!(usage.output_tokens, 3);
    assert_eq!(usage.input_bytes, wav().len() as u64);
}

#[tokio::test]
async fn transcription_uses_the_duration_of_the_provider() {
    for (body, expected) in [
        (
            json!({ "text": "a", "usage": { "type": "duration", "seconds": 7 } }),
            7_000,
        ),
        (json!({ "text": "a", "duration": 6.5 }), 6_500),
        (json!({ "text": "a" }), 1_000),
    ] {
        let mock = Mock::http(move |_| answer_with("application/json", body.to_string())).await;
        let budget = Budget::unlimited();
        let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
        let request = gateway
            .post("/v1/audio/transcriptions")
            .multipart(upload(wav()));
        assert!(request.send().await.unwrap().status().is_success());
        assert_eq!(budget.usage().await.audio_input_ms, expected);
    }
}

#[tokio::test]
async fn bad_uploads_never_reach_the_upstream() {
    let mock = Mock::http(|_| StatusCode::OK.into_response()).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
    let mut long = wav();
    long.resize(LIMITS.max_upload_bytes + 1, 0);
    for (form, status, code) in [
        (upload(long), 413, "request_too_large"),
        (upload(vec![0x42; 64]), 400, "invalid_request"),
        (upload(wav()).text("callback", "x"), 400, "invalid_request"),
        (upload(wav()).text("model", "b"), 400, "invalid_request"),
        (Form::new().text("model", "m"), 400, "invalid_request"),
    ] {
        let request = gateway.post("/v1/audio/transcriptions").multipart(form);
        let (actual, actual_code, _) = error(request.send().await.unwrap()).await;
        assert_eq!((actual, actual_code.as_str()), (status, code));
    }
    let request = gateway
        .post("/v1/audio/speech")
        .json(&json!({ "input": "a".repeat(LIMITS.max_request_bytes) }));
    assert_eq!(error(request.send().await.unwrap()).await.0, 413);
    assert!(mock.seen().is_empty());
    assert!(budget.opened().is_empty());
}

#[tokio::test]
async fn deepgram_transcripts_have_the_openai_format() {
    let result = json!({
        "metadata": { "duration": 1.25 },
        "results": { "channels": [{ "alternatives": [{ "transcript": "hello" }] }] },
    });
    let mock = Mock::http(move |_| answer_with("application/json", result.to_string())).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::Deepgram)], &budget).await;
    let post = |form| gateway.post("/v1/audio/transcriptions").multipart(form);
    let response = post(upload(wav())).send().await.unwrap();
    let expected = json!({ "text": "hello", "usage": { "type": "duration", "seconds": 1.25 } });
    assert_eq!(response.json::<Value>().await.unwrap(), expected);
    let request = mock.request();
    assert_eq!(
        request.target,
        "/v1/listen?model=whisper-1&smart_format=true"
    );
    assert_eq!(request.header("content-type"), "audio/wav");
    assert_eq!(request.body, wav());
    assert_eq!(budget.usage().await.audio_input_ms, 1_250);

    let form = upload(wav()).text("response_format", "text");
    assert_eq!(
        post(form).send().await.unwrap().text().await.unwrap(),
        "hello"
    );
    let form = upload(wav()).text("response_format", "srt");
    assert_eq!(error(post(form).send().await.unwrap()).await.0, 400);
}

#[tokio::test]
async fn voice_design_checks_the_request_and_counts_the_previews() {
    let text = "a".repeat(120);
    let design = json!({
        "previews": [{ "duration_secs": 2.5 }, { "duration_secs": 1.0 }],
        "text": text,
    });
    let mock = Mock::http(move |_| answer_with("application/json", design.to_string())).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::ElevenLabs)], &budget).await;
    let valid = json!({
        "model": "eleven_ttv_v3",
        "voice_description": "A calm voice with a low pitch",
        "auto_generate_text": true,
        "output_format": "mp3_44100_192",
    });
    let request = gateway.post("/v1/voice/design").json(&valid);
    assert!(request.send().await.unwrap().status().is_success());
    let seen = mock.request();
    let target = "/v1/text-to-voice/design?output_format=mp3_44100_192";
    assert_eq!(seen.target, target);
    let expected = json!({
        "model_id": "eleven_ttv_v3",
        "voice_description": "A calm voice with a low pitch",
        "auto_generate_text": true,
    });
    assert_eq!(seen.json(), expected);
    // The provider can write up to 1000 characters.
    assert_eq!(budget.opened()[0].estimate.tts_characters, 1_000);
    let usage = budget.usage().await;
    assert_eq!((usage.tts_characters, usage.audio_output_ms), (120, 3_500));

    for (field, value) in [
        ("voice_description", json!("short")),
        ("text", json!("a".repeat(120))),
        ("auto_generate_text", json!(false)),
        ("guidance_scale", json!(101)),
        ("loudness", json!(-2)),
        ("quality", json!(2)),
        ("seed", json!(4_294_967_295u32)),
        ("output_format", json!("exe")),
        ("unknown", json!(1)),
    ] {
        let mut request = valid.clone();
        request[field] = value;
        let request = gateway.post("/v1/voice/design").json(&request);
        assert_eq!(error(request.send().await.unwrap()).await.0, 400, "{field}");
    }
    assert_eq!(mock.seen().len(), 1);
}

#[tokio::test]
async fn upstream_errors_have_no_credential_and_no_bill() {
    let cases = [
        (401, 502, "upstream_auth_failed", None),
        (400, 400, "upstream_rejected", Some(true)),
        (429, 429, "rate_limited", None),
        (500, 502, "upstream_error", None),
        // A redirect could lead into the private network.
        (302, 502, "upstream_error", None),
    ];
    for (upstream_status, status, code, failed) in cases {
        let mock = Mock::http(move |_| {
            let status = StatusCode::from_u16(upstream_status).unwrap();
            let message = format!("Incorrect API key provided: {KEY}");
            let headers = [("retry-after", "3"), ("location", "/other")];
            let body = json!({ "error": { "message": message } });
            (status, headers, axum::Json(body)).into_response()
        })
        .await;
        let budget = Budget::unlimited();
        let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
        let request = gateway.post("/v1/audio/speech").json(&speech("tts-1"));
        let (actual, actual_code, message) = error(request.send().await.unwrap()).await;
        assert_eq!((actual, actual_code.as_str()), (status, code));
        // The mock is a self-hosted upstream, so only the log has its message.
        assert!(message.contains(&upstream_status.to_string()), "{message}");
        assert!(!message.contains("Incorrect API key"), "{message}");
        assert_eq!(mock.seen().len(), 1);
        let (_, report) = budget.settled(1).await.remove(0);
        assert_eq!(report.bill, VoiceBill::Nothing);
        assert_eq!(report.failed, failed);
    }
}

#[tokio::test]
async fn the_number_of_requests_is_limited() {
    let chunks = vec![pcm(1); 200];
    let mock = Mock::http(move |_| chunked("audio/pcm", chunks.clone())).await;
    let budget = Budget::unlimited();
    let limits = gateway_voice::VoiceLimits {
        max_concurrent: 2,
        max_concurrent_per_app: 1,
        ..LIMITS
    };
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, limits, "*").await;
    let post = |app: &'static str| {
        let request = gateway.post("/v1/audio/speech").json(&speech("tts-1"));
        request.header("x-test-app", app).send()
    };
    let first = post("one").await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(
        error(post("one").await.unwrap()).await.1,
        "too_many_sessions"
    );
    let second = post("two").await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(error(post("three").await.unwrap()).await.0, 429);
    drop((first, second));
    budget.settled(2).await;
    // The slot is free as soon as the task of the request ends.
    let again = crate::support::soon(async {
        loop {
            let response = post("one").await.unwrap();
            if response.status() == StatusCode::OK {
                return response;
            }
        }
    });
    drop(again.await);
}

#[tokio::test]
async fn a_client_that_does_not_read_loses_its_slot() {
    let limits = VoiceLimits {
        idle_timeout_secs: 1,
        ..LIMITS
    };
    // More than the buffers of the sockets can take.
    let chunks = vec![pcm(20); 40];
    let mock = Mock::http(move |_| chunked("audio/pcm", chunks.clone())).await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, limits, "*").await;
    let request = gateway.post("/v1/audio/speech").json(&speech("tts-1"));
    let response = request.send().await.unwrap();
    let usage = budget.usage().await;
    assert!(usage.audio_output_ms < 800_000, "{usage:?}");
    assert_eq!(gateway.drain.inflight_count(), 0);
    drop(response);
}

#[tokio::test]
async fn an_answer_never_has_the_key_of_the_gateway() {
    let body = json!({ "text": format!("key {KEY}") }).to_string();
    for content_type in ["application/json", "text/event-stream"] {
        let body = match content_type {
            "application/json" => body.clone(),
            _ => format!("data: {body}\n\n"),
        };
        let clean = body.replace(KEY, "[REDACTED]");
        // Small chunks, so that the key is in more than one of them.
        let chunks: Vec<_> = body.as_bytes().chunks(9).map(<[u8]>::to_vec).collect();
        let mock = Mock::http(move |_| chunked(content_type, chunks.clone())).await;
        let budget = Budget::unlimited();
        let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
        let request = gateway
            .post("/v1/audio/transcriptions")
            .multipart(upload(wav()));
        let response = request.send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), clean);
    }
}

#[tokio::test]
async fn speech_stream_completes_during_inflight_drain() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let gate = Arc::new(Notify::new());
    let gate_for_mock = Arc::clone(&gate);
    let first = pcm(1);
    let second = pcm(1);
    let expected = [first.clone(), second.clone()].concat();

    let mock = Mock::http(move |_| {
        let gate = Arc::clone(&gate_for_mock);
        let first = first.clone();
        let second = second.clone();
        let body = axum::body::Body::from_stream(futures_util::stream::unfold(0u8, move |step| {
            let gate = Arc::clone(&gate);
            let first = first.clone();
            let second = second.clone();
            async move {
                match step {
                    0 => Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(first)), 1)),
                    1 => {
                        gate.notified().await;
                        Some((Ok(axum::body::Bytes::from(second)), 2))
                    }
                    _ => None,
                }
            }
        }));
        axum::http::Response::builder()
            .header("content-type", "audio/pcm")
            .body(body)
            .unwrap()
    })
    .await;

    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway(&upstreams, &budget).await;
    let mut response = gateway
        .post("/v1/audio/speech")
        .json(&speech("tts-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let mut received = Vec::new();
    let first_chunk = response.chunk().await.unwrap().expect("first chunk");
    received.extend_from_slice(&first_chunk);

    // Enter DrainingInflight while the healthy stream is still in progress.
    gateway.drain.begin_inflight_drain();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    gate.notify_one();

    while let Some(chunk) = response.chunk().await.unwrap() {
        received.extend_from_slice(&chunk);
    }

    assert_eq!(
        received, expected,
        "healthy speech stream must finish during DrainingInflight"
    );
    let usage = budget.usage().await;
    assert_eq!(usage.audio_output_ms, 2_000);
    assert_eq!(gateway.drain.inflight_count(), 0);
}

#[tokio::test]
async fn stalled_speech_stream_settles_promptly_on_stopped() {
    let limits = VoiceLimits {
        idle_timeout_secs: 60,
        response_timeout_secs: 60,
        ..LIMITS
    };
    let first = pcm(1);
    let mock = Mock::http(move |_| {
        let first = first.clone();
        let body = axum::body::Body::from_stream(futures_util::stream::unfold(0u8, move |step| {
            let first = first.clone();
            async move {
                if step == 0 {
                    Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(first)), 1))
                } else {
                    std::future::pending::<()>().await;
                    None
                }
            }
        }));
        axum::http::Response::builder()
            .header("content-type", "audio/pcm")
            .body(body)
            .unwrap()
    })
    .await;

    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, limits, "*").await;
    let mut response = gateway
        .post("/v1/audio/speech")
        .json(&speech("tts-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.chunk().await.unwrap().expect("first chunk");

    gateway.drain.mark_stopped();

    let settled = tokio::time::timeout(std::time::Duration::from_secs(2), budget.settled(1))
        .await
        .expect("stalled speech stream must settle promptly on Stopped");
    assert_eq!(settled.len(), 1);
    drop(response);
    assert!(
        gateway
            .drain
            .wait_for_inflight(std::time::Duration::from_secs(2))
            .await
    );
}

#[tokio::test]
async fn paused_client_speech_stream_settles_promptly_on_stopped() {
    let limits = VoiceLimits {
        idle_timeout_secs: 60,
        response_timeout_secs: 60,
        ..LIMITS
    };
    // More than the channel and TCP socket buffers can absorb without the client reading.
    let chunks = vec![pcm(20); 40];
    let mock = Mock::http(move |_| chunked("audio/pcm", chunks.clone())).await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, limits, "*").await;
    let response = gateway
        .post("/v1/audio/speech")
        .json(&speech("tts-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Leave `response` unread so the gateway task blocks in client backpressure.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    gateway.drain.mark_stopped();

    let settled = tokio::time::timeout(std::time::Duration::from_secs(2), budget.settled(1))
        .await
        .expect("paused client speech stream must settle promptly on Stopped");
    assert_eq!(settled.len(), 1);
    let mut response = response;
    let cut = loop {
        match response.chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break false,
            Err(_) => break true,
        }
    };
    assert!(
        cut,
        "resumed paused client must see a stream error, not a clean EOF"
    );
    drop(response);
    assert!(
        gateway
            .drain
            .wait_for_inflight(std::time::Duration::from_secs(2))
            .await
    );
}

#[tokio::test]
async fn in_flight_speech_post_settles_unknown_on_stopped() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let limits = VoiceLimits {
        idle_timeout_secs: 60,
        response_timeout_secs: 60,
        ..LIMITS
    };
    let received_post = Arc::new(Notify::new());
    let received_post_for_mock = Arc::clone(&received_post);
    let release_headers = Arc::new(Notify::new());
    let release_headers_for_mock = Arc::clone(&release_headers);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = axum::Router::new().fallback(move || {
        let received_post = Arc::clone(&received_post_for_mock);
        let release_headers = Arc::clone(&release_headers_for_mock);
        async move {
            received_post.notify_one();
            release_headers.notified().await;
            answer_with("audio/pcm", pcm(1))
        }
    });
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let budget = Budget::unlimited();
    let upstreams = [crate::support::upstream(
        ProviderKind::OpenAi,
        &format!("http://{addr}"),
    )];
    let gateway = gateway_with(&upstreams, &budget, limits, "*").await;
    let send = tokio::spawn({
        let request = gateway.post("/v1/audio/speech").json(&speech("tts-1"));
        async move { request.send().await.unwrap() }
    });

    // Wait until the provider has actually received the POST before withholding headers.
    tokio::time::timeout(std::time::Duration::from_secs(2), received_post.notified())
        .await
        .expect("mock provider must receive the speech POST");

    gateway.drain.mark_stopped();

    let settled = tokio::time::timeout(std::time::Duration::from_secs(2), budget.settled(1))
        .await
        .expect("in-flight speech POST must settle promptly on Stopped");
    assert_eq!(settled.len(), 1);
    assert_eq!(
        settled[0].1.bill,
        VoiceBill::Unknown,
        "cancelling an in-flight POST must settle as Unknown, not Nothing"
    );
    assert_eq!(settled[0].1.status_code, Some(503));

    let response = tokio::time::timeout(std::time::Duration::from_secs(2), send)
        .await
        .expect("client response must complete promptly")
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    release_headers.notify_one();
    assert!(
        gateway
            .drain
            .wait_for_inflight(std::time::Duration::from_secs(2))
            .await
    );
}
