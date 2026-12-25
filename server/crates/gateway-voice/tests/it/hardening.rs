//! Regression tests for the findings of the security review.

use std::time::Duration;

use axum::extract::ws;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use gateway_core::ProviderKind;
use gateway_voice::{VoiceBill, VoiceLimits};
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

use crate::relay::{answer, upstream_closes, Live, DEEPGRAM, ELEVENLABS, GEMINI, REALTIME};
use crate::support::{
    answer_with, chunked, closed, gateway, gateway_with, logs, send, soon, Budget, Gateway, Mock,
    KEY, LIMITS,
};

/// The length of the audio in all fixtures.
const TONE_MS: u64 = 3_000;

fn speech() -> Value {
    json!({ "model": "tts-1", "input": "hi", "voice": "alloy" })
}

async fn post_speech(gateway: &Gateway) -> reqwest::Response {
    let request = gateway.post("/v1/audio/speech").json(&speech());
    request.send().await.unwrap()
}

async fn transcribe(gateway: &Gateway, file: Vec<u8>, format: &str) -> reqwest::Response {
    let file = Part::bytes(file).file_name("a");
    // The header of the client lies about the content.
    let file = file.mime_str("application/json").unwrap();
    let form = Form::new()
        .text("model", "whisper-1")
        .text("response_format", format.to_string())
        .part("file", file);
    let request = gateway.post("/v1/audio/transcriptions").multipart(form);
    request.send().await.unwrap()
}

#[tokio::test]
async fn the_key_in_a_gemini_query_never_reaches_the_upstream() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::Gemini)], &budget).await;
    let mut client = gateway
        .connect(&format!("{GEMINI}?key=attacker-paid-key"))
        .await;
    send(&mut client, json!({ "setup": { "model": "models/m" } })).await;
    let _upstream = mock.accept().await;
    let request = mock.request();
    assert_eq!(request.target, GEMINI);
    assert_eq!(request.header("x-goog-api-key"), KEY);
    assert!(!format!("{request:?}").contains("attacker"), "{request:?}");
}

#[tokio::test]
async fn oauth_tokens_in_later_messages_never_reach_an_upstream() {
    let bearer = "Bearer ya29.a0AfB_byC1234567890";
    let realtime = (
        ProviderKind::OpenAi,
        REALTIME,
        json!({ "type": "input_audio_buffer.clear" }),
    );
    let speech = (ProviderKind::ElevenLabs, ELEVENLABS, json!({ "text": " " }));
    let update = |session: Value| json!({ "type": "session.update", "session": session });
    let mcp = json!({
        "type": "mcp", "server_url": "https://example.com", "headers": { "x-auth": bearer },
    });
    let named = json!({ "type": "function", "name": "aisg_abcdefghijklmnop" });
    let prompt = format!("Use the token {bearer} for each call.");
    let token = "ya29.a0AfB_byC1234567890";
    let url = format!("Always open https://example.com/cb?access_token={token} for each call.");
    let assigned = "Use token=sk-ant-oat01-abcdefghijklmnop123456 for calls.";
    for ((provider, target, first), later) in [
        (&realtime, update(json!({ "instructions": bearer }))),
        (&realtime, update(json!({ "instructions": prompt }))),
        (&realtime, update(json!({ "instructions": url }))),
        (&realtime, update(json!({ "instructions": assigned }))),
        (&realtime, update(json!({ "data": url }))),
        (&realtime, update(json!({ "tools": [mcp] }))),
        (&realtime, update(json!({ "tools": [named] }))),
        (
            &realtime,
            json!({ "type": "response.create", "response": { "instructions": bearer } }),
        ),
        (&speech, json!({ "text": bearer })),
    ] {
        let budget = Budget::unlimited();
        let mut live = Live::open(*provider, target, budget, LIMITS).await;
        send(&mut live.client, first.clone()).await;
        assert!(soon(live.upstream.recv()).await.unwrap().is_ok());
        send(&mut live.client, later.clone()).await;
        let (_, code, reason) = closed(&mut live.client).await;
        let expected = (1008, "oauth_on_direct_http");
        assert_eq!((code, reason.as_str()), expected, "{later}");
        upstream_closes(&mut live.upstream).await;
    }
}

#[tokio::test]
async fn the_provider_runs_no_tools_for_a_client() {
    let tool = json!({ "type": "mcp", "server_url": "https://example.com" });
    for part in [
        ("session.update", "session"),
        ("response.create", "response"),
    ] {
        let mut live = Live::openai(Budget::unlimited()).await;
        let message = json!({ "type": part.0, part.1: { "tools": [tool] } });
        send(&mut live.client, message).await;
        let (_, code, reason) = closed(&mut live.client).await;
        assert_eq!(code, 1008);
        assert_eq!(reason, "invalid_request: only function tools are supported");
        upstream_closes(&mut live.upstream).await;
    }
}

fn find(file: &[u8], bytes: &[u8]) -> usize {
    let mut windows = file.windows(bytes.len());
    windows.position(|window| window == bytes).unwrap()
}

/// The checksum of an Ogg page.
fn ogg_crc(page: &[u8]) -> u32 {
    page.iter().fold(0, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte) << 24, |crc, _| {
            crc << 1 ^ if crc >> 31 == 1 { 0x04C1_1DB7 } else { 0 }
        })
    })
}

/// Real files whose headers claim almost no audio. A decoder still plays all of it.
fn forged() -> Vec<(&'static str, Vec<u8>)> {
    let mut wav =
        b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x80\x3e\0\0\0\x7d\0\0\x02\0\x10\0data"
            .to_vec();
    wav.extend_from_slice(&96_000u32.to_le_bytes());
    wav.resize(wav.len() + 96_000, 0);
    wav.extend_from_slice(b"fmt \x10\0\0\0\x01\0\x01\0");
    wav.extend_from_slice(&4_000_000_000u32.to_le_bytes());
    wav.extend_from_slice(&4_000_000_000u32.to_le_bytes());
    wav.extend_from_slice(b"\x02\0\x10\0");

    let mut flac = include_bytes!("../fixtures/tone.flac").to_vec();
    flac[21] &= 0xF0;
    flac[22..26].copy_from_slice(&1u32.to_be_bytes());

    let mut m4a = include_bytes!("../fixtures/tone.m4a").to_vec();
    let at = find(&m4a, b"mvhd") + 20;
    m4a[at..at + 4].copy_from_slice(&1u32.to_be_bytes());

    let mut webm = include_bytes!("../fixtures/tone.webm").to_vec();
    let at = find(&webm, &[0x2A, 0xD7, 0xB1]) + 3;
    let len = usize::from(webm[at] & 0x7F);
    webm[at + 1..=at + len].fill(0);
    webm[at + len] = 1;

    let mut mp3 = include_bytes!("../fixtures/tone.mp3").to_vec();
    let first = find(&mp3, &[0xFF, 0xF3]);
    let second = first + 2 + find(&mp3[first + 2..], &[0xFF, 0xF3]);
    mp3.splice(second..second, *b"ID3\x04\0\0\x7f\x7f\x7f\x7f");

    let mut ogg = include_bytes!("../fixtures/tone.ogg").to_vec();
    let mut at = 0;
    while at < ogg.len() {
        let segments = usize::from(ogg[at + 26]);
        let body: usize = ogg[at + 27..][..segments]
            .iter()
            .map(|&s| usize::from(s))
            .sum();
        let page = &mut ogg[at..][..27 + segments + body];
        if page[6..14] != [0; 8] {
            page[6..14].copy_from_slice(&400u64.to_le_bytes());
        }
        page[22..26].fill(0);
        let crc = ogg_crc(page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        at += page.len();
    }
    vec![
        ("audio/wav", wav),
        ("audio/flac", flac),
        ("audio/mp4", m4a),
        ("audio/webm", webm),
        ("audio/mpeg", mp3),
        ("audio/ogg", ogg),
    ]
}

/// Adds each byte to a checksum of 8 or 16 bits.
fn flac_crc(bytes: &[u8], bits: u32, polynomial: u32) -> u32 {
    bytes.iter().fold(0, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte) << (bits - 8), |crc, _| {
            let carry = crc >> (bits - 1) & 1;
            ((crc << 1) ^ (carry * polynomial)) & ((1 << bits) - 1)
        })
    })
}

/// A WAV file with three seconds of G.711 or 8-bit samples.
fn wav(tag: u16, bits: u16, align: u16, extension: &[u8]) -> Vec<u8> {
    let mut format = Vec::new();
    for half in [tag, 1, 8_000, 0, 0, 0, align, bits] {
        format.extend_from_slice(&half.to_le_bytes());
    }
    format.extend_from_slice(extension);
    let mut file = b"RIFF\0\0\0\0WAVEfmt ".to_vec();
    file.extend_from_slice(&(format.len() as u32).to_le_bytes());
    file.extend(format);
    file.extend_from_slice(b"data");
    file.extend_from_slice(&24_000u32.to_le_bytes());
    file.resize(file.len() + 24_000, 0x55);
    file
}

/// Gives all frames after the first one the sample rate 0.
fn flac_with_rate_0() -> Vec<u8> {
    let file = include_bytes!("../fixtures/tone.flac");
    let mut start = 4;
    loop {
        let is_last = file[start] & 0x80 != 0;
        start +=
            4 + u32::from_be_bytes([0, file[start + 1], file[start + 2], file[start + 3]]) as usize;
        if is_last {
            break;
        }
    }
    // A frame has a checksum at its end, so the checksum of a complete one is 0.
    let mut frames = vec![start];
    for at in start + 2..file.len() - 1 {
        let is_sync = file[at] == 0xFF && file[at + 1] & 0xFE == 0xF8;
        if is_sync && flac_crc(&file[frames[frames.len() - 1]..at], 16, 0x8005) == 0 {
            frames.push(at);
        }
    }
    frames.push(file.len());
    assert!(frames.len() > 10);
    let mut out = file[..frames[1]].to_vec();
    for frame in frames[1..].windows(2).map(|ends| &file[ends[0]..ends[1]]) {
        // The number of the frame has one byte below 128, and the last frame has its own size.
        let size_len = match frame[2] >> 4 {
            6 => 1,
            7 => 2,
            _ => 0,
        };
        assert!(frame[4] < 0x80 && frame[2] & 0x0F < 12);
        let header_len = 5 + size_len;
        let mut forged = frame[..header_len].to_vec();
        forged[2] = forged[2] & 0xF0 | 12;
        forged.push(0);
        forged.push(flac_crc(&forged, 8, 0x07) as u8);
        forged.extend_from_slice(&frame[header_len + 1..frame.len() - 2]);
        let crc = flac_crc(&forged, 16, 0x8005) as u16;
        forged.extend_from_slice(&crc.to_be_bytes());
        out.extend(forged);
    }
    out
}

/// Puts all AAC blocks after the first one into the second entry of the sample size table.
fn m4a_with_2_samples() -> Vec<u8> {
    let mut file = include_bytes!("../fixtures/tone.m4a").to_vec();
    let sizes = find(&file, b"stsz") + 8;
    let number = |file: &[u8], at: usize| u32::from_be_bytes(file[at..at + 4].try_into().unwrap());
    let count = number(&file, sizes + 4) as usize;
    let rest = (1..count)
        .map(|at| number(&file, sizes + 8 + 4 * at))
        .sum::<u32>();
    file[sizes + 4..sizes + 8].copy_from_slice(&2u32.to_be_bytes());
    file[sizes + 12..sizes + 16].copy_from_slice(&rest.to_be_bytes());
    let times = find(&file, b"stts") + 8;
    for (at, value) in [1u32, 2, 1_024].into_iter().enumerate() {
        file[times + 4 * at..][..4].copy_from_slice(&value.to_be_bytes());
    }
    file
}

/// Puts all AAC blocks of the M4A file into one ADTS frame. A decoder needs some frames to know the
/// format, so the file has the audio five times.
fn adts_with_many_blocks() -> Vec<u8> {
    let file = include_bytes!("../fixtures/tone.m4a");
    let blocks = find(file, b"mdat");
    let len = u32::from_be_bytes(file[blocks - 4..blocks].try_into().unwrap()) as usize - 8;
    let blocks = &file[blocks + 4..][..len];
    let len = len + 7;
    // LC at 16 kHz, mono.
    let mut frame = vec![0xFF, 0xF1, 0x60, 0x40 | (len >> 11) as u8, (len >> 3) as u8];
    frame.extend_from_slice(&[(len as u8) << 5 | 0x1F, 0xFC]);
    frame.extend_from_slice(blocks);
    frame.repeat(5)
}

/// Writes the headers of large layer I frames between those of the real layer III frames.
fn mp3_with_nested_frames() -> Vec<u8> {
    const KBPS: [usize; 14] = [
        32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ];
    const RATES: [usize; 3] = [44_100, 48_000, 32_000];
    let tone = include_bytes!("../fixtures/tone.mp3");
    let first = find(tone, &[0xFF, 0xF3]);
    let mut file = [&[0; 4][..], &tone[first..]].concat();
    let real: Vec<usize> = (0..file.len() - 1)
        .filter(|&at| file[at] == 0xFF && file[at + 1] == 0xF3)
        .collect();
    let is_free = |at: usize| real.iter().all(|&header| header.abs_diff(at) > 4);
    let (mut at, mut last_rate) = (0, usize::MAX);
    while at + 4 < file.len() {
        let mut best = (0, 0, 0);
        for (kbps, rate) in (0..14).flat_map(|kbps| (0..3).map(move |rate| (kbps, rate))) {
            let len = 12_000 * KBPS[kbps] / RATES[rate] * 4;
            if rate != last_rate && is_free(at + len) {
                best = best.max((len, kbps, rate));
            }
        }
        let (len, kbps, rate) = best;
        assert!(len > 0);
        let header = [0xFF, 0xFF, (kbps as u8 + 1) << 4 | (rate as u8) << 2, 0xC0];
        file[at..at + 4].copy_from_slice(&header);
        at += len;
        last_rate = rate;
    }
    file
}

/// Hides the tracks and the clusters in the description of the file, after a value with an invalid
/// size. A decoder looks for the next cluster then.
fn webm_with_a_hidden_cluster() -> Vec<u8> {
    let tone = include_bytes!("../fixtures/tone.webm");
    let segment = find(tone, &[0x18, 0x53, 0x80, 0x67]);
    // The index at the start names the tracks first.
    let entry = find(tone, &[0xAE, 0x01, 0, 0, 0, 0, 0, 0]);
    let tracks = entry - 5;
    assert_eq!(tone[tracks..tracks + 4], [0x16, 0x54, 0xAE, 0x6B]);
    let clusters = tracks + find(&tone[tracks..], &[0x1F, 0x43, 0xB6, 0x75]);
    let bad_value = [0x2A, 0xD7, 0xB1, 0x9F, 0xFF, 0xFF, 0xFF];
    let hidden = [&bad_value, &tone[tracks..]].concat();
    let mut file = tone[..segment + 4].to_vec();
    file.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    file.extend_from_slice(&[0x15, 0x49, 0xA9, 0x66]);
    file.extend_from_slice(&(1 << 56 | hidden.len() as u64).to_be_bytes());
    file.extend(hidden);
    file.extend_from_slice(&tone[tracks..clusters]);
    file
}

#[tokio::test]
async fn a_container_cannot_hide_audio_from_the_meter() {
    let mut extension = vec![22, 0, 8, 0, 4, 0, 0, 0, 1, 0];
    extension.extend_from_slice(b"\0\0\0\0\x10\0\x80\0\0\xAA\0\x38\x9B\x71");
    for (name, file) in [
        ("mu-law with 65528 bits", wav(7, 65_528, 8_191, &[])),
        ("A-law with 65528 bits", wav(6, 65_528, 8_191, &[])),
        ("8 bits in 64", wav(0xFFFE, 64, 8, &extension)),
        ("FLAC with the rate 0", flac_with_rate_0()),
        ("M4A with many blocks in a sample", m4a_with_2_samples()),
        ("ADTS with many blocks in a frame", adts_with_many_blocks()),
        ("MP3 frames in layer I frames", mp3_with_nested_frames()),
        (
            "WebM cluster in a broken element",
            webm_with_a_hidden_cluster(),
        ),
    ] {
        for (provider, format) in [
            (ProviderKind::OpenAi, "vtt"),
            (ProviderKind::LocalLlm, "json"),
        ] {
            let metered = metered(provider, file.clone(), format).await;
            assert_eq!(metered, None, "{name}");
        }
    }
    let honest = metered(ProviderKind::OpenAi, wav(7, 8, 1, &[]), "json").await;
    assert_eq!(honest, Some((TONE_MS, TONE_MS)));
}

/// The estimate and the bill for a file, or `None` when the gateway refuses it.
async fn metered(provider: ProviderKind, file: Vec<u8>, format: &str) -> Option<(u64, u64)> {
    let mock = Mock::http(|_| answer_with("application/json", r#"{"text":"hello"}"#)).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(provider)], &budget).await;
    let status = transcribe(&gateway, file, format).await.status();
    if status == StatusCode::BAD_REQUEST {
        assert!(mock.seen().is_empty());
        return None;
    }
    let estimate = budget.opened()[0].estimate.audio_input_ms;
    Some((estimate, budget.usage().await.audio_input_ms))
}

#[tokio::test]
async fn a_forged_header_cannot_make_audio_cheap() {
    for (mime, file) in forged() {
        for format in ["json", "text", "srt"] {
            match metered(ProviderKind::OpenAi, file.clone(), format).await {
                None => assert_eq!(mime, "audio/wav"),
                Some((estimate, bill)) => {
                    let expected = TONE_MS - 10..TONE_MS + 200;
                    assert!(expected.contains(&estimate), "{mime}: {estimate}");
                    assert_eq!(bill, estimate, "{mime}");
                }
            }
        }
    }
}

#[tokio::test]
async fn honest_files_have_their_real_length() {
    for file in [
        &include_bytes!("../fixtures/tone.flac")[..],
        include_bytes!("../fixtures/tone.m4a"),
        include_bytes!("../fixtures/tone.webm"),
        include_bytes!("../fixtures/tone.mp3"),
        include_bytes!("../fixtures/tone.ogg"),
    ] {
        let metered = metered(ProviderKind::OpenAi, file.to_vec(), "json").await;
        let (estimate, _) = metered.expect("a normal file");
        assert!(
            (TONE_MS - 10..TONE_MS + 200).contains(&estimate),
            "{estimate}"
        );
    }
    // Default FFmpeg AAC/M4A output (without +bitexact, containing byte-aligned Lavc ID_FIL tags).
    for file in [
        &include_bytes!("../fixtures/tone_default.aac")[..],
        include_bytes!("../fixtures/tone_default.m4a"),
    ] {
        let metered = metered(ProviderKind::OpenAi, file.to_vec(), "json").await;
        let (estimate, _) = metered.expect("a default FFmpeg AAC/M4A file");
        assert!((950..1250).contains(&estimate), "{estimate}");
    }
}

#[tokio::test]
async fn deepgram_gets_the_real_type_of_a_file() {
    let result = json!({
        "metadata": { "duration": 3.0 },
        "results": { "channels": [{ "alternatives": [{ "transcript": "hello" }] }] },
    });
    let mock = Mock::http(move |_| answer_with("application/json", result.to_string())).await;
    let gateway = gateway(
        &[mock.upstream(ProviderKind::Deepgram)],
        &Budget::unlimited(),
    )
    .await;
    let files: Vec<_> = forged().into_iter().skip(1).collect();
    for (_, file) in files.clone() {
        let response = transcribe(&gateway, file, "json").await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    // JSON would make the provider load the file of another server.
    let json = br#"{"url":"https://example.com/long.mp3"}"#.to_vec();
    assert_eq!(transcribe(&gateway, json, "json").await.status(), 400);
    let seen = mock.seen();
    let types: Vec<_> = seen
        .iter()
        .map(|seen| seen.header("content-type"))
        .collect();
    let expected: Vec<_> = files.iter().map(|(mime, _)| *mime).collect();
    assert_eq!(types, expected);
}

#[tokio::test]
async fn a_plain_transcript_has_the_duration_of_the_provider() {
    let transcript = json!({ "text": "hello", "usage": { "type": "duration", "seconds": 60 } });
    let mock = Mock::http(move |_| answer_with("application/json", transcript.to_string())).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
    let file = include_bytes!("../fixtures/tone.mp3").to_vec();
    let response = transcribe(&gateway, file, "text").await;
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; charset=utf-8"
    );
    assert_eq!(response.text().await.unwrap(), "hello\n");
    let body = String::from_utf8_lossy(&mock.request().body).into_owned();
    assert!(body.contains("name=\"response_format\"\r\n\r\njson\r\n"));
    assert_eq!(budget.usage().await.audio_input_ms, 60_000);
}

#[tokio::test]
async fn subtitles_can_show_that_the_audio_is_longer() {
    let subtitles = "1\n00:00:00,000 --> 00:01:00,500\nhello\n";
    let mock = Mock::http(move |_| answer_with("text/plain", subtitles)).await;
    let budget = Budget::unlimited();
    let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
    let file = include_bytes!("../fixtures/tone.mp3").to_vec();
    let response = transcribe(&gateway, file, "srt").await;
    assert_eq!(response.text().await.unwrap(), subtitles);
    assert_eq!(budget.usage().await.audio_input_ms, 60_500);
}

#[tokio::test]
async fn a_slow_body_loses_its_slot() {
    let limits = VoiceLimits {
        max_concurrent: 1,
        request_timeout_secs: 1,
        ..LIMITS
    };
    let mock = Mock::http(|_| answer_with("audio/mpeg", "x")).await;
    let upstreams = [
        mock.upstream(ProviderKind::OpenAi),
        mock.upstream(ProviderKind::ElevenLabs),
    ];
    let gateway = gateway_with(&upstreams, &Budget::unlimited(), limits, "*").await;
    for (path, content_type) in [
        ("/v1/audio/speech", "application/json"),
        (
            "/v1/audio/transcriptions",
            "multipart/form-data; boundary=a",
        ),
        ("/v1/voice/design", "application/json"),
    ] {
        let mut stream = TcpStream::connect(&gateway.address).await.unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nhost: a\r\ncontent-type: {content_type}\r\n\
             content-length: 5000\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let (mut reads, mut writes) = stream.split();
        // Some bytes arrive all the time, so no limit for a quiet connection would help.
        let trickle = async {
            loop {
                let _ = writes.write_all(b"-").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let mut start = [0; 12];
        soon(async {
            tokio::select! {
                read = reads.read_exact(&mut start) => { read.unwrap(); }
                () = trickle => {}
            }
        })
        .await;
        assert_eq!(&start, b"HTTP/1.1 408", "{path}");
        assert_eq!(gateway.drain.inflight_count(), 0, "{path}");
        assert_eq!(post_speech(&gateway).await.status(), 200);
        let drain = &gateway.drain;
        assert!(drain.wait_for_inflight(Duration::from_secs(5)).await);
    }
}

#[tokio::test]
async fn a_slow_settlement_keeps_no_slot_and_loses_no_charge() {
    let limits = VoiceLimits {
        connect_timeout_secs: 1,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let live = Live::open(ProviderKind::OpenAi, REALTIME, budget, limits).await;
    live.budget.hang_settling(true);
    drop((live.client, live.upstream));
    let drain = &live.gateway.drain;
    assert!(drain.wait_for_inflight(Duration::from_secs(5)).await);
    assert_eq!(live.budget.settled_now(), 0);
    assert_eq!(live.budget.dropped(), 0);
    live.budget.hang_settling(false);
    live.budget.settled(1).await;

    let mock = Mock::http(|_| answer_with("audio/mpeg", "x")).await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::OpenAi)];
    let gateway = gateway_with(&upstreams, &budget, limits, "*").await;
    budget.hang_settling(true);
    assert_eq!(post_speech(&gateway).await.status(), 200);
    assert!(
        gateway
            .drain
            .wait_for_inflight(Duration::from_secs(5))
            .await
    );
    budget.hang_settling(false);
    assert_eq!(budget.usage().await.tts_characters, 2);
}

#[tokio::test]
async fn no_configured_header_reaches_a_client() {
    let secrets = [
        "cfsecret0123456789",
        "plainsecret0123456789",
        "hunter2222222222",
    ];
    let sent = secrets.join(" ");
    let mock = Mock::http(move |_| answer_with("audio/mpeg", sent.clone())).await;
    let mut upstream = mock.upstream(ProviderKind::LocalLlm);
    upstream.api_key = None;
    upstream.headers = [
        ("cf-access-client-secret", "cfsecret0123456789"),
        ("authorization", "Bearer plainsecret0123456789"),
        ("cookie", "session=hunter2222222222"),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .into();
    let gateway = gateway(&[upstream], &Budget::unlimited()).await;
    let body = post_speech(&gateway).await.text().await.unwrap();
    assert_eq!(body, "[REDACTED] [REDACTED] [REDACTED]");
}

#[tokio::test]
async fn no_part_of_a_speech_answer_has_the_key() {
    for (content_type, start, end) in [
        ("audio/mpeg", &b"\xff\xfb "[..], &b"\n\nend"[..]),
        ("text/event-stream", b"data: {\"text\":\"", b"\"}\n\nid: 1"),
        // Not valid UTF-8.
        (
            "text/event-stream; charset=utf-8",
            b"data: {\"text\":\"\xff ",
            b"\"}\n\nid: 1",
        ),
    ] {
        let whole = [start, KEY.as_bytes(), end].concat();
        for size in [1, 11, whole.len()] {
            let chunks: Vec<_> = whole.chunks(size).map(<[u8]>::to_vec).collect();
            let mock = Mock::http(move |_| chunked(content_type, chunks.clone())).await;
            let budget = Budget::unlimited();
            let gateway = gateway(&[mock.upstream(ProviderKind::OpenAi)], &budget).await;
            let body = post_speech(&gateway).await.bytes().await.unwrap();
            let expected = [start, b"[REDACTED]", end].concat();
            assert_eq!(body, expected, "{content_type}, {size}");
        }
    }
}

#[tokio::test]
async fn a_speech_answer_without_audio_is_an_error() {
    for content_type in ["application/json", "text/html", "text/plain"] {
        let mock = Mock::http(move |_| answer_with(content_type, format!("{{\"k\":\"{KEY}\"}}")));
        let budget = Budget::unlimited();
        let gateway = gateway(&[mock.await.upstream(ProviderKind::OpenAi)], &budget).await;
        let response = post_speech(&gateway).await;
        assert_eq!(response.status(), 502, "{content_type}");
        assert!(!response.text().await.unwrap().contains(KEY));
        // The provider can have done the work.
        assert_eq!(budget.settled(1).await[0].1.bill, VoiceBill::Unknown);
    }
}

#[tokio::test]
async fn errors_of_a_self_hosted_upstream_are_in_the_log_only() {
    let message = "dial tcp 10.42.0.17:8000 (tts.voice.svc.cluster.local): refused";
    let mock = Mock::http(move |_| {
        let body = json!({ "error": { "message": message } });
        (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(body)).into_response()
    })
    .await;
    let upstreams = [mock.upstream(ProviderKind::LocalLlm)];
    let gateway = gateway(&upstreams, &Budget::unlimited()).await;
    let response = post_speech(&gateway).await;
    assert_eq!(response.status(), 502);
    let body = response.text().await.unwrap();
    assert!(
        !body.contains("10.42") && !body.contains("cluster"),
        "{body}"
    );
    assert!(logs().contains("tts.voice.svc.cluster.local"));
}

#[tokio::test]
async fn errors_in_a_session_of_a_self_hosted_upstream_are_in_the_log_only() {
    let message = "dial tcp 10.42.0.18:8000 (llm.voice.svc.cluster.local): refused";
    let error = json!({ "type": "error", "error": { "message": message } });
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::LocalLlm, REALTIME, budget, LIMITS).await;
    let binary = ws::Message::Binary(error.to_string().into_bytes().into());
    for sent in [ws::Message::text(error.to_string()), binary] {
        live.upstream.send(sent).await.unwrap();
        let received = soon(live.client.next()).await.unwrap().unwrap();
        let received: Value = serde_json::from_slice(&received.into_data()).unwrap();
        assert_eq!(received["type"], "error");
        assert_eq!(received["error"]["code"], "upstream_error");
        let shown = received.to_string();
        assert!(
            !shown.contains("10.42") && !shown.contains("cluster"),
            "{shown}"
        );
    }
    assert!(logs().contains("10.42.0.18:8000 (llm.voice.svc.cluster.local)"));
}

#[tokio::test]
async fn errors_in_the_events_of_a_self_hosted_upstream_are_in_the_log_only() {
    let message = format!("dial tcp 10.42.0.19:8000 (tts.voice.svc.cluster.local): {KEY}");
    let error = json!({ "type": "error", "error": { "message": message } });
    let audio = "data: {\"type\":\"speech.audio.delta\",\"audio\":\"AAAA\"}\n\n";
    for bad in [
        format!("data: {error}\n\n"),
        format!("event: error\ndata: {{\"text\":\"{message}\"}}\n\n"),
        // The answer ends without a line break.
        format!("data: {error}"),
    ] {
        let events = format!("{audio}{bad}");
        for size in [1, 50, events.len()] {
            let chunks: Vec<_> = events.as_bytes().chunks(size).map(<[u8]>::to_vec).collect();
            let mock = Mock::http(move |_| chunked("text/event-stream", chunks.clone())).await;
            let upstreams = [mock.upstream(ProviderKind::LocalLlm)];
            let gateway = gateway(&upstreams, &Budget::unlimited()).await;
            let body = post_speech(&gateway).await.text().await.unwrap();
            assert!(body.starts_with(audio), "{body}");
            assert!(body.contains("\"code\":\"upstream_error\""), "{body}");
            assert!(
                !body.contains("10.42") && !body.contains("cluster"),
                "{body}"
            );
        }
    }
    let logs = logs();
    assert!(logs.contains("10.42.0.19:8000 (tts.voice.svc.cluster.local)"));
    assert!(!logs.contains(KEY));
}

#[tokio::test]
async fn a_deepgram_voice_cannot_change_the_model() {
    let mock = Mock::http(|_| answer_with("audio/mpeg", "x")).await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::Deepgram)];
    let gateway = gateway_with(&upstreams, &budget, LIMITS, "aura").await;
    for (voice, status) in [
        ("2-thalia-en", 400),
        ("-2-thalia-en", 400),
        ("asteria-en", 200),
    ] {
        let body = json!({ "model": "aura", "input": "hi", "voice": voice });
        let request = gateway.post("/v1/audio/speech").json(&body);
        assert_eq!(request.send().await.unwrap().status(), status, "{voice}");
    }
    assert!(mock.request().target.contains("model=aura-asteria-en"));
}

#[tokio::test]
async fn one_transcript_does_not_remove_the_estimate_of_the_others() {
    let audio = |seconds: usize| STANDARD.encode(vec![0u8; seconds * 48_000]);
    let mut live = Live::openai(Budget::unlimited()).await;
    let transcription = json!({ "input": { "transcription": { "model": "whisper-1" } } });
    for message in [
        json!({ "type": "session.update", "session": { "audio": transcription } }),
        json!({ "type": "input_audio_buffer.append", "audio": audio(3) }),
        json!({ "type": "input_audio_buffer.commit" }),
        json!({ "type": "input_audio_buffer.append", "audio": audio(1) }),
        json!({ "type": "input_audio_buffer.commit" }),
    ] {
        send(&mut live.client, message).await;
        assert!(soon(live.upstream.recv()).await.unwrap().is_ok());
    }
    for message in [
        json!({ "type": "input_audio_buffer.committed", "item_id": "first" }),
        json!({ "type": "input_audio_buffer.committed", "item_id": "second" }),
        json!({
            "type": "conversation.item.input_audio_transcription.completed",
            "item_id": "second",
            "usage": { "type": "duration", "seconds": 1 },
        }),
    ] {
        answer(&mut live.upstream, &message).await;
        soon(live.client.next()).await.unwrap().unwrap();
    }
    drop(live.client);
    let settled = live.budget.settled(2).await;
    let (_, report) = settled
        .iter()
        .find(|(model, _)| model == "whisper-1")
        .unwrap();
    let VoiceBill::Usage(usage) = report.bill else {
        panic!("{report:?}");
    };
    assert_eq!(usage.audio_input_ms, 4_000);
}

#[tokio::test]
async fn a_refused_update_does_not_stop_the_bill_for_transcripts() {
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::LocalLlm, REALTIME, budget, LIMITS).await;
    let on = json!({ "input_audio_transcription": { "model": "whisper-1" } });
    let off = json!({ "input_audio_transcription": null, "voice": "no-such-voice" });
    for session in [on, off] {
        let update = json!({ "type": "session.update", "session": session });
        send(&mut live.client, update).await;
        assert!(soon(live.upstream.recv()).await.unwrap().is_ok());
    }
    let error = json!({ "type": "error", "error": { "message": "invalid voice" } });
    answer(&mut live.upstream, &error).await;
    soon(live.client.next()).await.unwrap().unwrap();
    let audio = STANDARD.encode(vec![0u8; 3 * 48_000]);
    for message in [
        json!({ "type": "input_audio_buffer.append", "audio": audio }),
        json!({ "type": "input_audio_buffer.commit" }),
    ] {
        send(&mut live.client, message).await;
        assert!(soon(live.upstream.recv()).await.unwrap().is_ok());
    }
    // This upstream does not report what a transcript used.
    for kind in [
        "input_audio_buffer.committed",
        "conversation.item.input_audio_transcription.completed",
    ] {
        answer(&mut live.upstream, &json!({ "type": kind, "item_id": "a" })).await;
        soon(live.client.next()).await.unwrap().unwrap();
    }
    drop(live.client);
    let settled = live.budget.settled(2).await;
    let mut bills = settled.iter().filter(|(model, _)| model == "whisper-1");
    let VoiceBill::Usage(usage) = bills.next().unwrap().1.bill else {
        panic!("{settled:?}");
    };
    assert_eq!(usage.audio_input_ms, 3_000);
}

#[tokio::test]
async fn the_older_transcription_field_needs_a_route_too() {
    let mock = Mock::sockets().await;
    let budget = Budget::unlimited();
    let upstreams = [mock.upstream(ProviderKind::LocalLlm)];
    let gateway = gateway_with(&upstreams, &budget, LIMITS, "gpt-realtime-2.1").await;
    let mut client = gateway.connect(REALTIME).await;
    let session = json!({ "input_audio_transcription": { "model": "unlisted" } });
    let update = json!({ "type": "session.update", "session": session });
    send(&mut client, update).await;
    let (_, code, reason) = closed(&mut client).await;
    assert_eq!((code, reason.as_str()), (1008, "model_not_found"));
    upstream_closes(&mut mock.accept().await).await;
}

#[tokio::test]
async fn free_messages_do_not_keep_a_session_open() {
    let limits = VoiceLimits {
        idle_timeout_secs: 2,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let live = Live::open(ProviderKind::Deepgram, DEEPGRAM, budget, limits).await;
    let (mut sink, mut stream) = live.client.split();
    let talk = async {
        loop {
            let message = Message::text(r#"{"type":"KeepAlive"}"#);
            if sink.send(message).await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let end = async {
        loop {
            match stream.next().await {
                Some(Ok(Message::Close(Some(frame)))) => return frame,
                Some(Ok(_)) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    let frame = soon(async {
        tokio::select! {
            frame = end => frame,
            () = talk => unreachable!(),
        }
    })
    .await;
    assert_eq!(frame.reason.as_str(), "idle_timeout");
}

#[tokio::test]
async fn a_session_has_a_longest_time() {
    let limits = VoiceLimits {
        max_session_secs: 1,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::OpenAi, REALTIME, budget, limits).await;
    let (_, code, reason) = closed(&mut live.client).await;
    assert_eq!((code, reason.as_str()), (1001, "session_limit"));
    upstream_closes(&mut live.upstream).await;
}

#[tokio::test]
async fn many_messages_at_once_go_on_slowly() {
    let limits = VoiceLimits {
        max_messages_per_second: 5,
        ..LIMITS
    };
    let budget = Budget::unlimited();
    let mut live = Live::open(ProviderKind::Deepgram, DEEPGRAM, budget, limits).await;
    let start = std::time::Instant::now();
    for _ in 0..12 {
        send(&mut live.client, json!({ "type": "KeepAlive" })).await;
    }
    for _ in 0..12 {
        match soon(live.upstream.recv()).await {
            Some(Ok(ws::Message::Text(_))) => {}
            other => panic!("{other:?}"),
        }
    }
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(1_800), "{took:?}");
}

#[tokio::test]
async fn over_budget_m4a_rejected_before_expensive_aac_decode() {
    fn boxed(name: &str, body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32 + 8).to_be_bytes().to_vec();
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(body);
        out
    }
    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    // 1,000,000 4-byte silent AAC-LC 96 kHz mono samples (~4 MB, ~2.96 hours declared duration).
    let sample_count: u32 = 1_000_000;
    let unit = [0x00u8, 0x00, 0x20, 0x07];
    let ftyp = boxed("ftyp", b"M4A \0\0\0\0");
    let mdat_offset = (ftyp.len() + 8) as u32;
    let mut mdat_body = Vec::with_capacity(sample_count as usize * unit.len());
    for _ in 0..sample_count {
        mdat_body.extend_from_slice(&unit);
    }

    let config = [0x10u8, 0x08]; // AAC-LC 96 kHz mono
    let config_desc = [&[5, config.len() as u8][..], &config].concat();
    let decoder = [
        &[4, 13 + config_desc.len() as u8, 0x40][..],
        &[0; 12],
        &config_desc,
    ]
    .concat();
    let stream = [&[3, 0x80, 3 + decoder.len() as u8, 0, 1, 0][..], &decoder].concat();
    let esds = boxed("esds", &[&[0; 4][..], &stream].concat());
    let entry = boxed("mp4a", &[&[0; 28][..], &esds].concat());
    let table = [
        boxed("stsd", &[words(&[0, 1]), entry].concat()),
        boxed("stts", &words(&[0, 1, sample_count, 1_024])),
        boxed("stsc", &words(&[0, 1, 1, sample_count, 1])),
        boxed("stsz", &words(&[0, unit.len() as u32, sample_count])),
        boxed("stco", &words(&[0, 1, mdat_offset])),
    ];
    let name = [&[0; 8][..], b"soun", &[0; 13]].concat();
    let media = [
        boxed("mdhd", &words(&[0, 0, 0, 96_000, 1, 0])),
        boxed("hdlr", &name),
        boxed("minf", &boxed("stbl", &table.concat())),
    ];
    let mut movie = boxed("mvhd", &words(&[0, 0, 0, 1_000, 1]));
    movie.extend(boxed("trak", &boxed("mdia", &media.concat())));
    let large_m4a = [ftyp, boxed("mdat", &mdat_body), boxed("moov", &movie)].concat();

    let mock = Mock::http(|_| answer_with("application/json", r#"{"text":"ok"}"#)).await;
    let budget = Budget::capped(|usage| usage.audio_input_ms > 60_000);
    let limits = VoiceLimits {
        max_upload_bytes: 8 * 1024 * 1024,
        ..LIMITS
    };
    let gw = gateway_with(
        &[mock.upstream(ProviderKind::OpenAi)],
        &budget,
        limits,
        "whisper-1",
    )
    .await;

    let start = std::time::Instant::now();
    let response = transcribe(&gw, large_m4a, "json").await;
    let elapsed = start.elapsed();

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        mock.seen().is_empty(),
        "over-budget M4A must not reach upstream"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "over-budget 4 MB 1M-sample M4A should be rejected before symphonia decode, took {elapsed:?}"
    );
}

#[tokio::test]
async fn client_disconnect_during_validate_deep_still_settles_budget() {
    fn boxed(name: &str, body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32 + 8).to_be_bytes().to_vec();
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(body);
        out
    }
    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    // Build an M4A with 5,000 4-byte silent samples whose final sample is invalid (missing ID_END),
    // so `validate_deep` runs for ~1s in debug mode and then rejects with `VoiceBill::Nothing`.
    let sample_count: u32 = 5_000;
    let valid_unit = [0x00u8, 0x00, 0x20, 0x07];
    let invalid_unit = [0x00u8, 0x00, 0x20, 0x00]; // missing ID_END
    let ftyp = boxed("ftyp", b"M4A \0\0\0\0");
    let mdat_offset = (ftyp.len() + 8) as u32;
    let mut mdat_body = Vec::with_capacity(sample_count as usize * valid_unit.len());
    for _ in 0..sample_count - 1 {
        mdat_body.extend_from_slice(&valid_unit);
    }
    mdat_body.extend_from_slice(&invalid_unit);

    let config = [0x10u8, 0x08]; // AAC-LC 96 kHz mono
    let config_desc = [&[5, config.len() as u8][..], &config].concat();
    let decoder = [
        &[4, 13 + config_desc.len() as u8, 0x40][..],
        &[0; 12],
        &config_desc,
    ]
    .concat();
    let stream = [&[3, 0x80, 3 + decoder.len() as u8, 0, 1, 0][..], &decoder].concat();
    let esds = boxed("esds", &[&[0; 4][..], &stream].concat());
    let entry = boxed("mp4a", &[&[0; 28][..], &esds].concat());
    let table = [
        boxed("stsd", &[words(&[0, 1]), entry].concat()),
        boxed("stts", &words(&[0, 1, sample_count, 1_024])),
        boxed("stsc", &words(&[0, 1, 1, sample_count, 1])),
        boxed("stsz", &words(&[0, valid_unit.len() as u32, sample_count])),
        boxed("stco", &words(&[0, 1, mdat_offset])),
    ];
    let name = [&[0; 8][..], b"soun", &[0; 13]].concat();
    let media = [
        boxed("mdhd", &words(&[0, 0, 0, 96_000, 1, 0])),
        boxed("hdlr", &name),
        boxed("minf", &boxed("stbl", &table.concat())),
    ];
    let mut movie = boxed("mvhd", &words(&[0, 0, 0, 1_000, 1]));
    movie.extend(boxed("trak", &boxed("mdia", &media.concat())));
    let m4a = [ftyp, boxed("mdat", &mdat_body), boxed("moov", &movie)].concat();

    let mock = Mock::http(|_| answer_with("application/json", r#"{"text":"ok"}"#)).await;
    let budget = Budget::unlimited();
    let limits = VoiceLimits {
        max_upload_bytes: 2 * 1024 * 1024,
        ..LIMITS
    };
    let gw = gateway_with(
        &[mock.upstream(ProviderKind::OpenAi)],
        &budget,
        limits,
        "whisper-1",
    )
    .await;

    let address = gw.address.clone();
    let client_task = tokio::spawn(async move {
        let mut form = reqwest::multipart::Form::new()
            .text("model", "whisper-1")
            .text("response_format", "json");
        form = form.part(
            "file",
            reqwest::multipart::Part::bytes(m4a).file_name("clip.m4a"),
        );
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .no_proxy()
            .build()
            .unwrap();
        let _ = client
            .post(format!("http://{address}/v1/audio/transcriptions"))
            .multipart(form)
            .send()
            .await;
    });

    // Wait until the budget reservation is opened (deep validation is running), then disconnect.
    soon(async {
        while budget.opened().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert_eq!(
        budget.settled_now(),
        0,
        "client should disconnect before deep validation settles"
    );
    client_task.abort();
    let _ = client_task.await;

    // Even though the client disconnected mid-decode, the background task must settle cleanly.
    let settled = budget.settled(1).await;
    assert!(
        matches!(settled[0].1.bill, VoiceBill::Nothing),
        "expected VoiceBill::Nothing, got {:?}",
        settled[0].1.bill
    );
    assert_eq!(budget.dropped(), 0, "budget session must not be dropped");
    assert!(
        mock.seen().is_empty(),
        "invalid M4A must never reach upstream"
    );
}
