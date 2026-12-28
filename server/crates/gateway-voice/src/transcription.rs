//! `POST /v1/audio/transcriptions`: speech to text in the OpenAI format.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::multipart::{Multipart, MultipartError};
use axum::extract::{FromRequest, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::response::Response;
use gateway_core::ProviderKind;
use reqwest::multipart::{Form, Part};
use reqwest::RequestBuilder;
use serde_json::{json, Value};

use crate::audio::{measure_header, validate_deep, AudioClock, FileFormat};
use crate::budget::VoiceUsage;
use crate::error::VoiceError;
use crate::gateway::{to_the_end, Caller, Operation, VoiceGateway};
use crate::stream::{add_report, body_error, in_time, respond, served, EventScanner, Job, Scanner};
use crate::upstream::{content_type, Upstream};
use crate::usage::{self, millis, seconds, Kind};

const PLAIN_TEXT: HeaderValue = HeaderValue::from_static("text/plain; charset=utf-8");

/// Form fields that an OpenAI-compatible server gets unchanged.
const FIELDS: [&str; 10] = [
    "chunking_strategy",
    "include",
    "known_speaker_names",
    "known_speaker_references",
    "language",
    "prompt",
    "response_format",
    "stream",
    "temperature",
    "timestamp_granularities",
];

/// Those of the fields that can have more than one value.
const LISTS: [&str; 4] = [
    "include",
    "known_speaker_names",
    "known_speaker_references",
    "timestamp_granularities",
];

/// Subtitle response format requested by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubtitleKind {
    Srt,
    Vtt,
}

/// What the client wants to get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    /// The provider would not say how long the audio is, so the gateway asks for JSON and gives the
    /// client the text in it.
    Text,
    Subtitles(SubtitleKind),
}

struct Upload {
    model: String,
    audio: Bytes,
    file_name: String,
    fields: Vec<(String, String)>,
}

impl Upload {
    async fn read(request: Request) -> Result<Self, VoiceError> {
        let failed = |error: MultipartError| body_error(error.status(), error.body_text());
        let mut form = Multipart::from_request(request, &())
            .await
            .map_err(|rejection| body_error(rejection.status(), rejection.body_text()))?;
        let mut model = None;
        let mut file = None;
        let mut fields = Vec::new();
        while let Some(field) = form.next_field().await.map_err(failed)? {
            let name = field.name().unwrap_or_default().to_string();
            let is_new = !fields.iter().any(|(earlier, _)| *earlier == name);
            match name.trim_end_matches("[]") {
                "file" if file.is_none() => {
                    let file_name = field.file_name().unwrap_or("audio").to_string();
                    let audio = field.bytes().await.map_err(failed)?;
                    file = Some((audio, file_name));
                }
                "model" if model.is_none() => model = Some(field.text().await.map_err(failed)?),
                list if LISTS.contains(&list) => {
                    fields.push((name, field.text().await.map_err(failed)?));
                }
                _ if FIELDS.contains(&name.as_str()) && is_new => {
                    fields.push((name, field.text().await.map_err(failed)?));
                }
                _ => {
                    return Err(VoiceError::invalid(format!(
                        "form field \"{name}\" is unknown or a duplicate"
                    )));
                }
            }
        }
        let missing = |name| VoiceError::invalid(format!("form field \"{name}\" is missing"));
        let (audio, file_name) = file.ok_or_else(|| missing("file"))?;
        Ok(Self {
            model: model.ok_or_else(|| missing("model"))?,
            audio,
            file_name,
            fields,
        })
    }

    fn format(&self) -> Format {
        let mut fields = self.fields.iter();
        let format = fields.find(|(name, _)| name == "response_format");
        match format.map(|(_, value)| value.as_str()) {
            Some("text") => Format::Text,
            Some("srt") => Format::Subtitles(SubtitleKind::Srt),
            Some("vtt") => Format::Subtitles(SubtitleKind::Vtt),
            _ => Format::Json,
        }
    }

    /// Measures the audio header while holding `caller` (and its concurrency slot) until the
    /// blocking scan finishes, even if the client disconnects.
    async fn measure_header(
        &self,
        caller: Caller,
    ) -> Result<(Caller, FileFormat, Duration), VoiceError> {
        let audio = self.audio.clone();
        let (caller, measured) = tokio::task::spawn_blocking(move || {
            let result = measure_header(&audio);
            (caller, result)
        })
        .await
        .map_err(|_| VoiceError::Internal)?;
        let (file_format, duration) = measured.ok_or_else(|| {
            VoiceError::invalid(
                "the gateway cannot measure this audio file. \
                 Use WAV, MP3, FLAC, or a complete file with AAC (MP4) or Opus (Ogg, WebM)",
            )
        })?;
        Ok((caller, file_format, duration))
    }

    /// Runs deep per-sample AAC validation after budget reservation so over-budget uploads are
    /// rejected with `429` before spending CPU on `symphonia-codec-aac`.
    async fn validate_deep(
        audio: Bytes,
        caller: Caller,
        file_format: FileFormat,
    ) -> Result<(Caller, bool), VoiceError> {
        tokio::task::spawn_blocking(move || {
            let valid = validate_deep(&audio, file_format);
            (caller, valid)
        })
        .await
        .map_err(|_| VoiceError::Internal)
    }
}

pub(crate) async fn transcribe(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    let result = serve(&gateway, request).await;
    gateway.respond(result)
}

async fn serve(gateway: &VoiceGateway, request: Request) -> Result<Response, VoiceError> {
    let caller = gateway.admit(&request)?;
    let limit = gateway.limits().request_timeout();
    let upload = in_time(limit, Upload::read(request)).await?;
    let model = upload.model.clone();
    let upstream = gateway.route(Operation::Transcription, &model)?;
    let (caller, file_format, duration) = upload.measure_header(caller).await?;
    let usage = VoiceUsage {
        audio_input_ms: millis(duration),
        input_bytes: upload.audio.len() as u64,
        ..VoiceUsage::default()
    };
    let format = upload.format();
    let deepgram_result = upstream.provider() == ProviderKind::Deepgram;
    let audio_for_validation = upload.audio.clone();
    let upstream_request = if deepgram_result {
        deepgram(&upstream, upload, file_format, &caller.headers)?
    } else {
        openai(&upstream, upload, file_format, &caller.headers)?
    };
    let modality = Operation::Transcription.modality();
    let mut account = gateway
        .open(&caller, &upstream, &model, modality, usage)
        .await?;
    account.record_raw_request(Some("application/octet-stream"), &audio_for_validation);
    let max_line_bytes = gateway.limits().max_response_bytes;
    let idle_timeout = gateway.limits().idle_timeout();
    let drain = gateway.drain();
    to_the_end(async move {
        let (caller, valid) =
            match Upload::validate_deep(audio_for_validation, caller, file_format).await {
                Ok(result) => result,
                Err(error) => {
                    account.settle(error.report()).await;
                    return Err(error);
                }
            };
        if !valid {
            let error = VoiceError::invalid(
                "the gateway cannot measure this audio file. \
                 Use WAV, MP3, FLAC, or a complete file with AAC (MP4) or Opus (Ogg, WebM)",
            );
            account.settle(error.report()).await;
            return Err(error);
        }
        let answer = match upstream.send(upstream_request).await {
            Ok(answer) => answer,
            Err(error) => {
                account.settle(error.report()).await;
                return Err(error);
            }
        };
        let content_type = content_type(&answer);
        if content_type.as_bytes().starts_with(b"text/event-stream") {
            let kinds = (Kind::Audio, Kind::Text);
            let scanner = EventScanner::new(AudioClock::unknown(), kinds, max_line_bytes);
            let job = Job {
                caller,
                upstream: Arc::clone(&upstream),
                account,
                usage,
                scanner: Scanner::Events(scanner),
                idle_timeout,
                drain,
            };
            return Ok(respond(content_type, job.body(answer)));
        }
        let body = match upstream.read_all(answer).await {
            Ok(body) => body,
            Err(error) => {
                account.settle(error.report()).await;
                return Err(error);
            }
        };
        account.record_raw_response_chunk(content_type.to_str().ok(), &body);
        let (response, usage) = if deepgram_result {
            deepgram_transcript(&body, format, usage)
        } else {
            let usage = openai_usage(&body, format, usage);
            let (body, content_type) = hide_transcript_error(&upstream, body, content_type, format);
            let response = match format {
                Format::Text => plain_transcript(&body),
                Format::Json | Format::Subtitles(_) => Some(respond(content_type, body)),
            };
            (response, usage)
        };
        account.settle(served(usage)).await;
        response.ok_or_else(|| VoiceError::upstream("the upstream sent an invalid transcript"))
    })
    .await
}

/// Takes the text out of a JSON transcript. The API ends a plain transcript with a line break.
fn plain_transcript(body: &[u8]) -> Option<Response> {
    let transcript: Value = serde_json::from_slice(body).ok()?;
    let text = transcript["text"].as_str()?;
    Some(respond(PLAIN_TEXT, format!("{text}\n")))
}

/// Replaces error bodies returned with HTTP 200 by a self-hosted upstream.
///
/// Invalid UTF-8 is always hidden. Subtitle responses only pass through when they parse cleanly as
/// the requested WebVTT or SRT document via [`parse_subtitles`]. JSON responses only pass through
/// when they are valid JSON objects containing a string `"text"` field and no non-null `"error"`
/// or `"detail"` field.
fn hide_transcript_error(
    upstream: &Upstream,
    body: Vec<u8>,
    content_type: HeaderValue,
    format: Format,
) -> (Vec<u8>, HeaderValue) {
    if !upstream.is_self_hosted() {
        return (body, content_type);
    }
    let json_response = |error: String| {
        (
            error.into_bytes(),
            HeaderValue::from_static("application/json"),
        )
    };
    let text = match std::str::from_utf8(&body) {
        Ok(text) => text,
        Err(_) => {
            return json_response(upstream.hide_raw_error(&String::from_utf8_lossy(&body)));
        }
    };
    let hidden = match format {
        Format::Json => match serde_json::from_str::<Value>(text) {
            Ok(value) => upstream.hide_error(text).or_else(|| {
                (!is_valid_json_transcript(&value)).then(|| upstream.hide_raw_error(text))
            }),
            Err(_) => Some(upstream.hide_raw_error(text)),
        },
        Format::Subtitles(kind) => parse_subtitles(text, kind)
            .is_none()
            .then(|| upstream.hide_raw_error(text)),
        Format::Text => None,
    };
    match hidden {
        Some(error) => json_response(error),
        None => (body, content_type),
    }
}

/// Strict format-specific subtitle parser shared by both response validation and billing.
///
/// Returns `Some(max_end_ms)` when `text` is a syntactically valid document of `kind`, skipping
/// cue body text lines so caption text (e.g. `2025 --> 2026`) is never parsed as a timestamp.
/// Returns `None` for invalid headers, malformed timestamps, non-cue error blocks, or invalid
/// WebVTT cue settings.
fn parse_subtitles(text: &str, kind: SubtitleKind) -> Option<u64> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    match kind {
        SubtitleKind::Vtt => parse_webvtt(text),
        SubtitleKind::Srt => parse_srt(text),
    }
}

fn split_subtitle_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&text[start..i]);
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&text[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn parse_webvtt(text: &str) -> Option<u64> {
    // WebVTT magic: must begin with "WEBVTT" followed immediately by EOF, ' ', '\t', '\r', or '\n'.
    let rest_after_magic = text.strip_prefix("WEBVTT")?;
    if let Some(first) = rest_after_magic.as_bytes().first() {
        if !matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            return None;
        }
    }

    let lines = split_subtitle_lines(text);
    let first_line = *lines.first()?;
    if first_line.contains("-->") {
        return None;
    }

    // Consume optional header metadata lines (e.g. `Kind: captions`) until the first blank line.
    let mut idx = 1usize;
    while idx < lines.len() && !lines[idx].is_empty() {
        let header_line = lines[idx];
        if header_line.contains("-->") {
            return None;
        }
        let (key, _) = header_line.split_once(':')?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        idx += 1;
    }

    // Parse blank-line-separated blocks.
    let mut max_end_ms = 0u64;
    while idx < lines.len() {
        while idx < lines.len() && lines[idx].is_empty() {
            idx += 1;
        }
        if idx >= lines.len() {
            break;
        }
        let block_start = idx;
        while idx < lines.len() && !lines[idx].is_empty() {
            idx += 1;
        }
        let block = &lines[block_start..idx];
        let head = block[0];
        if head == "NOTE" || head.starts_with("NOTE ") || head.starts_with("NOTE\t") {
            continue;
        }
        if head == "STYLE" {
            if block.iter().any(|line| line.contains("-->")) {
                return None;
            }
            continue;
        }
        if head == "REGION" {
            for &line in &block[1..] {
                if line.contains("-->") {
                    return None;
                }
                let (key, _) = line.split_once(':')?;
                if key.is_empty()
                    || !key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return None;
                }
            }
            continue;
        }
        if let Some(end_ms) = parse_vtt_timing_line(head) {
            max_end_ms = max_end_ms.max(end_ms);
        } else if block.len() >= 2 && !head.contains("-->") {
            let end_ms = parse_vtt_timing_line(block[1])?;
            max_end_ms = max_end_ms.max(end_ms);
        } else {
            return None;
        }
    }
    Some(max_end_ms)
}

fn parse_srt(text: &str) -> Option<u64> {
    let lines = split_subtitle_lines(text);
    let mut idx = 0usize;
    let mut cue_count = 0usize;
    let mut max_end_ms = 0u64;

    while idx < lines.len() {
        while idx < lines.len() && lines[idx].is_empty() {
            idx += 1;
        }
        if idx >= lines.len() {
            break;
        }
        let block_start = idx;
        while idx < lines.len() && !lines[idx].is_empty() {
            idx += 1;
        }
        let block = &lines[block_start..idx];
        let end_ms = if is_srt_sequence_number(block[0]) {
            if block.len() < 2 {
                return None;
            }
            parse_srt_timing_line(block[1])?
        } else {
            parse_srt_timing_line(block[0])?
        };
        cue_count += 1;
        max_end_ms = max_end_ms.max(end_ms);
    }
    (cue_count > 0).then_some(max_end_ms)
}

fn is_srt_sequence_number(line: &str) -> bool {
    !line.is_empty()
        && line.bytes().all(|b| b.is_ascii_digit())
        && line.parse::<u64>().is_ok_and(|n| n >= 1)
}

fn parse_vtt_timing_line(line: &str) -> Option<u64> {
    let (left, right) = line.split_once("-->")?;
    if right.contains("-->") {
        return None;
    }
    let start_ms = parse_subtitle_timestamp(left.trim_matches([' ', '\t']), '.')?;
    let mut tokens = right.split([' ', '\t']).filter(|token| !token.is_empty());
    let end_token = tokens.next()?;
    let end_ms = parse_subtitle_timestamp(end_token, '.')?;
    if start_ms > end_ms {
        return None;
    }
    for setting in tokens {
        if !is_valid_vtt_cue_setting(setting) {
            return None;
        }
    }
    Some(end_ms)
}

fn parse_srt_timing_line(line: &str) -> Option<u64> {
    let (left, right) = line.split_once("-->")?;
    let start_ms = parse_subtitle_timestamp(left.trim_matches([' ', '\t']), ',')?;
    // SRT forbids arbitrary trailing non-whitespace text after the end timestamp.
    let end_ms = parse_subtitle_timestamp(right.trim_matches([' ', '\t']), ',')?;
    (start_ms <= end_ms).then_some(end_ms)
}

fn is_valid_vtt_cue_setting(token: &str) -> bool {
    let Some((name, value)) = token.split_once(':') else {
        return false;
    };
    match name {
        "vertical" => matches!(value, "rl" | "lr"),
        "line" => {
            let (pos, align) = match value.split_once(',') {
                Some((p, a)) => (p, Some(a)),
                None => (value, None),
            };
            let pos_ok = pos == "auto" || is_valid_vtt_percentage(pos) || is_valid_signed_int(pos);
            let align_ok = align.is_none_or(|a| matches!(a, "start" | "center" | "end"));
            pos_ok && align_ok
        }
        "position" => {
            let (pct, align) = match value.split_once(',') {
                Some((p, a)) => (p, Some(a)),
                None => (value, None),
            };
            let align_ok = align.is_none_or(|a| matches!(a, "line-left" | "center" | "line-right"));
            is_valid_vtt_percentage(pct) && align_ok
        }
        "size" => is_valid_vtt_percentage(value),
        "align" => matches!(
            value,
            "start" | "center" | "end" | "left" | "right" | "middle"
        ),
        "region" => {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }
        _ => false,
    }
}

fn is_valid_vtt_percentage(value: &str) -> bool {
    let Some(num) = value.strip_suffix('%') else {
        return false;
    };
    let (int_part, frac_part) = match num.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (num, None),
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(whole) = int_part.parse::<u64>() else {
        return false;
    };
    if whole > 100 {
        return false;
    }
    if let Some(frac) = frac_part {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if whole == 100 && !frac.bytes().all(|b| b == b'0') {
            return false;
        }
    }
    true
}

fn is_valid_signed_int(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn parse_subtitle_timestamp(token: &str, expected_sep: char) -> Option<u64> {
    let (time, frac) = token.split_once(expected_sep)?;
    if frac.len() != 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ms: u64 = frac.parse().ok()?;
    let parts: Vec<&str> = time.split(':').collect();
    let (hours, mins_str, secs_str) = match parts.as_slice() {
        [h, m, s] => {
            if h.len() < 2 || !h.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (h.parse::<u64>().ok()?, *m, *s)
        }
        [m, s] if expected_sep == '.' => (0u64, *m, *s),
        _ => return None,
    };
    if mins_str.len() != 2 || !mins_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if secs_str.len() != 2 || !secs_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mins: u64 = mins_str.parse().ok()?;
    let secs: u64 = secs_str.parse().ok()?;
    if mins >= 60 || secs >= 60 {
        return None;
    }
    hours
        .checked_mul(3_600)?
        .checked_add(mins.checked_mul(60)?)?
        .checked_add(secs)?
        .checked_mul(1_000)?
        .checked_add(ms)
}

fn is_valid_json_transcript(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.get("error").is_some_and(|value| !value.is_null())
        || obj.get("detail").is_some_and(|value| !value.is_null())
    {
        return false;
    }
    obj.get("text").is_some_and(Value::is_string)
}

fn openai(
    upstream: &Upstream,
    upload: Upload,
    file_format: FileFormat,
    headers: &HeaderMap,
) -> Result<RequestBuilder, VoiceError> {
    let length = upload.audio.len() as u64;
    let file = Part::stream_with_length(upload.audio, length)
        .file_name(upload.file_name)
        .mime_str(file_format.mime())
        .map_err(|_| VoiceError::Internal)?;
    let path = ["v1", "audio", "transcriptions"];
    let builder = upstream.request(Method::POST, &path, &[], &upload.model, headers)?;
    let mut form = Form::new().text("model", upload.model);
    for (name, mut value) in upload.fields {
        if (name.as_str(), value.as_str()) == ("response_format", "text") {
            value = "json".to_string();
        }
        form = form.text(name, value);
    }
    Ok(builder.multipart(form.part("file", file)))
}

/// Reads the numbers of the provider. The measured time stays when there are none.
fn openai_usage(body: &[u8], format: Format, mut usage: VoiceUsage) -> VoiceUsage {
    usage.output_bytes = body.len() as u64;
    if let Format::Subtitles(kind) = format {
        let end = subtitle_end_ms(body, kind);
        usage.audio_input_ms = usage.audio_input_ms.max(end);
        return usage;
    }
    let transcript: Value = serde_json::from_slice(body).unwrap_or_default();
    let report = usage::openai(&transcript["usage"], Kind::Audio, Kind::Text);
    // `verbose_json` has the duration, and not always a usage object.
    let duration = transcript["duration"].as_f64().and_then(seconds);
    let report = report.or(duration.map(|duration| VoiceUsage {
        audio_input_ms: millis(duration),
        ..VoiceUsage::default()
    }));
    add_report(&mut usage, report.unwrap_or_default());
    usage
}

/// The end of the last subtitle cue in milliseconds using the unified strict parser.
/// Returns `0` for non-UTF-8 or invalid subtitle documents.
fn subtitle_end_ms(body: &[u8], kind: SubtitleKind) -> u64 {
    std::str::from_utf8(body)
        .ok()
        .and_then(|text| parse_subtitles(text, kind))
        .unwrap_or(0)
}

fn deepgram(
    upstream: &Upstream,
    upload: Upload,
    file_format: FileFormat,
    headers: &HeaderMap,
) -> Result<RequestBuilder, VoiceError> {
    let mut query = vec![
        ("model".to_string(), upload.model.clone()),
        ("smart_format".to_string(), "true".to_string()),
    ];
    for (name, value) in upload.fields {
        match (name.as_str(), value.as_str()) {
            ("language", _) => query.push((name, value)),
            ("response_format", "json" | "text") => {}
            _ => {
                return Err(VoiceError::invalid(format!(
                    "this model does not support {name}={value}"
                )));
            }
        }
    }
    let path = ["v1", "listen"];
    let builder = upstream.request(Method::POST, &path, &query, &upload.model, headers)?;
    Ok(builder
        // The provider would take a JSON body for the address of a file.
        .header(CONTENT_TYPE, file_format.mime())
        .body(upload.audio))
}

/// Converts a Deepgram result to the OpenAI format.
fn deepgram_transcript(
    body: &[u8],
    format: Format,
    mut usage: VoiceUsage,
) -> (Option<Response>, VoiceUsage) {
    usage.output_bytes = body.len() as u64;
    let result: Value = serde_json::from_slice(body).unwrap_or_default();
    let duration = &result["metadata"]["duration"];
    if let Some(duration) = duration.as_f64().and_then(seconds) {
        usage.audio_input_ms = millis(duration);
    }
    let text = result["results"]["channels"][0]["alternatives"][0]["transcript"].as_str();
    let response = text.map(|text| {
        if format == Format::Text {
            respond(PLAIN_TEXT, text.to_string())
        } else {
            let usage = json!({ "type": "duration", "seconds": duration });
            let body = json!({ "text": text, "usage": usage });
            respond(
                HeaderValue::from_static("application/json"),
                body.to_string(),
            )
        }
    });
    (response, usage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtitles_show_the_least_length() {
        for (kind, subtitles, milliseconds) in [
            (
                SubtitleKind::Srt,
                "1\n00:00:01,000 --> 00:00:02,500\nHi\n\n2\n01:00:03,000 --> 01:00:04,250\nyou",
                3_604_250,
            ),
            (
                SubtitleKind::Vtt,
                "WEBVTT\n\n00:01.000 --> 01:02.500 align:start\nHi --> there\n",
                62_500,
            ),
            // Caption body text like `2025 --> 2026` must never be billed as a timestamp.
            (
                SubtitleKind::Vtt,
                "WEBVTT\n\n00:00:00.000 --> 00:00:03.132\n2025 --> 2026\n",
                3_132,
            ),
            (
                SubtitleKind::Srt,
                "1\n00:00:00,000 --> 00:00:03,132\n2025 --> 2026\n",
                3_132,
            ),
            // Malformed timestamps like `00:60:00.000` must never be billed.
            (
                SubtitleKind::Vtt,
                "WEBVTT\n\n00:00:00.000 --> 00:60:00.000\nBad minutes\n",
                0,
            ),
            (
                SubtitleKind::Srt,
                "1\n00:00:00,000 --> 00:60:00,000\nBad minutes\n",
                0,
            ),
            (SubtitleKind::Srt, "no time --> at all", 0),
            (SubtitleKind::Vtt, "no time --> at all", 0),
            (SubtitleKind::Srt, "", 0),
            (SubtitleKind::Vtt, "", 0),
        ] {
            let end = subtitle_end_ms(subtitles.as_bytes(), kind);
            assert_eq!(end, milliseconds, "{kind:?}: {subtitles}");
        }
    }

    #[test]
    fn self_hosted_http_200_json_error_is_hidden() {
        let config = gateway_core::UpstreamConfig {
            name: "local-stt".to_string(),
            provider: ProviderKind::LocalLlm,
            track: gateway_core::Track::DirectHttp,
            credential_kind: gateway_core::CredentialKind::Local,
            auth_mode: None,
            api_key: None,
            base_url: Some("http://10.0.0.7:8080".to_string()),
            headers: Default::default(),
            enabled: true,
        };
        let limits = crate::config::VoiceLimits {
            max_request_bytes: 1,
            max_upload_bytes: 1,
            max_response_bytes: 1,
            max_frame_bytes: 1,
            max_message_bytes: 1,
            max_concurrent: 1,
            max_concurrent_per_app: 1,
            connect_timeout_secs: 1,
            response_timeout_secs: 1,
            idle_timeout_secs: 1,
            request_timeout_secs: 1,
            max_session_secs: 1,
            max_messages_per_second: 1,
            budget_step_secs: 1,
        };
        let voice = crate::config::VoiceConfig {
            limits,
            routes: Vec::new(),
            public_headers: Vec::new(),
            allow_local_upstreams_for_tests: false,
        };
        let upstream = Upstream::new(&config, &voice).unwrap();
        let internal = r#"{"error":{"message":"dial tcp 10.0.0.5:9000: refused"}}"#;

        for format in [
            Format::Json,
            Format::Subtitles(SubtitleKind::Srt),
            Format::Subtitles(SubtitleKind::Vtt),
        ] {
            let (body, content_type) = hide_transcript_error(
                &upstream,
                internal.as_bytes().to_vec(),
                HeaderValue::from_static("text/vtt"),
                format,
            );
            let shown = String::from_utf8(body).unwrap();
            assert!(!shown.contains("10.0.0.5"), "{format:?}: {shown}");
            assert!(
                shown.contains("the log of the gateway has the details"),
                "{format:?}: {shown}"
            );
            assert_eq!(content_type, HeaderValue::from_static("application/json"));
        }

        let vtt = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello world\n";
        let (body, content_type) = hide_transcript_error(
            &upstream,
            vtt.as_bytes().to_vec(),
            HeaderValue::from_static("text/vtt"),
            Format::Subtitles(SubtitleKind::Vtt),
        );
        assert_eq!(body, vtt.as_bytes());
        assert_eq!(content_type, HeaderValue::from_static("text/vtt"));

        let transcript = r#"{"text":"Hello world","duration":2.0}"#;
        let (body, content_type) = hide_transcript_error(
            &upstream,
            transcript.as_bytes().to_vec(),
            HeaderValue::from_static("application/json"),
            Format::Json,
        );
        assert_eq!(body, transcript.as_bytes());
        assert_eq!(content_type, HeaderValue::from_static("application/json"));
    }

    #[test]
    fn hide_transcript_error_covers_m5_sibling_gaps() {
        let config = gateway_core::UpstreamConfig {
            name: "local-stt".to_string(),
            provider: ProviderKind::LocalLlm,
            track: gateway_core::Track::DirectHttp,
            credential_kind: gateway_core::CredentialKind::Local,
            auth_mode: None,
            api_key: None,
            base_url: Some("http://10.0.0.7:8080".to_string()),
            headers: Default::default(),
            enabled: true,
        };
        let limits = crate::config::VoiceLimits {
            max_request_bytes: 1,
            max_upload_bytes: 1,
            max_response_bytes: 1,
            max_frame_bytes: 1,
            max_message_bytes: 1,
            max_concurrent: 1,
            max_concurrent_per_app: 1,
            connect_timeout_secs: 1,
            response_timeout_secs: 1,
            idle_timeout_secs: 1,
            request_timeout_secs: 1,
            max_session_secs: 1,
            max_messages_per_second: 1,
            budget_step_secs: 1,
        };
        let voice = crate::config::VoiceConfig {
            limits,
            routes: Vec::new(),
            public_headers: Vec::new(),
            allow_local_upstreams_for_tests: false,
        };
        let upstream = Upstream::new(&config, &voice).unwrap();
        let host = "dial tcp 10.42.0.17:8000 (stt.voice.svc.cluster.local): refused";
        let j = format!(r#"{{"error":{{"message":"{host}"}}}}"#);
        let mut bad_utf8 = format!(r#"{{"error":{{"message":"{host} "#).into_bytes();
        bad_utf8.extend([0xe9]);
        bad_utf8.extend(br#""}}"#);
        let mut bom_json = vec![0xef, 0xbb, 0xbf];
        bom_json.extend(j.as_bytes());
        let two_docs = format!("{j}\n{j}").into_bytes();

        let assert_hidden = |name: &str, body: &[u8], format: Format| {
            let (out, ct) = hide_transcript_error(
                &upstream,
                body.to_vec(),
                HeaderValue::from_static("application/json"),
                format,
            );
            let shown = String::from_utf8(out).expect("hidden error must be valid UTF-8");
            assert!(
                !shown.contains("10.42"),
                "{name} ({format:?}): leaked {shown}"
            );
            assert!(
                shown.contains("the log of the gateway has the details"),
                "{name} ({format:?}): unexpected {shown}"
            );
            assert_eq!(ct, HeaderValue::from_static("application/json"));
        };

        // Invalid UTF-8 is always hidden.
        for format in [
            Format::Json,
            Format::Subtitles(SubtitleKind::Srt),
            Format::Subtitles(SubtitleKind::Vtt),
        ] {
            assert_hidden("bad_utf8", &bad_utf8, format);
        }

        // Subtitles must parse strictly as the requested WebVTT or SRT format.
        for (name, body) in [
            ("plain", host.as_bytes()),
            ("bom_json", bom_json.as_slice()),
            ("two_docs", two_docs.as_slice()),
            ("empty", b""),
            ("html_comment", b"<html><!-- error 10.0.0.1 --></html>"),
            (
                "webvtt_no_sep",
                b"WEBVTTtest\n\n00:01.000 --> 00:02.000\nHi",
            ),
            ("webvtt_error_concat", b"WEBVTTdial tcp 10.42.0.17:8000"),
            (
                "error_before_srt_cue",
                b"dial tcp 10.42.0.17:8000\n\n1\n00:00:01,000 --> 00:00:02,000\nHi\n",
            ),
            (
                "srt_trailing_junk",
                b"1\n00:00:01,000 --> 00:00:02,000 dial tcp 10.42.0.17:8000\nHi\n",
            ),
            (
                "vtt_invalid_setting",
                b"WEBVTT\n\n00:01.000 --> 00:02.000 dial:10.42.0.17\nHi\n",
            ),
        ] {
            assert_hidden(name, body, Format::Subtitles(SubtitleKind::Srt));
            assert_hidden(name, body, Format::Subtitles(SubtitleKind::Vtt));
        }

        let bom_vtt = "\u{feff}WEBVTT\n\n00:01.000 --> 00:02.000\nHello error\n";
        let (out, ct) = hide_transcript_error(
            &upstream,
            bom_vtt.as_bytes().to_vec(),
            HeaderValue::from_static("text/vtt"),
            Format::Subtitles(SubtitleKind::Vtt),
        );
        assert_eq!(out, bom_vtt.as_bytes());
        assert_eq!(ct, HeaderValue::from_static("text/vtt"));

        let srt = "1\n00:00:01,000 --> 00:00:02,000\nHello\n";
        let (out, ct) = hide_transcript_error(
            &upstream,
            srt.as_bytes().to_vec(),
            HeaderValue::from_static("text/plain"),
            Format::Subtitles(SubtitleKind::Srt),
        );
        assert_eq!(out, srt.as_bytes());
        assert_eq!(ct, HeaderValue::from_static("text/plain"));

        // JSON/verbose_json hides bare strings, arrays, detail/error objects, non-JSON, and missing text.
        for (name, body) in [
            ("json_string", format!(r#""{host}""#)),
            ("json_array", format!(r#"[{{"msg":"{host}"}}]"#)),
            (
                "detail_list",
                format!(r#"{{"detail":[{{"msg":"{host}"}}]}}"#),
            ),
            ("detail_str", format!(r#"{{"detail":"{host}"}}"#)),
            ("message_only", format!(r#"{{"message":"{host}"}}"#)),
            ("plain", host.to_string()),
            ("bom_json", String::from_utf8(bom_json).unwrap()),
            ("two_docs", String::from_utf8(two_docs).unwrap()),
        ] {
            assert_hidden(name, body.as_bytes(), Format::Json);
        }

        // Valid JSON transcript with `"error": null` passes through unchanged.
        let ok = br#"{"text":"hello","error":null}"#;
        let (out, _) = hide_transcript_error(
            &upstream,
            ok.to_vec(),
            HeaderValue::from_static("application/json"),
            Format::Json,
        );
        assert_eq!(out, ok);
    }

    #[test]
    fn subtitle_cue_validation_is_strict() {
        for invalid_srt in [
            "00:01 --> 00:02\nhello",
            "0:1.2 --> 3:4.5\nhello",
            "00:60:00,000 --> 00:61:00,000\nhello",
            "00:00:60,000 --> 00:01:00,000\nhello",
            "00:00:05,000 --> 00:00:02,000\nreversed",
            "00:01,000 --> 00:02,000\nsrt missing hours",
            "00:00:01,000 --> 00:00:02.000\nmixed sep",
            "00:00:01,00 --> 00:00:02,00\ntwo digit ms",
            "0:00:01,000 --> 0:00:02,000\none digit hour",
            "00:00:01.000 --> 00:00:02.000\ndot sep in srt",
            "1\n00:00:01,000 --> 00:00:02,000 trailing junk\nhello",
            "error text\n\n1\n00:00:01,000 --> 00:00:02,000\nhello",
            "0\n00:00:01,000 --> 00:00:02,000\nzero index",
            "<html><!-- error 10.0.0.1 --></html>",
        ] {
            assert_eq!(
                parse_subtitles(invalid_srt, SubtitleKind::Srt),
                None,
                "SRT should reject: {invalid_srt:?}"
            );
        }

        for invalid_vtt in [
            "WEBVTTtest",
            "WEBVTTdial tcp 10.0.0.1",
            "  WEBVTT\n\n00:01.000 --> 00:02.000\nleading spaces",
            "00:01.000 --> 00:02.000\nmissing header",
            "WEBVTT\n\n00:00:60.000 --> 00:01:00.000\nbad seconds",
            "WEBVTT\n\n00:60:00.000 --> 00:61:00.000\nbad minutes",
            "WEBVTT\n\n00:05.000 --> 00:02.000\nreversed",
            "WEBVTT\n\n00:00:01,000 --> 00:00:02,000\ncomma sep in vtt",
            "WEBVTT\n\n00:01.000 --> 00:02.000 bad:setting\ninvalid setting",
            "WEBVTT\n\n00:01.000 --> 00:02.000 align:bogus\ninvalid align",
            "WEBVTT\n\n00:01.000 --> 00:02.000 size:101%\nover 100 pct",
            "WEBVTT\n\n00:01.000 --> 00:02.000 trailing_junk\njunk token",
            "WEBVTT\n\ndial tcp 10.0.0.1\n\n00:01.000 --> 00:02.000\nerror before cue",
            "<html><!-- error 10.0.0.1 --></html>",
        ] {
            assert_eq!(
                parse_subtitles(invalid_vtt, SubtitleKind::Vtt),
                None,
                "VTT should reject: {invalid_vtt:?}"
            );
        }

        for (valid_srt, expected_ms) in [
            ("1\n00:00:01,000 --> 00:00:02,500\nHello", 2_500),
            ("1\r\n00:00:01,000 --> 00:00:02,500\r\nHello\r\n", 2_500),
            ("\u{feff}1\n00:00:01,000 --> 00:00:02,500\nHello", 2_500),
            (
                "100:00:01,000 --> 100:00:02,500\nLong recording",
                360_002_500,
            ),
            ("1\n00:00:00,000 --> 00:00:03,132\n2025 --> 2026\n", 3_132),
        ] {
            assert_eq!(
                parse_subtitles(valid_srt, SubtitleKind::Srt),
                Some(expected_ms),
                "SRT should accept: {valid_srt:?}"
            );
        }

        for (valid_vtt, expected_ms) in [
            ("WEBVTT", 0),
            ("WEBVTT\n", 0),
            ("WEBVTT - Transcript\nKind: captions\nLanguage: en\n\n00:01.000 --> 01:02.500 align:start position:10%,line-left size:80% line:50%,center vertical:rl region:r1\nHello", 62_500),
            ("\u{feff}WEBVTT\n\nNOTE comment block\n\ncue-1\n00:00:01.000 --> 00:00:02.000\n2025 --> 2026\n", 2_000),
        ] {
            assert_eq!(
                parse_subtitles(valid_vtt, SubtitleKind::Vtt),
                Some(expected_ms),
                "VTT should accept: {valid_vtt:?}"
            );
        }
    }
}
