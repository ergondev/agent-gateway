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

use crate::audio::AudioClock;
use crate::budget::VoiceUsage;
use crate::error::VoiceError;
use crate::gateway::{to_the_end, Operation, VoiceGateway};
use crate::stream::{add_report, body_error, respond, served, EventScanner, Job, Scanner};
use crate::upstream::{content_type, Upstream};
use crate::usage::{self, millis, seconds, Kind};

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

struct Upload {
    model: String,
    audio: Bytes,
    file_name: String,
    content_type: Option<String>,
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
            match name.trim_end_matches("[]") {
                "file" if file.is_none() => {
                    let file_name = field.file_name().unwrap_or("audio").to_string();
                    let content_type = field.content_type().map(str::to_string);
                    let audio = field.bytes().await.map_err(failed)?;
                    file = Some((audio, file_name, content_type));
                }
                "model" if model.is_none() => model = Some(field.text().await.map_err(failed)?),
                known if FIELDS.contains(&known) => {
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
        let (audio, file_name, content_type) = file.ok_or_else(|| missing("file"))?;
        Ok(Self {
            model: model.ok_or_else(|| missing("model"))?,
            audio,
            file_name,
            content_type,
            fields,
        })
    }

    fn has_field(&self, name: &str, value: &str) -> bool {
        self.fields.iter().any(|(k, v)| k == name && v == value)
    }

    /// Measures the audio. The scan of a large file would block other requests.
    async fn duration(&self) -> Result<Duration, VoiceError> {
        let audio = self.audio.clone();
        let scan = move || {
            let mut clock = AudioClock::sniff(&audio);
            clock.push(&audio);
            clock.elapsed()
        };
        let duration = tokio::task::spawn_blocking(scan).await;
        duration.unwrap_or_default().ok_or_else(|| {
            VoiceError::invalid(
                "the gateway cannot measure this audio file. \
                 Use WAV, MP3, AAC, FLAC, Ogg Opus, WebM or MP4",
            )
        })
    }
}

pub(crate) async fn transcribe(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    let result = serve(&gateway, request).await;
    gateway.respond(result)
}

async fn serve(gateway: &VoiceGateway, request: Request) -> Result<Response, VoiceError> {
    let caller = gateway.admit(&request)?;
    let upload = Upload::read(request).await?;
    let model = upload.model.clone();
    let upstream = gateway.route(Operation::Transcription, &model)?;
    let usage = VoiceUsage {
        audio_input_ms: millis(upload.duration().await?),
        input_bytes: upload.audio.len() as u64,
        ..VoiceUsage::default()
    };
    let plain_text = upload.has_field("response_format", "text");
    let deepgram_result = upstream.provider() == ProviderKind::Deepgram;
    let upstream_request = if deepgram_result {
        deepgram(&upstream, upload, &caller.headers)?
    } else {
        openai(&upstream, upload, &caller.headers)?
    };
    let modality = Operation::Transcription.modality();
    let account = gateway
        .open(&caller, &upstream, &model, modality, usage)
        .await?;
    let max_line_bytes = gateway.limits().max_response_bytes;
    let idle_timeout = gateway.limits().idle_timeout();
    to_the_end(async move {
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
        let (response, usage) = if deepgram_result {
            deepgram_transcript(&body, plain_text, usage)
        } else {
            let usage = openai_usage(&body, usage);
            (Some(respond(content_type, body)), usage)
        };
        account.settle(served(usage)).await;
        response.ok_or_else(|| VoiceError::upstream("the upstream sent an invalid transcript"))
    })
    .await
}

fn openai(
    upstream: &Upstream,
    upload: Upload,
    headers: &HeaderMap,
) -> Result<RequestBuilder, VoiceError> {
    let length = upload.audio.len() as u64;
    let mut file = Part::stream_with_length(upload.audio, length).file_name(upload.file_name);
    if let Some(content_type) = &upload.content_type {
        file = file
            .mime_str(content_type)
            .map_err(|_| VoiceError::invalid("the content type of the file is not valid"))?;
    }
    let path = ["v1", "audio", "transcriptions"];
    let builder = upstream.request(Method::POST, &path, &[], &upload.model, headers)?;
    let mut form = Form::new().text("model", upload.model);
    for (name, value) in upload.fields {
        form = form.text(name, value);
    }
    Ok(builder.multipart(form.part("file", file)))
}

/// Reads the numbers of the provider. A plain transcript has none, so the measured time stays.
fn openai_usage(body: &[u8], mut usage: VoiceUsage) -> VoiceUsage {
    usage.output_bytes = body.len() as u64;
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

fn deepgram(
    upstream: &Upstream,
    upload: Upload,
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
    let content_type = upload
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let path = ["v1", "listen"];
    let builder = upstream.request(Method::POST, &path, &query, &upload.model, headers)?;
    Ok(builder
        .header(CONTENT_TYPE, content_type)
        .body(upload.audio))
}

/// Converts a Deepgram result to the OpenAI format.
fn deepgram_transcript(
    body: &[u8],
    plain_text: bool,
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
        if plain_text {
            let content_type = HeaderValue::from_static("text/plain; charset=utf-8");
            respond(content_type, text.to_string())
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
