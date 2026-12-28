//! `POST /v1/audio/speech`: text to speech in the OpenAI format.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::response::Response;
use gateway_core::ProviderKind;
use reqwest::RequestBuilder;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audio::{elevenlabs_clock, AudioClock, RawAudio};
use crate::budget::{VoiceBill, VoiceUsage};
use crate::error::VoiceError;
use crate::gateway::{to_the_end, Operation, VoiceGateway};
use crate::stream::{read_json, respond, EventScanner, Job, Scanner};
use crate::upstream::{content_type, Upstream};
use crate::usage::Kind;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SpeechRequest {
    model: String,
    input: String,
    voice: Voice,
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    speed: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_format: Option<StreamFormat>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum Voice {
    Name(String),
    Custom { id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum StreamFormat {
    Sse,
    Audio,
}

pub(crate) async fn speech(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    let result = serve(&gateway, request).await;
    gateway.respond(result)
}

async fn serve(gateway: &VoiceGateway, request: Request) -> Result<Response, VoiceError> {
    let caller = gateway.admit(&request)?;
    let limit = gateway.limits().request_timeout();
    let request: SpeechRequest = read_json(request, limit).await?;
    if request.input.is_empty() {
        return Err(VoiceError::invalid("input must not be empty"));
    }
    let upstream = gateway.route(Operation::Speech, &request.model)?;
    let (upstream_request, clock) = match upstream.provider() {
        ProviderKind::ElevenLabs => elevenlabs(&upstream, &request, &caller.headers)?,
        ProviderKind::Deepgram => deepgram(&upstream, &request, &caller.headers)?,
        _ => openai(&upstream, &request, &caller.headers)?,
    };
    let usage = VoiceUsage {
        tts_characters: request.input.chars().count() as u64,
        input_bytes: request.input.len() as u64,
        ..VoiceUsage::default()
    };
    let modality = Operation::Speech.modality();
    let mut account = gateway
        .open(&caller, &upstream, &request.model, modality, usage)
        .await?;
    if let Ok(raw_req) = serde_json::to_vec(&request) {
        account.record_raw_request(Some("application/json"), &raw_req);
    }
    let max_line_bytes = gateway.limits().max_response_bytes;
    let idle_timeout = gateway.limits().idle_timeout();
    let drain = gateway.drain();
    to_the_end(async move {
        let answer = tokio::select! {
            biased;
            () = drain.wait_for_stopped() => {
                let error = VoiceError::Draining {
                    retry_after_secs: 0,
                };
                // The provider may have already received and billed the in-flight POST.
                let mut report = error.report();
                report.bill = VoiceBill::Unknown;
                account.settle(report).await;
                return Err(error);
            }
            result = upstream.send(upstream_request) => match result {
                Ok(answer) => answer,
                Err(error) => {
                    account.settle(error.report()).await;
                    return Err(error);
                }
            },
        };
        let content_type = content_type(&answer);
        let scanner = match Content::of(&content_type) {
            Some(Content::Events) => {
                let kinds = (Kind::Text, Kind::Audio);
                Scanner::Events(EventScanner::new(clock, kinds, max_line_bytes))
            }
            Some(Content::Audio) => Scanner::Audio(clock),
            None => {
                let error = VoiceError::upstream("the upstream answered without audio");
                account.settle(error.report()).await;
                return Err(error);
            }
        };
        let job = Job {
            caller,
            upstream: Arc::clone(&upstream),
            account,
            usage,
            scanner,
            idle_timeout,
            drain,
        };
        Ok(respond(content_type, job.body(answer)))
    })
    .await
}

enum Content {
    Audio,
    Events,
}

impl Content {
    /// Any other content is an error text or a page, and not speech.
    fn of(content_type: &HeaderValue) -> Option<Self> {
        let name = content_type.to_str().ok()?.split(';').next()?.trim();
        match name.to_ascii_lowercase().as_str() {
            "text/event-stream" => Some(Self::Events),
            // Self-hosted servers use these names for audio.
            "application/octet-stream" | "application/ogg" | "binary/octet-stream" => {
                Some(Self::Audio)
            }
            name => name.starts_with("audio/").then_some(Self::Audio),
        }
    }
}

fn openai(
    upstream: &Upstream,
    request: &SpeechRequest,
    headers: &HeaderMap,
) -> Result<(RequestBuilder, AudioClock), VoiceError> {
    let clock = match request.response_format.as_deref() {
        None | Some("mp3") => AudioClock::mp3(),
        Some("opus") => AudioClock::ogg_opus(),
        Some("aac") => AudioClock::aac(),
        Some("wav") => AudioClock::wav(),
        Some("pcm") => AudioClock::raw(RawAudio::pcm16(24_000)),
        Some(other) => return Err(unknown_format(other)),
    };
    let path = ["v1", "audio", "speech"];
    let builder = upstream.request(Method::POST, &path, &[], &request.model, headers)?;
    Ok((builder.json(request), clock))
}

fn elevenlabs(
    upstream: &Upstream,
    request: &SpeechRequest,
    headers: &HeaderMap,
) -> Result<(RequestBuilder, AudioClock), VoiceError> {
    let voice = plain_voice(request)?;
    let format = match request.response_format.as_deref() {
        None | Some("mp3") => "mp3_44100_128",
        Some("opus") => "opus_48000_128",
        Some("pcm") => "pcm_24000",
        Some(native) => native,
    };
    let clock = elevenlabs_clock(format).ok_or_else(|| unknown_format(format))?;
    let mut body = json!({ "text": request.input, "model_id": request.model });
    if let Some(speed) = request.speed {
        body["voice_settings"] = json!({ "speed": speed });
    }
    let path = ["v1", "text-to-speech", voice, "stream"];
    let query = [("output_format".to_string(), format.to_string())];
    let builder = upstream.request(Method::POST, &path, &query, &request.model, headers)?;
    Ok((builder.json(&body), clock))
}

/// Deepgram has one model for each voice, such as `aura-2-thalia-en`.
fn deepgram(
    upstream: &Upstream,
    request: &SpeechRequest,
    headers: &HeaderMap,
) -> Result<(RequestBuilder, AudioClock), VoiceError> {
    let voice = plain_voice(request)?;
    // The voice `2-thalia-en` would make another model out of `aura`, with another price.
    let is_name = |byte: u8| byte.is_ascii_alphabetic() || byte == b'-';
    if voice.starts_with('-') || !voice.bytes().all(is_name) {
        return Err(VoiceError::invalid(
            "a voice of this model has a name and a language, such as thalia-en",
        ));
    }
    let model = format!("{}-{voice}", request.model);
    let raw = [("sample_rate", "24000"), ("encoding", "linear16")];
    let (format, clock) = match request.response_format.as_deref() {
        None | Some("mp3") => (vec![("encoding", "mp3")], AudioClock::mp3()),
        Some("aac") => (vec![("encoding", "aac")], AudioClock::aac()),
        Some("opus") => (
            vec![("encoding", "opus"), ("container", "ogg")],
            AudioClock::ogg_opus(),
        ),
        Some("wav") => (
            [&raw[..], &[("container", "wav")]].concat(),
            AudioClock::wav(),
        ),
        Some("pcm") => (
            [&raw[..], &[("container", "none")]].concat(),
            AudioClock::raw(RawAudio::pcm16(24_000)),
        ),
        Some(other) => return Err(unknown_format(other)),
    };
    let mut query = vec![("model".to_string(), model)];
    query.extend(format.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    if let Some(speed) = request.speed {
        query.push(("speed".to_string(), speed.to_string()));
    }
    let path = ["v1", "speak"];
    let builder = upstream.request(Method::POST, &path, &query, &request.model, headers)?;
    Ok((builder.json(&json!({ "text": request.input })), clock))
}

/// The voice of a provider that has no instructions and no event stream.
fn plain_voice(request: &SpeechRequest) -> Result<&str, VoiceError> {
    if request.instructions.is_some() || request.stream_format == Some(StreamFormat::Sse) {
        return Err(VoiceError::invalid(
            "this model does not support instructions or stream_format sse",
        ));
    }
    match &request.voice {
        Voice::Name(voice) => check_voice_id(voice),
        Voice::Custom { .. } => Err(VoiceError::invalid("voice must be a voice ID")),
    }
}

/// Checks a voice ID, which becomes a part of the upstream URL.
pub(crate) fn check_voice_id(voice: &str) -> Result<&str, VoiceError> {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    if !voice.is_empty() && voice.bytes().all(allowed) {
        Ok(voice)
    } else {
        Err(VoiceError::invalid(
            "voice must be a voice ID with letters, digits, - or _",
        ))
    }
}

/// A stream of FLAC has no length that the gateway can read, so it is not supported.
fn unknown_format(format: &str) -> VoiceError {
    VoiceError::invalid(format!("audio format \"{format}\" is not supported"))
}
