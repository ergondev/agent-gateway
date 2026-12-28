//! `POST /v1/voice/design`: voice previews from a description, in the ElevenLabs format.

use axum::extract::{Request, State};
use axum::http::Method;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audio::elevenlabs_clock;
use crate::budget::VoiceUsage;
use crate::error::VoiceError;
use crate::gateway::{to_the_end, Operation, VoiceGateway};
use crate::stream::{read_json, respond, served};
use crate::upstream::content_type;
use crate::usage::{millis, seconds};

/// Longest preview text, which is also the longest text that the provider writes itself.
const MAX_PREVIEW_CHARACTERS: usize = 1_000;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesignRequest {
    #[serde(alias = "model")]
    model_id: String,
    voice_description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default)]
    auto_generate_text: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    loudness: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guidance_scale: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quality: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    should_enhance: Option<bool>,
    /// The provider reads this from the query.
    #[serde(skip_serializing)]
    output_format: Option<String>,
}

impl DesignRequest {
    /// Checks the ranges in the API reference of the provider.
    fn validate(&self) -> Result<(), VoiceError> {
        let length = |text: &str| text.chars().count();
        let in_range = |value: Option<f64>, min: f64, max: f64| {
            value.is_none_or(|value| (min..=max).contains(&value))
        };
        let text = self.text.as_deref();
        let format = self.output_format.as_deref();
        for (valid, message) in [
            (
                (20..=1_000).contains(&length(&self.voice_description)),
                "voice_description must have 20 to 1000 characters",
            ),
            (
                text.is_some() != self.auto_generate_text,
                "send either text or auto_generate_text",
            ),
            (
                text.is_none_or(|text| (100..=MAX_PREVIEW_CHARACTERS).contains(&length(text))),
                "text must have 100 to 1000 characters",
            ),
            (
                in_range(self.loudness, -1.0, 1.0),
                "loudness must be from -1 to 1",
            ),
            (
                in_range(self.guidance_scale, 0.0, 100.0),
                "guidance_scale must be from 0 to 100",
            ),
            (
                in_range(self.quality, -1.0, 1.0),
                "quality must be from -1 to 1",
            ),
            (
                self.seed.is_none_or(|seed| seed <= i32::MAX as u32),
                "seed must be from 0 to 2147483647",
            ),
            (
                format.is_none_or(|format| elevenlabs_clock(format).is_some()),
                "output_format is not supported",
            ),
        ] {
            if !valid {
                return Err(VoiceError::invalid(message));
            }
        }
        Ok(())
    }
}

pub(crate) async fn design(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    let result = serve(&gateway, request).await;
    gateway.respond(result)
}

async fn serve(gateway: &VoiceGateway, request: Request) -> Result<Response, VoiceError> {
    let caller = gateway.admit(&request)?;
    let limit = gateway.limits().request_timeout();
    let request: DesignRequest = read_json(request, limit).await?;
    request.validate()?;
    let model = &request.model_id;
    let upstream = gateway.route(Operation::VoiceDesign, model)?;
    let query = request.output_format.iter();
    let query: Vec<_> = query
        .map(|format| ("output_format".to_string(), format.clone()))
        .collect();
    let path = ["v1", "text-to-voice", "design"];
    let upstream_request = upstream
        .request(Method::POST, &path, &query, model, &caller.headers)?
        .json(&request);
    let characters = |text: &String| text.chars().count();
    let estimate = VoiceUsage {
        tts_characters: request
            .text
            .as_ref()
            .map_or(MAX_PREVIEW_CHARACTERS, characters) as u64,
        input_bytes: request.text.as_ref().map_or(0, String::len) as u64,
        ..VoiceUsage::default()
    };
    let modality = Operation::VoiceDesign.modality();
    let mut account = gateway
        .open(&caller, &upstream, model, modality, estimate)
        .await?;
    if let Ok(raw_req) = serde_json::to_vec(&request) {
        account.record_raw_request(Some("application/json"), &raw_req);
    }
    to_the_end(async move {
        // The slot stays taken until the provider ends.
        let _caller = caller;
        let result = async {
            let answer = upstream.send(upstream_request).await?;
            Ok((content_type(&answer), upstream.read_all(answer).await?))
        }
        .await;
        match result {
            Ok((content_type, body)) => {
                account.record_raw_response_chunk(content_type.to_str().ok(), &body);
                account.settle(served(measure(&body, estimate))).await;
                Ok(respond(content_type, body))
            }
            Err(error) => {
                let error: VoiceError = error;
                account.settle(error.report()).await;
                Err(error)
            }
        }
    })
    .await
}

/// Reads the preview text and the length of the previews.
fn measure(body: &[u8], mut usage: VoiceUsage) -> VoiceUsage {
    usage.output_bytes = body.len() as u64;
    let design: Value = serde_json::from_slice(body).unwrap_or_default();
    if let Some(text) = design["text"].as_str() {
        usage.tts_characters = text.chars().count() as u64;
    }
    let previews = design["previews"].as_array();
    usage.audio_output_ms = previews
        .into_iter()
        .flatten()
        .filter_map(|preview| preview["duration_secs"].as_f64().and_then(seconds))
        .map(millis)
        .sum();
    usage
}
