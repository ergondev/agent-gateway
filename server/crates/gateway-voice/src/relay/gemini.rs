//! The Gemini Live API, at the path that the Google SDKs use.

use axum::extract::{Request, State};
use axum::response::Response;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine as _;
use serde_json::Value;

use super::{base64_size, AudioTokens, Bill, Opening, Plan, Protocol, Tally};
use crate::audio::{self, RawAudio, SAMPLE_RATES};
use crate::error::VoiceError;
use crate::gateway::{Operation, VoiceGateway};
use crate::usage;

pub(crate) const PATH: &str =
    "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";

const AUDIO_TOKENS: AudioTokens = AudioTokens {
    input: 25,
    output: 25,
};

/// The count for one image.
const IMAGE_TOKENS: u64 = 258;

pub(crate) async fn connect(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    // The Google SDKs always send a `key`. It stays here, because the gateway has its own.
    let result = Opening::new(&gateway, request, &["key"])
        .await
        .map(|opening| {
            let opening = opening.without_query();
            opening.start_after_first_message(&gateway, plan)
        });
    gateway.respond(result)
}

fn plan(first: &Value) -> Result<Plan, VoiceError> {
    let model = first["setup"]["model"]
        .as_str()
        .ok_or_else(|| VoiceError::invalid("the first message must be setup with a model"))?;
    Ok(Plan {
        operation: Operation::GeminiLive,
        model: model.strip_prefix("models/").unwrap_or(model).to_string(),
        path: PATH.split('/').skip(1).map(str::to_string).collect(),
        bill: Bill {
            main: Tally::in_tokens(AUDIO_TOKENS),
            ..Bill::default()
        },
        protocol: Box::<Gemini>::default(),
    })
}

#[derive(Default)]
struct Gemini {
    is_set_up: bool,
    answers: bool,
}

/// Measures text and media at any depth of a message. The API accepts two spellings of each field.
fn measure(value: &Value, bill: &mut Bill) -> Result<(), VoiceError> {
    match value {
        Value::String(text) => bill.main.input_text(text.len()),
        Value::Array(items) => {
            for item in items {
                measure(item, bill)?;
            }
        }
        Value::Object(fields) => {
            let has = |name: &&str| fields.contains_key(*name);
            // The files of all apps are in one account of the provider.
            if ["fileUri", "file_uri"].iter().any(has) {
                return Err(VoiceError::invalid("a message cannot refer to a file"));
            }
            // The provider could use the one that the gateway does not measure.
            if ["mimeType", "mime_type"].iter().all(has) {
                return Err(VoiceError::invalid("a message has two media types"));
            }
            let mime = fields.get("mimeType").or(fields.get("mime_type"));
            let mime = mime.and_then(Value::as_str);
            let data = fields.get("data").and_then(Value::as_str);
            if let (Some(mime), Some(data)) = (mime, data) {
                return measure_media(mime, data, bill);
            }
            for (name, value) in fields {
                bill.main.input_text(name.len());
                measure(value, bill)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Permits only functions of the client. The others, such as search, have a fee for each use that
/// the usage of the provider does not show.
fn check_tools(setup: &Value) -> Result<(), VoiceError> {
    let names = ["functionDeclarations", "function_declarations"];
    let is_function = |tool: &Value| {
        tool.as_object()
            .is_some_and(|tool| tool.keys().all(|name| names.contains(&name.as_str())))
    };
    match setup.get("tools") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(tools)) if tools.iter().all(is_function) => Ok(()),
        Some(_) => Err(VoiceError::invalid(
            "only tools with functionDeclarations are supported",
        )),
    }
}

fn measure_media(mime: &str, data: &str, bill: &mut Bill) -> Result<(), VoiceError> {
    let mime = mime.to_ascii_lowercase();
    if let Some(pcm) = pcm(&mime, 16_000) {
        bill.main.input_audio(pcm.duration(base64_size(data)));
    } else if mime.starts_with("audio/") {
        let duration = STANDARD
            .decode(data)
            .or_else(|_| URL_SAFE.decode(data))
            .ok()
            .and_then(|audio| audio::measure(&audio))
            .map(|(_, duration)| duration)
            .ok_or_else(|| VoiceError::invalid("the gateway cannot measure this audio"))?;
        bill.main.input_audio(duration);
    } else if mime.starts_with("image/") {
        bill.main.input_tokens(IMAGE_TOKENS);
    } else if mime.starts_with("video/") {
        return Err(VoiceError::invalid(
            "video files are not supported. Send the frames as images",
        ));
    } else {
        bill.main.input_text(data.len());
    }
    Ok(())
}

/// Reads a type such as `audio/pcm;rate=16000`.
fn pcm(mime: &str, default_rate: u32) -> Option<RawAudio> {
    let mut parts = mime.split(';').map(str::trim);
    if parts.next() != Some("audio/pcm") {
        return None;
    }
    let rate = match parts.find_map(|part| part.strip_prefix("rate=")) {
        Some(rate) => rate.parse().ok()?,
        None => default_rate,
    };
    SAMPLE_RATES.contains(&rate).then(|| RawAudio::pcm16(rate))
}

impl Protocol for Gemini {
    fn client(&mut self, message: &Value, bill: &mut Bill) -> Result<(), VoiceError> {
        let mut fields = message.as_object().into_iter().flatten();
        let (Some((name, body)), None) = (fields.next(), fields.next()) else {
            return Err(VoiceError::invalid("a message must have exactly one field"));
        };
        match name.as_str() {
            "setup" if !self.is_set_up => {
                check_tools(body)?;
                self.is_set_up = true;
            }
            "clientContent" | "client_content" | "realtimeInput" | "realtime_input"
            | "toolResponse" | "tool_response"
                if self.is_set_up => {}
            _ => {
                return Err(VoiceError::invalid(
                    "the message is unknown or out of order",
                ))
            }
        }
        measure(body, bill)
    }

    fn upstream(&mut self, message: &Value, bill: &mut Bill) {
        let content = &message["serverContent"];
        if let Some(parts) = content["modelTurn"]["parts"].as_array() {
            if !self.answers {
                self.answers = true;
                bill.main.start_turn();
            }
            for part in parts {
                let mime = part["inlineData"]["mimeType"].as_str().unwrap_or_default();
                let data = part["inlineData"]["data"].as_str().unwrap_or_default();
                if let Some(pcm) = pcm(mime, 24_000) {
                    bill.main.output_audio(pcm.duration(base64_size(data)));
                }
                bill.main
                    .output_text(part["text"].as_str().map_or(0, str::len));
            }
        }
        if let Some(usage) = message.get("usageMetadata") {
            bill.main.report(usage::gemini(usage), false);
        }
        if content["turnComplete"] == true || content["interrupted"] == true {
            self.answers = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn session() -> (Gemini, Bill) {
        let first = json!({ "setup": { "model": "models/gemini-live" } });
        let mut bill = plan(&first).unwrap().bill;
        let mut gemini = Gemini::default();
        gemini.client(&first, &mut bill).unwrap();
        (gemini, bill)
    }

    /// One second at 16 kHz.
    fn second() -> String {
        "A".repeat(42_667)
    }

    #[test]
    fn the_first_message_names_the_model() {
        let plan_for = |first: Value| plan(&first).map(|plan| plan.model);
        let first = json!({ "setup": { "model": "models/gemini-live" } });
        assert_eq!(plan_for(first).unwrap(), "gemini-live");
        assert!(plan_for(json!({ "setup": {} })).is_err());
        assert!(plan_for(json!({ "clientContent": {} })).is_err());
    }

    #[test]
    fn both_spellings_count_the_same() {
        for (input, mime) in [
            ("realtimeInput", "mimeType"),
            ("realtime_input", "mime_type"),
        ] {
            let (mut gemini, mut bill) = session();
            let blob = json!({ mime: "audio/pcm;rate=16000", "data": second() });
            let message = json!({ input: { "audio": blob, "mediaChunks": [blob] } });
            gemini.client(&message, &mut bill).unwrap();
            let tokens = bill.main.total().audio_input_tokens;
            assert!((50..=51).contains(&tokens), "{input}: {tokens}");
        }
    }

    #[test]
    fn messages_that_cannot_be_measured_are_refused() {
        let (mut gemini, mut bill) = session();
        let blob = |mime: &str| json!({ "mimeType": mime, "data": "AAAA" });
        for message in [
            json!({ "setup": { "model": "models/other" } }),
            json!({ "realtimeInput": {}, "clientContent": {} }),
            json!({ "unknown": {} }),
            json!({}),
            json!("text"),
            json!({ "realtimeInput": { "audio": blob("audio/pcm;rate=1") } }),
            json!({ "realtimeInput": { "audio": blob("audio/opus") } }),
            json!({ "realtimeInput": { "video": blob("video/mp4") } }),
            json!({ "realtimeInput": { "mediaChunks": [blob("Video/WebM")] } }),
            json!({ "realtimeInput": { "audio": {
                "mimeType": "audio/pcm;rate=48000", "mime_type": "audio/pcm;rate=8000", "data": "AAAA",
            }}}),
            json!({ "clientContent": { "turns": [{ "parts": [
                { "fileData": { "fileUri": "files/of-another-app" } },
            ]}]}}),
        ] {
            assert!(gemini.client(&message, &mut bill).is_err(), "{message}");
        }
    }

    #[test]
    fn a_video_frame_is_an_image() {
        let (mut gemini, mut bill) = session();
        let before = bill.main.total().input_tokens;
        let frame = json!({ "mimeType": "image/jpeg", "data": "AAAA" });
        let message = json!({ "realtimeInput": { "video": frame } });
        gemini.client(&message, &mut bill).unwrap();
        assert!(bill.main.total().input_tokens >= before + IMAGE_TOKENS);
    }

    #[test]
    fn only_functions_of_the_client_are_tools() {
        let setup = |tools: Value| {
            let first = json!({ "setup": { "model": "m", "tools": tools } });
            let mut bill = plan(&first).unwrap().bill;
            Gemini::default().client(&first, &mut bill)
        };
        let function = json!({ "functionDeclarations": [{ "name": "light" }] });
        assert!(setup(json!([function])).is_ok());
        assert!(setup(Value::Null).is_ok());
        for tools in [
            json!([function, { "googleSearch": {} }]),
            json!([{ "google_search": {} }]),
            json!([{ "functionDeclarations": [], "codeExecution": {} }]),
            json!({ "googleSearch": {} }),
        ] {
            assert!(setup(tools.clone()).is_err(), "{tools}");
        }
    }

    #[test]
    fn answers_count_before_and_after_the_report() {
        let (mut gemini, mut bill) = session();
        let part = json!({ "inlineData": {
            "mimeType": "audio/pcm;rate=24000",
            "data": "A".repeat(64_000),
        }});
        let audio = json!({ "serverContent": { "modelTurn": { "parts": [part] } } });
        gemini.upstream(&audio, &mut bill);
        gemini.upstream(&audio, &mut bill);
        assert_eq!(bill.main.total().audio_output_tokens, 50);
        let done = json!({
            "serverContent": { "turnComplete": true },
            "usageMetadata": { "promptTokenCount": 100, "responseTokenCount": 48 },
        });
        gemini.upstream(&done, &mut bill);
        let total = bill.main.total();
        assert_eq!(total.audio_input_tokens, 100);
        assert_eq!(total.audio_output_tokens, 48);
        // The next turn has the conversation as its input again.
        gemini.upstream(&audio, &mut bill);
        assert_eq!(bill.main.total().audio_input_tokens, 200);
    }
}
