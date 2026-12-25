//! `GET /v1/text-to-speech/{voice_id}/stream-input`: live speech with ElevenLabs.

use axum::extract::{FromRequestParts, Path, Request, State};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;

use super::{Bill, Opening, Plan, Protocol};
use crate::audio::{elevenlabs_clock, AudioClock};
use crate::error::VoiceError;
use crate::gateway::{Operation, VoiceGateway};
use crate::speech::check_voice_id;

/// Not here: `authorization` and `single_use_token`, which hold a credential.
const PARAMETERS: [&str; 10] = [
    "apply_text_normalization",
    "auto_mode",
    "enable_logging",
    "enable_ssml_parsing",
    "inactivity_timeout",
    "language_code",
    "model_id",
    "output_format",
    "seed",
    "sync_alignment",
];

const FIELDS: [&str; 6] = [
    "flush",
    "generation_config",
    "pronunciation_dictionary_locators",
    "text",
    "try_trigger_generation",
    "voice_settings",
];

pub(crate) async fn connect(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    let result = open(&gateway, request).await;
    gateway.respond(result)
}

async fn open(gateway: &VoiceGateway, request: Request) -> Result<Response, VoiceError> {
    let (mut parts, body) = request.into_parts();
    let voice = Path::<String>::from_request_parts(&mut parts, &()).await;
    let request = Request::from_parts(parts, body);
    let opening = Opening::new(gateway, request, &PARAMETERS).await?;
    let Path(voice) = voice.map_err(|rejection| VoiceError::invalid(rejection.body_text()))?;
    let format = opening.parameter("output_format");
    let clock = elevenlabs_clock(format.unwrap_or("mp3_44100_128"))
        .ok_or_else(|| VoiceError::invalid("the output_format is not supported"))?;
    let plan = Plan {
        operation: Operation::ElevenLabsStream,
        model: opening.required("model_id")?,
        path: [
            "v1",
            "text-to-speech",
            check_voice_id(&voice)?,
            "stream-input",
        ]
        .map(str::to_string)
        .into(),
        bill: Bill::default(),
        protocol: Box::new(ElevenLabs { clock }),
    };
    opening.start(gateway, plan).await
}

struct ElevenLabs {
    clock: AudioClock,
}

impl Protocol for ElevenLabs {
    fn client(&mut self, message: &Value, bill: &mut Bill) -> Result<(), VoiceError> {
        let known = |name: &String| FIELDS.contains(&name.as_str());
        if !message
            .as_object()
            .is_some_and(|fields| fields.keys().all(known))
        {
            return Err(VoiceError::invalid("the message has an unknown field"));
        }
        let text = match message.get("text") {
            None => "",
            // The provider could read a list or a number as text.
            Some(text) => text
                .as_str()
                .ok_or_else(|| VoiceError::invalid("text must be a string"))?,
        };
        bill.main.characters(text.chars().count());
        Ok(())
    }

    fn upstream(&mut self, message: &Value, bill: &mut Bill) {
        if let Some(audio) = message["audio"].as_str() {
            let audio = STANDARD.decode(audio).unwrap_or_default();
            bill.main.output_audio(self.clock.advance(&audio));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn characters_and_audio_count() {
        let clock = elevenlabs_clock("pcm_24000").unwrap();
        let mut elevenlabs = ElevenLabs { clock };
        let mut bill = Bill::default();
        for text in [" ", "Grüße ", ""] {
            elevenlabs
                .client(&json!({ "text": text }), &mut bill)
                .unwrap();
        }
        elevenlabs.upstream(&json!({ "audio": "A".repeat(64_000) }), &mut bill);
        elevenlabs.upstream(&json!({ "audio": null, "isFinal": true }), &mut bill);
        let total = bill.main.total();
        assert_eq!(total.tts_characters, 7);
        assert_eq!(total.audio_output_ms, 1_000);
        for message in [
            json!({ "text": "a", "context_id": "b" }),
            json!(["text"]),
            json!({ "text": ["a long text"] }),
            json!({ "text": { "a": "b" } }),
            json!({ "text": 12345 }),
            json!({ "text": null }),
        ] {
            assert!(elevenlabs.client(&message, &mut bill).is_err(), "{message}");
        }
    }
}
