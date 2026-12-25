//! `GET /v1/realtime`: the OpenAI Realtime API.

use axum::extract::{Request, State};
use axum::response::Response;
use serde_json::Value;

use super::{base64_size, AudioTokens, Bill, Opening, Plan, Protocol, Tally};
use crate::audio::{RawAudio, SAMPLE_RATES};
use crate::error::VoiceError;
use crate::gateway::{Operation, VoiceGateway};
use crate::usage::{self, Kind};

/// All events that a client can send.
const CLIENT_EVENTS: [&str; 11] = [
    "conversation.item.create",
    "conversation.item.delete",
    "conversation.item.retrieve",
    "conversation.item.truncate",
    "input_audio_buffer.append",
    "input_audio_buffer.clear",
    "input_audio_buffer.commit",
    "output_audio_buffer.clear",
    "response.cancel",
    "response.create",
    "session.update",
];

/// One token for 100 ms of input audio, and one for 50 ms of output audio.
const AUDIO_TOKENS: AudioTokens = AudioTokens {
    input: 10,
    output: 20,
};

/// The most that a GPT-4o model counts for one image: 85 tokens, and 170 for each of 8 tiles.
const IMAGE_TOKENS: u64 = 1_445;

pub(crate) async fn connect(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    let result = open(&gateway, request).await;
    gateway.respond(result)
}

async fn open(gateway: &VoiceGateway, request: Request) -> Result<Response, VoiceError> {
    let mut opening = Opening::new(gateway, request, &["model"]).await?;
    // A browser fails when the server does not choose one of the protocols that it offers.
    opening.upgrade = opening.upgrade.protocols(["realtime"]);
    let model = opening.required("model")?;
    let plan = Plan {
        operation: Operation::OpenAiRealtime,
        path: ["v1", "realtime"].map(str::to_string).into(),
        bill: Bill {
            main: Tally::in_tokens(AUDIO_TOKENS),
            ..Bill::default()
        },
        protocol: Box::new(OpenAi::new(model.clone())),
        model,
    };
    opening.start(gateway, plan).await
}

struct OpenAi {
    model: String,
    input: RawAudio,
    output: RawAudio,
    /// The format of the session. An answer can have another one.
    session_output: RawAudio,
    /// Answers that the model gives now. They can run in parallel.
    running: usize,
    transcribes: bool,
}

impl OpenAi {
    fn new(model: String) -> Self {
        let default = RawAudio::pcm16(24_000);
        Self {
            model,
            input: default,
            output: default,
            session_output: default,
            running: 0,
            transcribes: false,
        }
    }

    fn update_session(&mut self, session: &Value, bill: &mut Bill) -> Result<(), VoiceError> {
        // A transcription session has another model and another price.
        if !matches!(session["type"].as_str(), None | Some("realtime")) {
            return Err(VoiceError::invalid("the session type must be realtime"));
        }
        let input = &session["audio"]["input"];
        if !input["format"].is_null() {
            let format = audio_format(&input["format"])
                .ok_or_else(|| VoiceError::invalid("the input audio format is not supported"))?;
            // The upstream can still refuse the update and keep the old format.
            self.input = self.input.slower(format);
        }
        match input.get("transcription") {
            None => {}
            Some(Value::Null) => self.transcribes = false,
            Some(transcription) => {
                let model = transcription["model"]
                    .as_str()
                    .ok_or_else(|| VoiceError::invalid("the transcription must have a model"))?;
                if *bill
                    .transcription_model
                    .get_or_insert_with(|| model.to_string())
                    != *model
                {
                    return Err(VoiceError::invalid(
                        "a session can have only one transcription model",
                    ));
                }
                self.transcribes = true;
            }
        }
        Ok(())
    }

    /// Measures text, audio and images at any depth of a message.
    fn measure(&self, value: &Value, bill: &mut Bill) {
        match value {
            Value::String(text) => bill.main.input_text(text.len()),
            Value::Array(items) => items.iter().for_each(|item| self.measure(item, bill)),
            Value::Object(fields) => {
                for (name, value) in fields {
                    match (name.as_str(), value) {
                        ("audio", Value::String(audio)) => {
                            let duration = self.input.duration(base64_size(audio));
                            bill.main.input_audio(duration);
                        }
                        ("image_url", _) => bill.main.input_tokens(IMAGE_TOKENS),
                        _ => {
                            bill.main.input_text(name.len());
                            self.measure(value, bill);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

impl Protocol for OpenAi {
    fn client(&mut self, message: &Value, bill: &mut Bill) -> Result<(), VoiceError> {
        let event = message["type"].as_str().unwrap_or_default();
        if !CLIENT_EVENTS.contains(&event) {
            return Err(VoiceError::invalid("the event type is unknown"));
        }
        for part in ["session", "response"] {
            let model = &message[part]["model"];
            if !model.is_null() && *model != *self.model {
                return Err(VoiceError::invalid("a session cannot change its model"));
            }
        }
        if event == "input_audio_buffer.append" {
            let audio = message["audio"]
                .as_str()
                .ok_or_else(|| VoiceError::invalid("audio must be a base64 string"))?;
            let duration = self.input.duration(base64_size(audio));
            bill.main.input_audio(duration);
            if self.transcribes {
                bill.transcription.input_audio(duration);
            }
            return Ok(());
        }
        if event == "session.update" {
            self.update_session(&message["session"], bill)?;
        }
        self.measure(message, bill);
        Ok(())
    }

    fn upstream(&mut self, message: &Value, bill: &mut Bill) {
        const TRANSCRIPTION: &str = "conversation.item.input_audio_transcription.";
        let event = message["type"].as_str().unwrap_or_default();
        let delta = message["delta"].as_str().unwrap_or_default();
        match event {
            "session.created" | "session.updated" => {
                let audio = &message["session"]["audio"];
                if let Some(format) = audio_format(&audio["input"]["format"]) {
                    self.input = format;
                }
                if let Some(format) = audio_format(&audio["output"]["format"]) {
                    self.session_output = format;
                    // An answer that runs keeps its format.
                    self.output = match self.running {
                        0 => format,
                        _ => self.output.slower(format),
                    };
                }
            }
            "response.created" => {
                self.running += 1;
                let format = &message["response"]["audio"]["output"]["format"];
                if let Some(format) = audio_format(format) {
                    // The audio events do not name the format of their answer.
                    self.output = self.output.slower(format);
                }
                bill.main.start_turn();
            }
            "response.output_audio.delta" | "response.audio.delta" => {
                let duration = self.output.duration(base64_size(delta));
                bill.main.output_audio(duration);
            }
            "response.done" => {
                self.running = self.running.saturating_sub(1);
                if self.running == 0 {
                    self.output = self.session_output;
                }
                let usage = &message["response"]["usage"];
                if let Some(usage) = usage::openai(usage, Kind::Audio, Kind::Audio) {
                    bill.main.report(usage, self.running > 0);
                }
            }
            _ => match event.strip_prefix(TRANSCRIPTION) {
                Some("completed") => {
                    let usage = usage::openai(&message["usage"], Kind::Audio, Kind::Text);
                    if let Some(usage) = usage {
                        bill.transcription.report(usage, false);
                    }
                }
                Some(_) => bill.transcription.output_text(delta.len()),
                None => bill.main.output_text(delta.len()),
            },
        }
    }
}

fn audio_format(format: &Value) -> Option<RawAudio> {
    match format["type"].as_str()? {
        "audio/pcm" => {
            let rate = format["rate"].as_u64().unwrap_or(24_000);
            let rate = u32::try_from(rate).ok()?;
            SAMPLE_RATES.contains(&rate).then(|| RawAudio::pcm16(rate))
        }
        "audio/pcmu" | "audio/pcma" => Some(RawAudio::g711()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::budget::VoiceUsage;

    /// One second of silence in the default format, or six seconds of G.711.
    fn second() -> String {
        "A".repeat(64_000)
    }

    fn session() -> (OpenAi, Bill) {
        let bill = Bill {
            main: Tally::in_tokens(AUDIO_TOKENS),
            ..Bill::default()
        };
        (OpenAi::new("gpt-realtime-2.1".to_string()), bill)
    }

    fn append() -> Value {
        json!({ "type": "input_audio_buffer.append", "audio": second() })
    }

    #[test]
    fn audio_counts_before_and_after_the_report() {
        let (mut openai, mut bill) = session();
        openai.client(&append(), &mut bill).unwrap();
        assert_eq!(bill.main.total().audio_input_tokens, 10);
        openai.upstream(&json!({ "type": "response.created" }), &mut bill);
        for event in ["response.output_audio.delta", "response.audio.delta"] {
            openai.upstream(&json!({ "type": event, "delta": second() }), &mut bill);
        }
        let text = json!({ "type": "response.output_text.delta", "delta": "12345678" });
        openai.upstream(&text, &mut bill);
        let total = bill.main.total();
        assert_eq!((total.audio_output_tokens, total.output_tokens), (40, 2));

        let done = json!({
            "type": "response.done",
            "response": { "usage": {
                "input_tokens": 30, "output_tokens": 50,
                "input_token_details": { "audio_tokens": 11, "cached_tokens": 0 },
                "output_token_details": { "audio_tokens": 41 },
            }},
        });
        openai.upstream(&done, &mut bill);
        let expected = VoiceUsage {
            input_tokens: 19,
            audio_input_tokens: 11,
            output_tokens: 9,
            audio_output_tokens: 41,
            ..VoiceUsage::default()
        };
        assert_eq!(bill.main.total(), expected);
        // The next answer has the conversation as its input again.
        openai.upstream(&json!({ "type": "response.created" }), &mut bill);
        assert_eq!(bill.main.total().audio_input_tokens, 22);
    }

    #[test]
    fn parallel_answers_keep_their_estimates() {
        let (mut openai, mut bill) = session();
        let created = json!({ "type": "response.created" });
        let delta = json!({ "type": "response.output_audio.delta", "delta": second() });
        let done = |tokens: u64| {
            let usage = json!({ "input_tokens": 0, "output_tokens": tokens });
            json!({ "type": "response.done", "response": { "usage": usage } })
        };
        for message in [&created, &created, &delta, &delta, &delta] {
            openai.upstream(message, &mut bill);
        }
        assert_eq!(bill.main.total().audio_output_tokens, 60);
        // The first answer had one second. The other still has two without a report.
        openai.upstream(&done(20), &mut bill);
        assert_eq!(bill.main.total().audio_output_tokens, 60);
        openai.upstream(&done(41), &mut bill);
        assert_eq!(bill.main.total().audio_output_tokens, 61);
    }

    #[test]
    fn an_answer_can_have_its_own_format() {
        let (mut openai, mut bill) = session();
        let audio = json!({ "output": { "format": { "type": "audio/pcmu" } } });
        let created = json!({ "type": "response.created", "response": { "audio": audio } });
        let delta = json!({ "type": "response.output_audio.delta", "delta": second() });
        openai.upstream(&created, &mut bill);
        openai.upstream(&delta, &mut bill);
        // The same bytes are six seconds of G.711.
        assert_eq!(bill.main.total().audio_output_tokens, 120);
        let usage = json!({ "input_tokens": 0, "output_tokens": 120 });
        let done = json!({ "type": "response.done", "response": { "usage": usage } });
        openai.upstream(&done, &mut bill);
        openai.upstream(&json!({ "type": "response.created" }), &mut bill);
        openai.upstream(&delta, &mut bill);
        assert_eq!(bill.main.total().audio_output_tokens, 140);
    }

    #[test]
    fn a_refused_format_change_cannot_hide_audio() {
        let format = |kind: &str| {
            let audio = json!({ "input": { "format": { "type": kind } } });
            json!({ "audio": audio })
        };
        let confirm = |session: Value| json!({ "type": "session.updated", "session": session });
        let (mut openai, mut bill) = session();
        openai.upstream(&confirm(format("audio/pcmu")), &mut bill);
        let update = json!({ "type": "session.update", "session": format("audio/pcm") });
        openai.client(&update, &mut bill).unwrap();
        openai.client(&append(), &mut bill).unwrap();
        // The upstream did not confirm PCM, so the audio can still be six seconds of G.711.
        assert_eq!(bill.main.total().audio_input_tokens, 60);
        openai.upstream(&confirm(format("audio/pcm")), &mut bill);
        openai.client(&append(), &mut bill).unwrap();
        assert_eq!(bill.main.total().audio_input_tokens, 70);
    }

    #[test]
    fn transcription_has_its_own_bill() {
        let update = |transcription: Value| {
            let audio = json!({ "input": { "transcription": transcription } });
            json!({ "type": "session.update", "session": { "audio": audio } })
        };
        let (mut openai, mut bill) = session();
        openai
            .client(&update(json!({ "model": "whisper-1" })), &mut bill)
            .unwrap();
        assert_eq!(bill.transcription_model.as_deref(), Some("whisper-1"));
        openai.client(&append(), &mut bill).unwrap();
        assert_eq!(bill.transcription.total().audio_input_ms, 1_000);
        let completed = json!({
            "type": "conversation.item.input_audio_transcription.completed",
            "usage": { "type": "duration", "seconds": 0.7 },
        });
        openai.upstream(&completed, &mut bill);
        assert_eq!(bill.transcription.total().audio_input_ms, 700);

        for transcription in [json!({ "model": "gpt-4o-transcribe" }), json!({})] {
            assert!(openai.client(&update(transcription), &mut bill).is_err());
        }
        openai.client(&update(Value::Null), &mut bill).unwrap();
        openai.client(&append(), &mut bill).unwrap();
        assert_eq!(bill.transcription.total().audio_input_ms, 700);
    }

    #[test]
    fn unknown_events_and_other_models_are_refused() {
        let (mut openai, mut bill) = session();
        for message in [
            json!({ "type": "session.start" }),
            json!({ "event": "x" }),
            json!([]),
            json!({ "type": "session.update", "session": { "model": "gpt-other" } }),
            json!({ "type": "session.update", "session": { "type": "transcription" } }),
            json!({ "type": "response.create", "response": { "model": "gpt-other" } }),
            json!({ "type": "input_audio_buffer.append", "audio": 5 }),
        ] {
            assert!(openai.client(&message, &mut bill).is_err(), "{message}");
        }
        let same = json!({ "type": "session.update", "session": { "model": "gpt-realtime-2.1" } });
        assert!(openai.client(&same, &mut bill).is_ok());
    }

    #[test]
    fn images_and_audio_items_count() {
        let (mut openai, mut bill) = session();
        let item = json!({ "content": [
            { "type": "input_image", "image_url": format!("data:image/png;base64,{}", second()) },
            { "type": "input_audio", "audio": second() },
        ]});
        let create = json!({ "type": "conversation.item.create", "item": item });
        openai.client(&create, &mut bill).unwrap();
        let total = bill.main.total();
        assert_eq!(total.audio_input_tokens, 10);
        assert!((1_445..1_500).contains(&total.input_tokens), "{total:?}");
    }
}
