//! `GET /v1/listen`: live transcription with Deepgram.

use axum::extract::{Request, State};
use axum::response::Response;
use serde_json::Value;

use super::{Bill, Opening, Plan, Protocol};
use crate::audio::{AudioClock, FileFormat, RawAudio, SAMPLE_RATES};
use crate::error::VoiceError;
use crate::gateway::{Operation, VoiceGateway};
use crate::usage::seconds;

/// Not here: `callback`, which sends the transcript to any server, and the options with a price of
/// their own (`detect_entities`, `diarize`, `keyterm` and `redact`), which the budget cannot see.
const PARAMETERS: [&str; 17] = [
    "channels",
    "dictation",
    "encoding",
    "endpointing",
    "filler_words",
    "interim_results",
    "language",
    "mip_opt_out",
    "model",
    "multichannel",
    "no_delay",
    "numerals",
    "profanity_filter",
    "punctuate",
    "sample_rate",
    "smart_format",
    "utterance_end_ms",
];

/// Not here: `Configure`, which can turn on options with a price.
const CLIENT_MESSAGES: [&str; 3] = ["CloseStream", "Finalize", "KeepAlive"];

/// How much of a container the gateway forwards before it must find audio in it.
const MAX_HEADER_BYTES: usize = 65_536;

pub(crate) async fn connect(State(gateway): State<VoiceGateway>, request: Request) -> Response {
    let result = open(&gateway, request).await;
    gateway.respond(result)
}

async fn open(gateway: &VoiceGateway, request: Request) -> Result<Response, VoiceError> {
    let opening = Opening::new(gateway, request, &PARAMETERS).await?;
    let plan = Plan {
        operation: Operation::DeepgramListen,
        model: opening.required("model")?,
        path: ["v1", "listen"].map(str::to_string).into(),
        bill: Bill::default(),
        protocol: Box::new(Deepgram::new(|name| opening.parameter(name))?),
    };
    opening.start(gateway, plan).await
}

#[derive(Debug)]
struct Deepgram {
    /// `None` until the first audio shows its container.
    clock: Option<AudioClock>,
    /// The provider bills each channel that it transcribes on its own.
    channels: u32,
    unmeasured_bytes: usize,
}

impl Deepgram {
    fn new<'a>(parameter: impl Fn(&str) -> Option<&'a str>) -> Result<Self, VoiceError> {
        let invalid = |name: &str| VoiceError::invalid(format!("{name} is not valid"));
        let number = |name: &str| match parameter(name) {
            Some(value) => value.parse::<u32>().map(Some).map_err(|_| invalid(name)),
            None => Ok(None),
        };
        let channels = number("channels")?.unwrap_or(1);
        let multichannel = match parameter("multichannel") {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(invalid("multichannel")),
        };
        let bytes_per_sample = match parameter("encoding") {
            None if multichannel => {
                return Err(VoiceError::invalid("multichannel audio needs an encoding"));
            }
            None => {
                return Ok(Self {
                    clock: None,
                    channels: 1,
                    unmeasured_bytes: 0,
                });
            }
            Some("linear16") => 2,
            Some("linear32") => 4,
            Some("mulaw" | "alaw") => 1,
            Some(_) => return Err(VoiceError::invalid("the encoding is not supported")),
        };
        let sample_rate = number("sample_rate")?
            .filter(|rate| SAMPLE_RATES.contains(rate))
            .ok_or_else(|| invalid("sample_rate"))?;
        let samples = u16::try_from(channels)
            .ok()
            .filter(|channels| *channels > 0)
            .ok_or_else(|| invalid("channels"))?;
        let format = RawAudio::new(sample_rate, samples, bytes_per_sample);
        Ok(Self {
            clock: Some(AudioClock::raw(format)),
            channels: if multichannel { channels } else { 1 },
            unmeasured_bytes: 0,
        })
    }
}

impl Protocol for Deepgram {
    fn client(&mut self, message: &Value, _bill: &mut Bill) -> Result<(), VoiceError> {
        let kind = message["type"].as_str().unwrap_or_default();
        if CLIENT_MESSAGES.contains(&kind) {
            Ok(())
        } else {
            Err(VoiceError::invalid("the message type is not supported"))
        }
    }

    fn client_audio(&mut self, audio: &[u8], bill: &mut Bill) -> Result<(), VoiceError> {
        if audio.is_empty() {
            return Ok(());
        }
        let clock = self.clock.get_or_insert_with(|| {
            let clock = FileFormat::detect(audio).and_then(FileFormat::clock);
            clock.unwrap_or(AudioClock::unknown())
        });
        let added = clock.advance(audio);
        if clock.elapsed().is_none() {
            self.unmeasured_bytes += audio.len();
        }
        if clock.is_broken() || self.unmeasured_bytes > MAX_HEADER_BYTES {
            return Err(VoiceError::invalid(
                "the gateway cannot measure this audio. Set encoding and sample_rate",
            ));
        }
        bill.main.input_audio(added.saturating_mul(self.channels));
        Ok(())
    }

    fn upstream(&mut self, message: &Value, bill: &mut Bill) {
        let time = |name: &str| message[name].as_f64().and_then(seconds);
        match message["type"].as_str() {
            // A container can hold more audio than its headers say.
            Some("Results") => {
                let start = time("start").unwrap_or_default();
                let end = start.saturating_add(time("duration").unwrap_or_default());
                bill.main.processed_audio(end.saturating_mul(self.channels));
            }
            Some("Metadata") => {
                if let Some(duration) = time("duration") {
                    bill.main
                        .final_audio(duration.saturating_mul(self.channels));
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn session(query: &'static [(&str, &str)]) -> Result<Deepgram, VoiceError> {
        Deepgram::new(|name| {
            let mut query = query.iter();
            query.find_map(|(key, value)| (*key == name).then_some(*value))
        })
    }

    #[test]
    fn each_channel_is_billed_when_it_has_its_own_transcript() {
        for (multichannel, expected) in [("true", 2_000), ("false", 1_000)] {
            let query: &'static [(&str, &str)] = match multichannel {
                "true" => &[
                    ("encoding", "linear16"),
                    ("sample_rate", "16000"),
                    ("channels", "2"),
                    ("multichannel", "true"),
                ],
                _ => &[
                    ("encoding", "linear16"),
                    ("sample_rate", "16000"),
                    ("channels", "2"),
                ],
            };
            let mut deepgram = session(query).unwrap();
            let mut bill = Bill::default();
            deepgram.client_audio(&[0; 64_000], &mut bill).unwrap();
            assert_eq!(bill.main.total().audio_input_ms, expected);
        }
    }

    #[test]
    fn audio_without_a_measurable_length_is_refused() {
        for query in [
            &[("encoding", "opus"), ("sample_rate", "48000")][..],
            &[("encoding", "linear16")],
            &[("encoding", "linear16"), ("sample_rate", "1")],
            &[
                ("encoding", "linear16"),
                ("sample_rate", "16000"),
                ("channels", "0"),
            ],
            &[("multichannel", "true")],
            &[("multichannel", "1")],
        ] {
            assert!(session(query).is_err(), "{query:?}");
        }
        let mut bill = Bill::default();
        for audio in [&b"fLaC\0\0\0\x22"[..], &[0x42; 64]] {
            let mut deepgram = session(&[]).unwrap();
            assert!(deepgram.client_audio(audio, &mut bill).is_err());
        }
        // An Ogg stream that never shows Opus audio.
        let mut deepgram = session(&[]).unwrap();
        assert!(deepgram.client_audio(b"OggS", &mut bill).is_ok());
        assert!(deepgram.client_audio(&[0; 70_000], &mut bill).is_err());
    }

    #[test]
    fn the_provider_corrects_the_length() {
        let mut deepgram = session(&[]).unwrap();
        let mut bill = Bill::default();
        let results = json!({ "type": "Results", "start": 4.5, "duration": 1.5 });
        deepgram.upstream(&results, &mut bill);
        assert_eq!(bill.main.total().audio_input_ms, 6_000);
        let metadata = json!({ "type": "Metadata", "duration": 5.25 });
        deepgram.upstream(&metadata, &mut bill);
        assert_eq!(bill.main.total().audio_input_ms, 5_250);
    }

    #[test]
    fn only_control_messages_without_a_price_pass() {
        let mut deepgram = session(&[]).unwrap();
        let mut bill = Bill::default();
        for (kind, passes) in [
            ("KeepAlive", true),
            ("CloseStream", true),
            ("Configure", false),
        ] {
            let result = deepgram.client(&json!({ "type": kind }), &mut bill);
            assert_eq!(result.is_ok(), passes, "{kind}");
        }
    }
}
