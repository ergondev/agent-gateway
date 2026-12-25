//! Voice and speech for the agent gateway, with paid API keys and self-hosted models.
//!
//! | Route | Upstream |
//! |---|---|
//! | `POST /v1/audio/speech` | OpenAI, ElevenLabs, Deepgram, self-hosted |
//! | `POST /v1/audio/transcriptions` | OpenAI, Deepgram, self-hosted |
//! | `POST /v1/voice/design` | ElevenLabs |
//! | `GET /v1/realtime` (WebSocket) | OpenAI Realtime, self-hosted |
//! | `GET /ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent` (WebSocket) | Gemini Live |
//! | `GET /v1/listen` (WebSocket) | Deepgram live transcription |
//! | `GET /v1/text-to-speech/{voice_id}/stream-input` (WebSocket) | ElevenLabs live speech |
//!
//! # Rules
//!
//! - Consumer OAuth tokens and `aisg_` tokens never reach an upstream. The gateway refuses them in
//!   headers, in the query and in each message of a session. Only an official SDK or CLI may use
//!   such an account.
//! - The gateway signs in to each upstream with its own key, and removes that key from all that the
//!   upstream sends. It does the same with each header from the configuration that is not in
//!   `public_headers`.
//! - An error of a self-hosted upstream can name hosts of the private network. So the client gets the
//!   status only, and the log has the rest.
//! - The gateway counts the audio frames in an upload, because the client can write any duration into
//!   the file. It refuses files that it cannot count.
//! - An upstream is on the public internet with TLS. Only a self-hosted upstream (provider
//!   `local_llm` or `basalt`, or credential kind `local`) can be in the private network. Cloud
//!   metadata addresses are never possible.
//! - The [`VoiceBudgetGuard`] admits each request. It must also agree before a frame of a live
//!   session goes further. When it refuses, the session closes with code 1008.
//!
//! # Close codes of a live session
//!
//! | Code | Meaning |
//! |---|---|
//! | 1001 | No message arrived for `idle_timeout_secs`, or the session reached `max_session_secs`. |
//! | 1008 | The budget guard refused, or a message was not valid. The reason starts with an error code. |
//! | 1009 | The client sent a frame or a message that is too large. |
//! | 1011 | The upstream failed. |
//! | 1012 | This process stops. Connect again. |
//! | 1013 | The budget guard has no answer. Try again later. |
//!
//! When the upstream closes the session, its code and its reason go to the client, without credentials.
//! So one of these codes can also come from the upstream.
//!
//! # Logs
//!
//! This crate writes no credentials and no content of a session. Only the error text of a self-hosted
//! upstream is in the log, and such a text can repeat a part of the request. The WebSocket library
//! `tungstenite` writes whole frames at the levels `debug` and `trace`, so keep it at `info`.
//!
//! # Configuration
//!
//! ```
//! let config: gateway_voice::VoiceConfig = serde_json::from_str(
//!     r#"{
//!         "limits": {
//!             "max_request_bytes": 65536,
//!             "max_upload_bytes": 26214400,
//!             "max_response_bytes": 26214400,
//!             "max_frame_bytes": 1048576,
//!             "max_message_bytes": 1048576,
//!             "max_concurrent": 200,
//!             "max_concurrent_per_app": 20,
//!             "connect_timeout_secs": 10,
//!             "response_timeout_secs": 60,
//!             "idle_timeout_secs": 60,
//!             "request_timeout_secs": 120,
//!             "max_session_secs": 3600,
//!             "max_messages_per_second": 200,
//!             "budget_step_secs": 5
//!         },
//!         "public_headers": ["openai-beta"],
//!         "routes": [
//!             { "models": ["gpt-realtime-*", "whisper-1"], "upstream": "openai" },
//!             { "models": ["eleven_*"], "upstream": "elevenlabs" }
//!         ]
//!     }"#,
//! )
//! .unwrap();
//! assert!(config.routes.len() == 2);
//! ```

#![forbid(unsafe_code)]

mod audio;
mod budget;
mod config;
mod credentials;
mod design;
mod error;
mod gateway;
mod json;
mod relay;
mod scrub;
mod speech;
mod stream;
mod transcription;
mod upstream;
mod usage;

pub use budget::{
    VoiceBill, VoiceBudgetGuard, VoiceBudgetSession, VoiceModality, VoiceRefusal, VoiceReport,
    VoiceRequest, VoiceUsage,
};
pub use config::{VoiceConfig, VoiceLimits, VoiceRoute};
pub use gateway::VoiceGateway;
