//! Configuration of the voice gateway.

use std::time::Duration;

use gateway_core::ConfigError;
use serde::{Deserialize, Serialize};

/// Which upstream serves which models, and the limits of the voice routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceConfig {
    pub limits: VoiceLimits,
    /// The first route that has the model and supports the operation serves a request.
    pub routes: Vec<VoiceRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceRoute {
    /// Model names. A name can end with `*`, which stands for any characters.
    pub models: Vec<String>,
    /// The name of an upstream in the gateway configuration.
    pub upstream: String,
}

/// Limits of the voice routes. The operator must choose each one, so none has a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceLimits {
    /// Largest JSON body of a speech or voice design request.
    pub max_request_bytes: usize,
    /// Largest multipart body of a transcription request.
    pub max_upload_bytes: usize,
    /// Largest upstream answer that the gateway reads into memory.
    pub max_response_bytes: usize,
    pub max_frame_bytes: usize,
    /// Largest WebSocket message, which can have many frames.
    pub max_message_bytes: usize,
    /// Voice requests and live sessions that this process serves at the same time.
    pub max_concurrent: usize,
    pub max_concurrent_per_app: usize,
    /// Longest time to connect to an upstream, to finish a WebSocket handshake, and to wait for the
    /// budget guard.
    pub connect_timeout_secs: u64,
    /// Longest wait for the next bytes of an HTTP upstream.
    pub response_timeout_secs: u64,
    /// Closes a live session after this time without a message in either direction. Also ends an HTTP
    /// answer that the client does not read for this time.
    pub idle_timeout_secs: u64,
    /// How many seconds of audio a live session reserves ahead, and how often it asks its budget
    /// guard when it is quiet.
    pub budget_step_secs: u64,
}

impl VoiceLimits {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        for (name, value) in [
            ("max_request_bytes", self.max_request_bytes as u64),
            ("max_upload_bytes", self.max_upload_bytes as u64),
            ("max_response_bytes", self.max_response_bytes as u64),
            ("max_frame_bytes", self.max_frame_bytes as u64),
            ("max_message_bytes", self.max_message_bytes as u64),
            ("max_concurrent", self.max_concurrent as u64),
            ("max_concurrent_per_app", self.max_concurrent_per_app as u64),
            ("connect_timeout_secs", self.connect_timeout_secs),
            ("response_timeout_secs", self.response_timeout_secs),
            ("idle_timeout_secs", self.idle_timeout_secs),
            ("budget_step_secs", self.budget_step_secs),
        ] {
            if value == 0 {
                return Err(invalid(
                    format!("voice.limits.{name}"),
                    "must be more than 0",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs)
    }

    pub(crate) fn response_timeout(&self) -> Duration {
        Duration::from_secs(self.response_timeout_secs)
    }

    pub(crate) fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    pub(crate) fn budget_step(&self) -> Duration {
        Duration::from_secs(self.budget_step_secs)
    }
}

impl VoiceRoute {
    pub(crate) fn has_model(&self, model: &str) -> bool {
        self.models.iter().any(|name| match name.strip_suffix('*') {
            Some(prefix) => model.starts_with(prefix),
            None => name == model,
        })
    }
}

pub(crate) fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        field: field.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_star_matches_any_ending() {
        let route = VoiceRoute {
            models: vec!["tts-1".to_string(), "gpt-realtime-*".to_string()],
            upstream: "openai".to_string(),
        };
        assert!(route.has_model("tts-1"));
        assert!(route.has_model("gpt-realtime-2.1"));
        assert!(!route.has_model("tts-1-hd"));
        assert!(!route.has_model("gpt-realtime"));
    }
}
