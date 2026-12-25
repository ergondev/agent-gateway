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
    /// Names of upstream headers whose values are not secret. The gateway removes the values of all
    /// other configured headers from what the upstream sends.
    #[serde(default)]
    pub public_headers: Vec<String>,
    /// Lets every provider use a loopback or private address, so tests can run mock upstreams.
    /// Only code can set it. A configuration file with this field is not valid.
    #[serde(skip)]
    pub allow_local_upstreams_for_tests: bool,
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
    /// Closes a live session after this time without a message in either direction. Messages of the
    /// client that cost nothing, such as `KeepAlive`, do not count. Also ends an HTTP answer that the
    /// client does not read for this time.
    pub idle_timeout_secs: u64,
    /// Longest time to receive the whole body of a request. A body that arrives slowly keeps its
    /// slot for this time at most.
    pub request_timeout_secs: u64,
    /// Longest time of a live session.
    pub max_session_secs: u64,
    /// How many messages of a client a live session reads in one second. The rest waits, which
    /// slows the client down.
    pub max_messages_per_second: u64,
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
            ("request_timeout_secs", self.request_timeout_secs),
            ("max_session_secs", self.max_session_secs),
            ("max_messages_per_second", self.max_messages_per_second),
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

    pub(crate) fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    pub(crate) fn max_session(&self) -> Duration {
        Duration::from_secs(self.max_session_secs)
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
    fn a_configuration_file_cannot_allow_local_upstreams() {
        let limits = [
            "max_request_bytes",
            "max_upload_bytes",
            "max_response_bytes",
            "max_frame_bytes",
            "max_message_bytes",
            "max_concurrent",
            "max_concurrent_per_app",
            "connect_timeout_secs",
            "response_timeout_secs",
            "idle_timeout_secs",
            "request_timeout_secs",
            "max_session_secs",
            "max_messages_per_second",
            "budget_step_secs",
        ];
        let limits: serde_json::Map<_, _> = limits
            .map(|name| (name.to_string(), 1.into()))
            .into_iter()
            .collect();
        let mut file = serde_json::json!({ "limits": limits, "routes": [] });
        let config: VoiceConfig = serde_json::from_value(file.clone()).unwrap();
        assert!(!config.allow_local_upstreams_for_tests);
        file["allow_local_upstreams_for_tests"] = true.into();
        assert!(serde_json::from_value::<VoiceConfig>(file).is_err());
    }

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
