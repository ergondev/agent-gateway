//! Events of a turn, in the shape of `spec/schemas/stream-event.schema.json`.

use std::time::Duration;

use serde::{Serialize, Serializer};

use crate::engine::Engine;
use crate::route_class::AccountSignal;
use crate::store::SessionUsage;

/// One event of a turn. The last one is `Done` or `Error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnEvent {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub provider: Engine,
    pub model: String,
    #[serde(flatten)]
    pub kind: TurnEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum TurnEventKind {
    Start {
        auth_mode: &'static str,
        request_id: String,
    },
    ThinkingDelta {
        delta: String,
    },
    TextDelta {
        delta: String,
    },
    /// All tokens of the turn so far, so a later event replaces an earlier one.
    Usage {
        usage: SessionUsage,
    },
    Done {
        finish_reason: FinishReason,
        #[serde(serialize_with = "usage_without_cost")]
        usage: SessionUsage,
    },
    Error {
        error: TurnError,
    },
}

/// A subscription login has no price per call, so the required cost field is zero.
fn usage_without_cost<S: Serializer>(usage: &SessionUsage, to: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Contract<'a> {
        #[serde(flatten)]
        usage: &'a SessionUsage,
        cost_usd_micros: u64,
    }
    Contract {
        usage,
        cost_usd_micros: 0,
    }
    .serialize(to)
}

/// Why a model stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    Length,
    ContentFilter,
    Unknown,
}

/// Error codes of the shared contract that a turn can end with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnErrorCode {
    Cancelled,
    Timeout,
    RateLimited,
    Overload,
    AuthFailed,
    ProviderUnavailable,
    InvalidRequest,
    UpstreamError,
}

impl TurnErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::RateLimited => "rate_limited",
            Self::Overload => "overload",
            Self::AuthFailed => "auth_failed",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::InvalidRequest => "invalid_request",
            Self::UpstreamError => "upstream_error",
        }
    }

    /// Follows `spec/vectors/error-taxonomy.json`, like every SDK.
    fn from_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::AuthFailed,
            429 => Self::RateLimited,
            503 | 529 => Self::Overload,
            408 | 504 => Self::Timeout,
            400 | 404 | 422 => Self::InvalidRequest,
            _ => Self::UpstreamError,
        }
    }

    fn is_retryable(self) -> bool {
        !matches!(
            self,
            Self::Cancelled | Self::AuthFailed | Self::InvalidRequest
        )
    }
}

/// Why a turn failed. The message holds no login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnError {
    pub code: TurnErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub retryable: bool,
    /// True when [`super::Turn::runaway_abort`] stopped the turn. The shared contract has no code
    /// for that, so the code is `cancelled`.
    #[serde(skip)]
    pub runaway: bool,
    /// When the account may work again, if the vendor said so.
    #[serde(skip)]
    pub(super) retry_after: Option<Duration>,
}

impl TurnError {
    pub(super) fn new(code: TurnErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            status_code: None,
            retryable: code.is_retryable(),
            runaway: false,
            retry_after: None,
        }
    }

    /// A failure that the vendor caused. Without a status it says nothing about the account.
    pub(super) fn upstream(message: String, status: Option<u16>) -> Self {
        let status = status.filter(|status| (400..600).contains(status));
        let code = status.map_or(TurnErrorCode::UpstreamError, TurnErrorCode::from_status);
        Self {
            status_code: status,
            ..Self::new(code, message)
        }
    }

    pub(super) fn signal(&self) -> Option<AccountSignal> {
        self.status_code
            .map(|status| AccountSignal::from_status(status, self.retry_after))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn event(kind: TurnEventKind) -> serde_json::Value {
        let event = TurnEvent {
            timestamp_ms: 5,
            elapsed_ms: 2,
            provider: Engine::Claude,
            model: "m".to_string(),
            kind,
        };
        serde_json::to_value(event).expect("events are plain JSON")
    }

    #[test]
    fn events_match_the_shared_contract() {
        let start = TurnEventKind::Start {
            auth_mode: "cli",
            request_id: "r".to_string(),
        };
        assert_eq!(
            event(start),
            json!({"type": "start", "timestampMs": 5, "elapsedMs": 2, "provider": "claude",
                   "model": "m", "authMode": "cli", "requestId": "r"})
        );
        let done = TurnEventKind::Done {
            finish_reason: FinishReason::ContentFilter,
            usage: SessionUsage {
                input_tokens: 1,
                ..SessionUsage::default()
            },
        };
        assert_eq!(
            event(done),
            json!({"type": "done", "timestampMs": 5, "elapsedMs": 2, "provider": "claude",
                   "model": "m", "finishReason": "content_filter",
                   "usage": {"inputTokens": 1, "outputTokens": 0, "reasoningTokens": 0,
                             "cacheReadTokens": 0, "cacheWriteTokens": 0, "costUsdMicros": 0}})
        );
        let error = TurnError::upstream("slow down".to_string(), Some(429));
        assert_eq!(
            event(TurnEventKind::Error { error }),
            json!({"type": "error", "timestampMs": 5, "elapsedMs": 2, "provider": "claude",
                   "model": "m", "error": {"code": "rate_limited", "message": "slow down",
                                           "statusCode": 429, "retryable": true}})
        );
    }

    #[test]
    fn errors_follow_the_shared_taxonomy() {
        let spec = include_str!("../../../../../spec/vectors/error-taxonomy.json");
        let spec: serde_json::Value = serde_json::from_str(spec).expect("valid JSON");
        let mappings = spec["httpStatusMappings"].as_array().expect("a list");
        assert!(mappings.len() > 10);
        for mapping in mappings {
            let status = mapping["status"]
                .as_u64()
                .and_then(|s| u16::try_from(s).ok());
            let error = TurnError::upstream("text".to_string(), status);
            assert_eq!(mapping["code"], error.code.as_str(), "{mapping}");
            assert_eq!(mapping["retryable"], error.retryable, "{mapping}");
        }
        // The table leaves these out, and every SDK then reports an upstream error.
        for status in [402, 418, 501] {
            let error = TurnError::upstream("text".to_string(), Some(status));
            assert_eq!(error.code, TurnErrorCode::UpstreamError, "{status}");
        }
        let defaults = &spec["retryableDefaults"];
        for code in [
            TurnErrorCode::Cancelled,
            TurnErrorCode::Timeout,
            TurnErrorCode::RateLimited,
            TurnErrorCode::Overload,
            TurnErrorCode::AuthFailed,
            TurnErrorCode::ProviderUnavailable,
            TurnErrorCode::InvalidRequest,
            TurnErrorCode::UpstreamError,
        ] {
            assert_eq!(json!(code), code.as_str());
            assert_eq!(defaults[code.as_str()], code.is_retryable(), "{code:?}");
        }
    }

    #[test]
    fn a_failure_without_a_status_gives_no_account_signal() {
        let crash = TurnError::upstream("crash".to_string(), None);
        assert_eq!(crash.code, TurnErrorCode::UpstreamError);
        assert_eq!(crash.signal(), None);
        // A CLI can print any number, but only an error status is one.
        for status in [0, 200, 399, 600] {
            let odd = TurnError::upstream("odd".to_string(), Some(status));
            assert_eq!((odd.status_code, odd.signal()), (None, None), "{status}");
        }
    }
}
