//! Request errors and their HTTP form.

use axum::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use gateway_core::{redact_secrets, GuardError};
use serde_json::json;
use thiserror::Error;

use crate::budget::{VoiceBill, VoiceRefusal, VoiceReport};

#[derive(Debug, Error)]
pub(crate) enum VoiceError {
    #[error("the request has no authenticated app")]
    Unauthenticated,

    #[error("{0}")]
    InvalidRequest(String),

    #[error("the request body is larger than the configured limit")]
    TooLarge,

    #[error("the request body did not arrive in time")]
    SlowRequest,

    #[error("model \"{0}\" is not available for this operation")]
    UnknownModel(String),

    #[error("{0}")]
    Guard(#[from] GuardError),

    /// The log has the host. A client must not learn names of the private network.
    #[error("the address of the upstream is blocked")]
    Blocked,

    #[error("{0}")]
    Refused(#[from] VoiceRefusal),

    #[error("too many voice requests run at the same time")]
    Busy,

    #[error("the gateway is shutting down")]
    Draining { retry_after_secs: u64 },

    #[error("the upstream answered with status {status}: {message}")]
    UpstreamStatus {
        status: StatusCode,
        message: String,
        retry_after: Option<HeaderValue>,
    },

    #[error("the upstream did not answer in time")]
    UpstreamTimeout,

    #[error("{message}")]
    Upstream {
        message: &'static str,
        /// The request did not reach the upstream.
        unsent: bool,
    },

    #[error("the gateway stopped the request because of an internal error")]
    Internal,
}

impl VoiceError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidRequest(message.into())
    }

    pub(crate) fn upstream(message: &'static str) -> Self {
        Self::Upstream {
            message,
            unsent: false,
        }
    }

    /// The HTTP status and the machine-readable code.
    pub(crate) fn classify(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"),
            Self::SlowRequest => (StatusCode::REQUEST_TIMEOUT, "request_timeout"),
            Self::UnknownModel(_) => (StatusCode::NOT_FOUND, "model_not_found"),
            Self::Guard(error) => (StatusCode::FORBIDDEN, guard_code(error)),
            Self::Blocked => (StatusCode::FORBIDDEN, "ssrf_blocked"),
            Self::Refused(VoiceRefusal::Refused {
                code,
                retry_after_secs,
                ..
            }) => match retry_after_secs {
                Some(_) => (StatusCode::TOO_MANY_REQUESTS, code),
                None => (StatusCode::FORBIDDEN, code),
            },
            Self::Refused(VoiceRefusal::Unavailable) => {
                (StatusCode::SERVICE_UNAVAILABLE, "budget_unavailable")
            }
            Self::Busy => (StatusCode::TOO_MANY_REQUESTS, "too_many_sessions"),
            Self::Draining { .. } => (StatusCode::SERVICE_UNAVAILABLE, "draining"),
            Self::UpstreamStatus { status, .. } => match status.as_u16() {
                400 | 404 | 409 | 413 | 415 | 422 => (*status, "upstream_rejected"),
                429 => (*status, "rate_limited"),
                // The token of the app is valid, so a 401 here would mislead the client.
                401 | 403 => (StatusCode::BAD_GATEWAY, "upstream_auth_failed"),
                _ => (StatusCode::BAD_GATEWAY, "upstream_error"),
            },
            Self::UpstreamTimeout => (StatusCode::GATEWAY_TIMEOUT, "upstream_timeout"),
            Self::Upstream { .. } => (StatusCode::BAD_GATEWAY, "upstream_error"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }

    /// What the budget must know about a request that failed.
    pub(crate) fn report(&self) -> VoiceReport {
        let (bill, failed) = match self {
            Self::UpstreamStatus { status, .. } => {
                // These depend on the provider account or its load, not on the client.
                let not_the_client = matches!(status.as_u16(), 401 | 403 | 408 | 429);
                let failed = status.is_client_error() && !not_the_client;
                (VoiceBill::Nothing, failed.then_some(true))
            }
            Self::UpstreamTimeout | Self::Upstream { unsent: false, .. } => {
                (VoiceBill::Unknown, None)
            }
            _ => (VoiceBill::Nothing, None),
        };
        VoiceReport {
            bill,
            status_code: Some(self.classify().0.as_u16()),
            failed,
        }
    }
}

pub(crate) fn guard_code(error: &GuardError) -> &'static str {
    match error {
        GuardError::RetiredProvider { .. } => "retired_provider",
        GuardError::OAuthOnDirectHttp { .. } => "oauth_on_direct_http",
        GuardError::PaidApiKeyOnOAuthTrack { .. } => "paid_api_key_on_oauth",
    }
}

impl IntoResponse for VoiceError {
    fn into_response(self) -> Response {
        let (status, code) = self.classify();
        let message = redact_secrets(&self.to_string(), &[]);
        let body = Json(json!({ "error": code, "message": message }));
        let mut response = (status, body).into_response();
        let header = match self {
            Self::Unauthenticated => Some((
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"gateway\""),
            )),
            Self::Draining { retry_after_secs }
            | Self::Refused(VoiceRefusal::Refused {
                retry_after_secs: Some(retry_after_secs),
                ..
            }) => Some((RETRY_AFTER, HeaderValue::from(retry_after_secs))),
            Self::UpstreamStatus {
                retry_after: Some(value),
                ..
            } => Some((RETRY_AFTER, value)),
            _ => None,
        };
        if let Some((name, value)) = header {
            response.headers_mut().insert(name, value);
        }
        response
    }
}
