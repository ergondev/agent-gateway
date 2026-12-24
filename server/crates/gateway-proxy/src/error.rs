use gateway_core::{redact_secrets, GuardError};
use http::StatusCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("{0}")]
    Guard(#[from] GuardError),

    #[error("SSRF protection blocked upstream host \"{host}\": {reason}")]
    SsrfBlocked { host: String, reason: String },

    #[error("insecure upstream URL scheme: {0}")]
    InsecureScheme(String),

    #[error("invalid upstream URL: {0}")]
    InvalidUrl(String),

    #[error("no matching enabled Track A upstream for route \"{route}\"")]
    NoMatchingUpstream { route: String },

    #[error("all matching upstreams for provider \"{provider}\" are cooling down")]
    NoHealthyUpstream { provider: String },

    #[error("cross-dialect translation rejected: {reason}")]
    TranslationRejected { reason: String },

    #[error("cross-dialect translation failed: {0}")]
    TranslationFailed(String),

    #[error("cloud authentication failed: {0}")]
    CloudAuth(String),

    #[error("upstream transport error: {0}")]
    UpstreamTransport(String),

    #[error("all upstream attempts failed ({attempts} attempts): {message}")]
    AllUpstreamsFailed {
        attempts: usize,
        last_status: Option<u16>,
        message: String,
    },

    #[error("invalid request: {0}")]
    InvalidRequest(String),
}

impl ProxyError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Guard(_) => StatusCode::FORBIDDEN,
            Self::SsrfBlocked { .. } | Self::InsecureScheme(_) => StatusCode::FORBIDDEN,
            Self::InvalidUrl(_) | Self::InvalidRequest(_) | Self::TranslationFailed(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::TranslationRejected { .. } => StatusCode::FORBIDDEN,
            Self::NoMatchingUpstream { .. } => StatusCode::BAD_GATEWAY,
            Self::NoHealthyUpstream { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::CloudAuth(_) => StatusCode::BAD_GATEWAY,
            Self::UpstreamTransport(_) => StatusCode::BAD_GATEWAY,
            Self::AllUpstreamsFailed { last_status, .. } => last_status
                .and_then(|s| StatusCode::from_u16(s).ok())
                .unwrap_or(StatusCode::BAD_GATEWAY),
        }
    }

    pub fn redacted_message(&self, extra_secrets: &[&str]) -> String {
        redact_secrets(&self.to_string(), extra_secrets)
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Guard(GuardError::RetiredProvider { .. }) => "retired_provider",
            Self::Guard(GuardError::OAuthOnDirectHttp { .. }) => "oauth_on_direct_http",
            Self::Guard(GuardError::PaidApiKeyOnOAuthTrack { .. }) => "paid_api_key_on_oauth",
            Self::SsrfBlocked { .. } => "ssrf_blocked",
            Self::InsecureScheme(_) => "insecure_scheme",
            Self::InvalidUrl(_) => "invalid_url",
            Self::NoMatchingUpstream { .. } => "no_matching_upstream",
            Self::NoHealthyUpstream { .. } => "no_healthy_upstream",
            Self::TranslationRejected { .. } => "translation_rejected",
            Self::TranslationFailed(_) => "translation_failed",
            Self::CloudAuth(_) => "cloud_auth_failed",
            Self::UpstreamTransport(_) => "upstream_transport_error",
            Self::AllUpstreamsFailed { .. } => "all_upstreams_failed",
            Self::InvalidRequest(_) => "invalid_request",
        }
    }
}
