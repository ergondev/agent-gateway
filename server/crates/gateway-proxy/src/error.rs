use gateway_core::{redact_secrets, ConfigError, GuardError, UpstreamUrlError};
use http::StatusCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("{0}")]
    Guard(#[from] GuardError),

    #[error("invalid gateway configuration: {0}")]
    Config(#[from] ConfigError),

    #[error("SSRF protection blocked upstream host \"{host}\": {reason}")]
    SsrfBlocked { host: String, reason: String },

    #[error("insecure upstream URL scheme: {0}")]
    InsecureScheme(String),

    #[error("invalid upstream URL: {0}")]
    InvalidUrl(String),

    #[error("no matching enabled Track A upstream for route \"{route}\"")]
    NoMatchingUpstream { route: String },

    #[error("this gateway does not let callers select an upstream")]
    UpstreamPinningDisabled,

    #[error("this app is not allowed to use {0}")]
    ModelNotAllowed(String),

    #[error("too many requests run at the same time, try again later")]
    Overloaded { retry_after_secs: u64 },

    #[error("cross-dialect translation rejected: {reason}")]
    TranslationRejected { reason: String },

    #[error("cross-dialect translation failed: {0}")]
    TranslationFailed(String),

    #[error("cloud authentication failed: {0}")]
    CloudAuth(String),

    #[error("could not connect to the upstream")]
    UpstreamUnreachable,

    #[error("upstream transport error: {0}")]
    UpstreamTransport(String),

    #[error("the upstream did not answer in time")]
    UpstreamTimeout,

    /// The upstream answered, but the gateway cannot give the answer to the caller.
    #[error("unusable upstream response: {0}")]
    UpstreamResponse(String),

    #[error("all upstream attempts failed ({attempts} attempts): {message}")]
    AllUpstreamsFailed {
        attempts: usize,
        last_status: Option<u16>,
        message: String,
    },

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("request aborted")]
    Aborted,
}

impl From<UpstreamUrlError> for ProxyError {
    fn from(error: UpstreamUrlError) -> Self {
        match error {
            UpstreamUrlError::Invalid(reason) => Self::InvalidUrl(reason.to_string()),
            UpstreamUrlError::InsecureScheme(reason) => Self::InsecureScheme(reason.to_string()),
            UpstreamUrlError::Blocked { host, reason } => Self::SsrfBlocked {
                host,
                reason: reason.to_string(),
            },
            UpstreamUrlError::Retired { ref host } => Self::Guard(GuardError::RetiredProvider {
                provider: host.clone(),
                message: error.to_string(),
            }),
        }
    }
}

impl ProxyError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Guard(_)
            | Self::SsrfBlocked { .. }
            | Self::InsecureScheme(_)
            | Self::UpstreamPinningDisabled
            | Self::ModelNotAllowed(_)
            | Self::TranslationRejected { .. } => StatusCode::FORBIDDEN,
            Self::InvalidUrl(_) | Self::InvalidRequest(_) | Self::TranslationFailed(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::Config(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Overloaded { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::Aborted => StatusCode::TOO_MANY_REQUESTS,
            Self::UpstreamTimeout => StatusCode::GATEWAY_TIMEOUT,
            Self::NoMatchingUpstream { .. }
            | Self::CloudAuth(_)
            | Self::UpstreamUnreachable
            | Self::UpstreamTransport(_)
            | Self::UpstreamResponse(_) => StatusCode::BAD_GATEWAY,
            Self::AllUpstreamsFailed { last_status, .. } => last_status
                .and_then(|s| StatusCode::from_u16(s).ok())
                .unwrap_or(StatusCode::BAD_GATEWAY),
        }
    }

    /// The text for the client. It has no credentials and no upstream addresses.
    /// The `Display` text can name an address, so it is only for the log of the gateway.
    pub fn redacted_message(&self, extra_secrets: &[&str]) -> String {
        match self {
            Self::SsrfBlocked { .. } | Self::InsecureScheme(_) => {
                "the address of the upstream is not allowed by policy".to_string()
            }
            Self::Config(_) => "the gateway configuration is not valid".to_string(),
            Self::CloudAuth(_) => "the gateway could not sign in to the upstream".to_string(),
            _ => redact_secrets(&self.to_string(), extra_secrets),
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Guard(GuardError::RetiredProvider { .. }) => "retired_provider",
            Self::Guard(GuardError::OAuthOnDirectHttp { .. }) => "oauth_on_direct_http",
            Self::Guard(GuardError::PaidApiKeyOnOAuthTrack { .. }) => "paid_api_key_on_oauth",
            Self::Config(_) => "invalid_config",
            Self::SsrfBlocked { .. } => "ssrf_blocked",
            Self::InsecureScheme(_) => "insecure_scheme",
            Self::InvalidUrl(_) => "invalid_url",
            Self::NoMatchingUpstream { .. } => "no_matching_upstream",
            Self::UpstreamPinningDisabled => "upstream_pinning_disabled",
            Self::ModelNotAllowed(_) => "model_not_allowed",
            Self::Overloaded { .. } => "overloaded",
            Self::TranslationRejected { .. } => "translation_rejected",
            Self::TranslationFailed(_) => "translation_failed",
            Self::CloudAuth(_) => "cloud_auth_failed",
            Self::UpstreamUnreachable => "upstream_unreachable",
            Self::UpstreamTransport(_) => "upstream_transport_error",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpstreamResponse(_) => "upstream_response_error",
            Self::AllUpstreamsFailed { .. } => "all_upstreams_failed",
            Self::InvalidRequest(_) => "invalid_request",
            Self::Aborted => "aborted",
        }
    }
}
