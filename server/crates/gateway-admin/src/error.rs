use gateway_store::StoreError;
use thiserror::Error;

/// Why an Admin API operation failed. The REST and gRPC layers map it to their own status codes.
#[derive(Debug, Error)]
pub enum AdminError {
    /// The caller sent a value that the gateway does not accept.
    #[error("{message}")]
    Invalid { code: &'static str, message: String },

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    /// The gateway has no backend that can answer this request.
    #[error("{0}")]
    NotSupported(String),

    /// The backend is down for now. The text is for logs, never for the caller.
    #[error("backend unavailable: {0}")]
    Unavailable(String),

    /// A feature or dependency is explicitly disabled or unavailable with a safe public message.
    #[error("{message}")]
    ServiceUnavailable { code: &'static str, message: String },

    /// The caller must wait before retrying this operation.
    #[error("{message}")]
    TooManyRequests {
        message: String,
        retry_after_secs: u64,
    },

    /// An upstream dependency failed to answer. The text is for logs, never for the caller.
    #[error("upstream error: {0}")]
    BadGateway(String),

    /// The backend failed. The text is for logs, never for the caller.
    #[error("backend error: {0}")]
    Backend(String),
}

impl AdminError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::invalid_code("invalid_input", message)
    }

    pub(crate) fn invalid_code(code: &'static str, message: impl Into<String>) -> Self {
        Self::Invalid {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn not_configured(what: &str) -> Self {
        Self::NotSupported(format!("{what} is not configured on this gateway"))
    }

    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid { code, .. } => code,
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::NotSupported(_) => "not_supported",
            Self::Unavailable(_) => "store_unavailable",
            Self::ServiceUnavailable { code, .. } => code,
            Self::TooManyRequests { .. } => "rate_limited",
            Self::BadGateway(_) => "bad_gateway",
            Self::Backend(_) => "store_error",
        }
    }

    /// Text that is safe to send to the caller. Backend details stay in the logs.
    pub fn public_message(&self) -> String {
        match self {
            Self::Unavailable(_) => "storage backend is temporarily unavailable".to_string(),
            Self::ServiceUnavailable { message, .. } => message.clone(),
            Self::TooManyRequests { message, .. } => message.clone(),
            Self::BadGateway(_) => "upstream dependency failed to answer".to_string(),
            Self::Backend(_) => "storage backend failed to answer".to_string(),
            other => other.to_string(),
        }
    }

    /// Logs the details that [`public_message`](Self::public_message) hides.
    pub(crate) fn log(&self) {
        if matches!(
            self,
            Self::Unavailable(_) | Self::BadGateway(_) | Self::Backend(_)
        ) {
            tracing::error!(error = %self, "admin backend call failed");
        }
    }
}

impl From<StoreError> for AdminError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::InvalidInput(message) => Self::invalid(message),
            StoreError::Conflict(message) => Self::Conflict(message),
            StoreError::Unavailable(message) => Self::Unavailable(message),
            StoreError::Backend(message) => Self::Backend(message),
        }
    }
}
