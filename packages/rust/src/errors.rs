use std::fmt;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayErrorCode {
    OauthDirectHttpForbidden,
    Cancelled,
    Timeout,
    RateLimited,
    Overload,
    AuthFailed,
    ProviderUnavailable,
    InvalidRequest,
    UpstreamError,
}

impl GatewayErrorCode {
    pub fn default_retryable(self) -> bool {
        match self {
            GatewayErrorCode::OauthDirectHttpForbidden => false,
            GatewayErrorCode::Cancelled => false,
            GatewayErrorCode::Timeout => true,
            GatewayErrorCode::RateLimited => true,
            GatewayErrorCode::Overload => true,
            GatewayErrorCode::AuthFailed => false,
            GatewayErrorCode::ProviderUnavailable => true,
            GatewayErrorCode::InvalidRequest => false,
            GatewayErrorCode::UpstreamError => true,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GatewayErrorCode::OauthDirectHttpForbidden => "oauth_direct_http_forbidden",
            GatewayErrorCode::Cancelled => "cancelled",
            GatewayErrorCode::Timeout => "timeout",
            GatewayErrorCode::RateLimited => "rate_limited",
            GatewayErrorCode::Overload => "overload",
            GatewayErrorCode::AuthFailed => "auth_failed",
            GatewayErrorCode::ProviderUnavailable => "provider_unavailable",
            GatewayErrorCode::InvalidRequest => "invalid_request",
            GatewayErrorCode::UpstreamError => "upstream_error",
        }
    }
}

impl fmt::Display for GatewayErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn default_error_name() -> Option<String> {
    Some("GatewayClientError".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClientError {
    #[serde(default = "default_error_name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub code: GatewayErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub retryable: bool,
}

impl GatewayClientError {
    pub fn new(code: GatewayErrorCode, message: impl Into<String>) -> Self {
        Self {
            name: default_error_name(),
            code,
            message: message.into(),
            provider: None,
            model: None,
            status_code: None,
            retryable: code.default_retryable(),
        }
    }

    pub fn with_provider(mut self, provider: impl Into<String>) -> Self {
        self.provider = Some(provider.into());
        self
    }

    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    pub fn with_status_code(mut self, status_code: u16) -> Self {
        self.status_code = Some(status_code);
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }
}

impl fmt::Display for GatewayClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for GatewayClientError {}

pub fn classify_http_status(status: u16) -> GatewayErrorCode {
    match status {
        401 | 403 => GatewayErrorCode::AuthFailed,
        429 => GatewayErrorCode::RateLimited,
        503 | 529 => GatewayErrorCode::Overload,
        408 | 504 => GatewayErrorCode::Timeout,
        400 | 404 | 422 => GatewayErrorCode::InvalidRequest,
        _ => GatewayErrorCode::UpstreamError,
    }
}

struct RedactionPatterns {
    url_userinfo: Regex,
    url_query: Regex,
    auth_header: Regex,
    api_key_header: Regex,
    bearer: Regex,
    tokens: Regex,
}

fn redaction_patterns() -> &'static RedactionPatterns {
    static PATTERNS: OnceLock<RedactionPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| RedactionPatterns {
        url_userinfo: Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s]+)@")
            .expect("valid url_userinfo regex"),
        url_query: Regex::new(r#"(?i)([a-z][a-z0-9+.-]*://[^\s?#"'<>()]+)\?[^\s#"'<>()\]]+"#)
            .expect("valid url_query regex"),
        auth_header: Regex::new(
            r"(?i)(\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer\s+)?)\S+",
        )
        .expect("valid auth_header regex"),
        api_key_header: Regex::new(r"(?i)(\b(?:x-api-key|x-goog-api-key|api-key)\s*:\s*)\S+")
            .expect("valid api_key_header regex"),
        bearer: Regex::new(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{6,}")
            .expect("valid bearer regex"),
        tokens: Regex::new(
            r"(?:\b(?:sk-(?:ant-(?:oat|ort|api\d*)|proj|live|test|)[A-Za-z0-9._-]{4,}|ya29\.[A-Za-z0-9._-]+|gh[oupsr]_[A-Za-z0-9_]+|oauth2?_[A-Za-z0-9._-]+|aisg_[A-Za-z0-9._-]+|AIza[A-Za-z0-9_-]{10,})\b|\b1//[A-Za-z0-9._-]{4,})",
        )
        .expect("valid tokens regex"),
    })
}

/// Redacts credentials, URL userinfo/query, and explicit secret values from error text.
pub fn redact_secrets(text: &str, extra_secrets: &[&str]) -> String {
    let mut result = text.to_string();
    for secret in extra_secrets {
        if secret.len() >= 4 {
            result = result.replace(secret, "[REDACTED]");
            let trimmed = secret.trim();
            if trimmed.len() >= 4 && trimmed != *secret {
                result = result.replace(trimmed, "[REDACTED]");
            }
        }
    }

    let patterns = redaction_patterns();
    result = patterns
        .url_userinfo
        .replace_all(&result, "${1}[REDACTED]@")
        .into_owned();
    result = patterns
        .url_query
        .replace_all(&result, "${1}?[REDACTED]")
        .into_owned();
    result = patterns
        .auth_header
        .replace_all(&result, "${1}[REDACTED]")
        .into_owned();
    result = patterns
        .api_key_header
        .replace_all(&result, "${1}[REDACTED]")
        .into_owned();
    result = patterns
        .bearer
        .replace_all(&result, "${1}[REDACTED]")
        .into_owned();
    result = patterns.tokens.replace_all(&result, "[REDACTED]").into_owned();
    result
}

#[derive(Default)]
pub struct ErrorContext<'a> {
    pub provider: Option<&'a str>,
    pub model: Option<&'a str>,
    pub fallback_code: Option<GatewayErrorCode>,
    pub secrets: &'a [&'a str],
}

impl fmt::Debug for ErrorContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErrorContext")
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("fallback_code", &self.fallback_code)
            .field("secrets_count", &self.secrets.len())
            .finish()
    }
}

pub fn normalize_error_message(
    error_name: Option<&str>,
    raw_message: &str,
    ctx: &ErrorContext<'_>,
) -> GatewayClientError {
    let safe_message = redact_secrets(raw_message, ctx.secrets);
    let code = if error_name == Some("AbortError") {
        GatewayErrorCode::Cancelled
    } else {
        let lower = safe_message.to_ascii_lowercase();
        if lower.contains("rate limit") || lower.contains("429") {
            GatewayErrorCode::RateLimited
        } else if lower.contains("overload") || lower.contains("529") {
            GatewayErrorCode::Overload
        } else if lower.contains("unauthorized")
            || lower.contains("authentication")
            || lower.contains("invalid api key")
        {
            GatewayErrorCode::AuthFailed
        } else if lower.contains("timeout") || lower.contains("timed out") {
            GatewayErrorCode::Timeout
        } else {
            ctx.fallback_code.unwrap_or(GatewayErrorCode::UpstreamError)
        }
    };

    let msg = if safe_message.is_empty() {
        match code {
            GatewayErrorCode::Cancelled => "Request cancelled".to_string(),
            _ => "Upstream provider error".to_string(),
        }
    } else {
        safe_message
    };

    let mut err = GatewayClientError::new(code, msg);
    if let Some(p) = ctx.provider {
        err = err.with_provider(p);
    }
    if let Some(m) = ctx.model {
        err = err.with_model(m);
    }
    err
}

pub fn redact_gateway_error(
    error: GatewayClientError,
    ctx: &ErrorContext<'_>,
) -> GatewayClientError {
    let redacted = redact_secrets(&error.message, ctx.secrets);
    GatewayClientError {
        name: error.name.or_else(default_error_name),
        code: error.code,
        message: redacted,
        provider: error.provider.or_else(|| ctx.provider.map(str::to_string)),
        model: error.model.or_else(|| ctx.model.map(str::to_string)),
        status_code: error.status_code,
        retryable: error.retryable,
    }
}
