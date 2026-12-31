use thiserror::Error;

/// Request header for attributing usage to a project identifier.
pub const HEADER_GATEWAY_PROJECT: &str = "x-gateway-project";
/// Request header for attributing usage to an issue identifier.
pub const HEADER_GATEWAY_ISSUE: &str = "x-gateway-issue";
/// Request header for attributing usage to an agent identifier.
pub const HEADER_GATEWAY_AGENT: &str = "x-gateway-agent";
/// Request header for attributing usage to a session identifier (ledger only, not a metric label).
pub const HEADER_GATEWAY_SESSION: &str = "x-gateway-session";

/// Maximum length for an application name (`app_name`).
pub const MAX_APP_NAME_LEN: usize = 64;
/// Maximum length for an attribution header value.
pub const MAX_ATTRIBUTION_LEN: usize = 128;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AttributionError {
    #[error("invalid app name: {message}")]
    InvalidAppName { message: String },

    #[error("attribution header \"{header}\" exceeds max length of {max} bytes (got {len})")]
    HeaderTooLong {
        header: &'static str,
        len: usize,
        max: usize,
    },

    #[error("invalid attribution header \"{header}\": {message}")]
    InvalidHeaderValue {
        header: &'static str,
        message: String,
    },

    #[error("missing required {HEADER_GATEWAY_PROJECT} header")]
    MissingProjectAttribution,
}

/// Source used to resolve the effective `project` attribution for a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProjectAttributionSource {
    Header,
    AppDefault,
    AppId,
}

impl ProjectAttributionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::AppDefault => "app_default",
            Self::AppId => "app_id",
        }
    }
}

/// Sanitized attribution metadata attached to an authenticated request.
///
/// All values are bounded and restricted to safe printable ASCII slug characters
/// (`[A-Za-z0-9._:/-]`) to prevent CR/LF, log, and Prometheus label injection.
/// `session` is intended for the usage ledger only and should not be used as a metric label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAttribution {
    pub app_name: String,
    pub project: Option<String>,
    pub issue: Option<String>,
    pub agent: Option<String>,
    pub session: Option<String>,
}

impl RequestAttribution {
    pub fn from_raw_headers(
        app_name: impl Into<String>,
        project: Option<&str>,
        issue: Option<&str>,
        agent: Option<&str>,
        session: Option<&str>,
    ) -> Result<Self, AttributionError> {
        let app_name = app_name.into();
        validate_app_name(&app_name)?;
        Ok(Self {
            app_name,
            project: match project {
                Some(raw) => sanitize_attribution_value(HEADER_GATEWAY_PROJECT, raw)?,
                None => None,
            },
            issue: match issue {
                Some(raw) => sanitize_attribution_value(HEADER_GATEWAY_ISSUE, raw)?,
                None => None,
            },
            agent: match agent {
                Some(raw) => sanitize_attribution_value(HEADER_GATEWAY_AGENT, raw)?,
                None => None,
            },
            session: match session {
                Some(raw) => sanitize_attribution_value(HEADER_GATEWAY_SESSION, raw)?,
                None => None,
            },
        })
    }

    /// Resolves `self.project` using the policy order:
    /// 1. Explicit `x-gateway-project` header -> `Header`
    /// 2. If `require_explicit` is true -> `Err(MissingProjectAttribution)`
    /// 3. App's configured `default_project` (trimmed non-empty) -> `AppDefault`
    /// 4. Authenticated `app_name` -> `AppId`
    pub fn resolve_project(
        &mut self,
        default_project: Option<&str>,
        require_explicit: bool,
    ) -> Result<ProjectAttributionSource, AttributionError> {
        if let Some(ref project) = self.project {
            if !project.trim().is_empty() {
                return Ok(ProjectAttributionSource::Header);
            }
        }
        if require_explicit {
            return Err(AttributionError::MissingProjectAttribution);
        }
        if let Some(raw_default) = default_project {
            if let Some(sanitized) =
                sanitize_attribution_value(HEADER_GATEWAY_PROJECT, raw_default)?
            {
                self.project = Some(sanitized);
                return Ok(ProjectAttributionSource::AppDefault);
            }
        }
        self.project = Some(self.app_name.clone());
        Ok(ProjectAttributionSource::AppId)
    }
}

/// Validates an app-level `default_project` value.
///
/// Must be trimmed non-empty, <= `MAX_ATTRIBUTION_LEN`, and contain only safe ASCII slug chars
/// with no control or newline characters.
pub fn validate_default_project(raw: &str) -> Result<String, AttributionError> {
    sanitize_attribution_value(HEADER_GATEWAY_PROJECT, raw)?.ok_or_else(|| {
        AttributionError::InvalidHeaderValue {
            header: HEADER_GATEWAY_PROJECT,
            message: "default_project must not be empty".to_string(),
        }
    })
}

/// Validates an application name used as the primary key in `app_tokens`.
pub fn validate_app_name(name: &str) -> Result<&str, AttributionError> {
    if name.is_empty() {
        return Err(AttributionError::InvalidAppName {
            message: "app name must not be empty".to_string(),
        });
    }
    if name.len() > MAX_APP_NAME_LEN {
        return Err(AttributionError::InvalidAppName {
            message: format!("app name exceeds max length of {MAX_APP_NAME_LEN} bytes"),
        });
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(AttributionError::InvalidAppName {
            message: "app name must start with an ASCII letter or digit".to_string(),
        });
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AttributionError::InvalidAppName {
            message: "app name may only contain ASCII letters, digits, '.', '_', or '-'"
                .to_string(),
        });
    }
    Ok(name)
}

/// Validates and normalizes an attribution header value.
///
/// Rejects CR/LF, control characters, whitespace inside values, non-ASCII characters,
/// punctuation that can break logs/metrics, and values longer than `MAX_ATTRIBUTION_LEN`.
pub fn sanitize_attribution_value(
    header: &'static str,
    raw: &str,
) -> Result<Option<String>, AttributionError> {
    if raw
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b.is_ascii_control())
    {
        return Err(AttributionError::InvalidHeaderValue {
            header,
            message: "contains forbidden control or newline character".to_string(),
        });
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_ATTRIBUTION_LEN {
        return Err(AttributionError::HeaderTooLong {
            header,
            len: trimmed.len(),
            max: MAX_ATTRIBUTION_LEN,
        });
    }
    if !trimmed.bytes().all(is_allowed_attribution_byte) {
        return Err(AttributionError::InvalidHeaderValue {
            header,
            message: "may only contain printable ASCII slug characters [A-Za-z0-9._:/-]"
                .to_string(),
        });
    }

    Ok(Some(trimmed.to_string()))
}

fn is_allowed_attribution_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
}
