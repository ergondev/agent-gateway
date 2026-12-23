use std::collections::BTreeMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::errors::{GatewayClientError, GatewayErrorCode};

pub const OAUTH_TOKEN_PREFIXES: &[&str] = &[
    "sk-ant-oat",
    "sk-ant-ort",
    "ya29.",
    "oauth_",
    "oauth2_",
    "gho_",
    "ghu_",
    "aisg_",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthGuardInput {
    pub provider: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<String>,
    #[serde(default)]
    pub credential_type: Option<String>,
    /// Additional credentialType sources (e.g. both provider config and per-request).
    /// Rejects if ANY is OAuth.
    #[serde(default)]
    pub credential_types: Vec<Option<String>>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(
        default,
        rename = "unsafeAllowOAuthDirectHttp",
        alias = "unsafeAllowOauthDirectHttp"
    )]
    pub unsafe_allow_oauth_direct_http: bool,
}

fn strip_bearer_prefix(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 7 && trimmed[..6].eq_ignore_ascii_case("bearer") {
        let rest = &trimmed[6..];
        if rest.starts_with(char::is_whitespace) {
            return rest.trim();
        }
    }
    trimmed
}

fn decode_jwt_payload(token: &str) -> Option<serde_json::Map<String, Value>> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload_segment = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || payload_segment.len() < 4 {
        return None;
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(payload_segment)
        .or_else(|_| URL_SAFE.decode(payload_segment))
        .or_else(|_| {
            let mut standard = payload_segment.replace('-', "+").replace('_', "/");
            while standard.len() % 4 != 0 {
                standard.push('=');
            }
            STANDARD.decode(standard)
        })
        .ok()?;

    let json = String::from_utf8(decoded).ok()?;
    let parsed: Value = serde_json::from_str(&json).ok()?;
    parsed.as_object().cloned()
}

pub fn looks_like_oauth_credential(raw_value: Option<&str>) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    let token = strip_bearer_prefix(raw);
    if token.is_empty() {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    for prefix in OAUTH_TOKEN_PREFIXES {
        if lower.starts_with(prefix) {
            return true;
        }
    }

    if let Some(jwt_payload) = decode_jwt_payload(token) {
        let has_oauth_claim = jwt_payload.contains_key("scope")
            || jwt_payload.contains_key("scp")
            || jwt_payload.contains_key("azp")
            || jwt_payload.contains_key("client_id")
            || jwt_payload.contains_key("https://api.openai.com/auth");
        let iss = jwt_payload
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_provider_oauth_issuer = iss.contains("accounts.google.com")
            || iss.contains("auth.openai.com")
            || iss.contains("anthropic.com")
            || iss.contains("oauth");
        if has_oauth_claim || is_provider_oauth_issuer {
            return true;
        }
    }

    false
}

fn contains_embedded_oauth_token(raw_value: Option<&str>) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    if looks_like_oauth_credential(Some(raw)) {
        return true;
    }
    for segment in raw.split(|c: char| {
        c.is_whitespace() || matches!(c, ';' | ',' | '&' | '=' | '#' | '?')
    }) {
        if segment.len() >= 6 && looks_like_oauth_credential(Some(segment)) {
            return true;
        }
    }
    false
}

fn inspect_url_for_oauth(raw_url: Option<&str>) -> Option<String> {
    let raw = raw_url?;
    match Url::parse(raw) {
        Ok(parsed) => {
            if contains_embedded_oauth_token(Some(parsed.username()))
                || contains_embedded_oauth_token(parsed.password())
            {
                return Some("URL credentials".to_string());
            }
            for (key, value) in parsed.query_pairs() {
                let lower_key = key.to_ascii_lowercase();
                if lower_key == "access_token"
                    || lower_key == "oauth_token"
                    || lower_key == "id_token"
                    || contains_embedded_oauth_token(Some(value.as_ref()))
                {
                    return Some(format!("URL query parameter \"{key}\""));
                }
            }
            if let Some(fragment) = parsed.fragment() {
                if contains_embedded_oauth_token(Some(fragment)) {
                    return Some("URL fragment".to_string());
                }
            }
        }
        Err(_) => {
            if contains_embedded_oauth_token(Some(raw)) {
                return Some("URL".to_string());
            }
        }
    }
    None
}

fn oauth_err(input: &OAuthGuardInput, message: impl Into<String>) -> GatewayClientError {
    let mut err = GatewayClientError::new(GatewayErrorCode::OauthDirectHttpForbidden, message)
        .with_provider(&input.provider);
    if let Some(model) = &input.model {
        err = err.with_model(model);
    }
    err
}

/// Hard P0 OAuth guard for direct HTTP adapters.
/// Rejects OAuth authMode or OAuth credentials unless `unsafe_allow_oauth_direct_http == true`.
pub fn assert_direct_http_allowed(input: &OAuthGuardInput) -> Result<(), GatewayClientError> {
    if input.unsafe_allow_oauth_direct_http {
        return Ok(());
    }

    if let Some(auth_mode) = &input.auth_mode {
        if auth_mode.trim().eq_ignore_ascii_case("oauth") {
            return Err(oauth_err(
                input,
                "Direct HTTP inference is forbidden for authMode \"oauth\". Use the official provider SDK or unmodified CLI adapter instead.",
            ));
        }
    }

    let mut all_cred_types: Vec<&str> = Vec::new();
    if let Some(ct) = input.credential_type.as_deref() {
        all_cred_types.push(ct);
    }
    for ct in &input.credential_types {
        if let Some(s) = ct.as_deref() {
            all_cred_types.push(s);
        }
    }
    for raw_type in all_cred_types {
        let normalized = raw_type.trim().to_ascii_lowercase();
        if normalized == "oauth" || normalized == "oauth2" {
            return Err(oauth_err(
                input,
                "Direct HTTP inference is forbidden for OAuth credentials. Use the official provider SDK or unmodified CLI adapter instead.",
            ));
        }
    }

    if contains_embedded_oauth_token(input.api_key.as_deref()) {
        return Err(oauth_err(
            input,
            "Detected an OAuth token in direct HTTP configuration. Direct HTTP calls with OAuth credentials are forbidden.",
        ));
    }

    if let Some(url_hit) = inspect_url_for_oauth(input.base_url.as_deref()) {
        return Err(oauth_err(
            input,
            format!(
                "Detected an OAuth token in {url_hit}. Direct HTTP calls with OAuth credentials are forbidden."
            ),
        ));
    }

    for (header_name, header_value) in &input.headers {
        if contains_embedded_oauth_token(Some(header_value.as_str())) {
            return Err(oauth_err(
                input,
                format!(
                    "Detected an OAuth token in HTTP header \"{header_name}\". Direct HTTP calls with OAuth credentials are forbidden."
                ),
            ));
        }
    }

    Ok(())
}
