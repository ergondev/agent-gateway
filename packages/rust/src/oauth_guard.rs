use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::errors::{redact_secrets, GatewayClientError, GatewayErrorCode};

pub const OAUTH_TOKEN_PREFIXES: &[&str] = &[
    "sk-ant-oat",
    "sk-ant-ort",
    "ya29.",
    "oauth_",
    "oauth2_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "1//",
    "aisg_",
];

const ALLOWED_DIRECT_HTTP_AUTH_MODES: &[&str] = &["api_key", "local"];
const ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES: &[&str] = &["api_key", "local", "none"];

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthGuardInput {
    pub provider: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<String>,
    /// Additional authMode sources (e.g. camelCase/snake_case aliases or request + override).
    #[serde(default)]
    pub auth_modes: Vec<Option<String>>,
    #[serde(default)]
    pub credential_type: Option<String>,
    /// Additional credentialType sources (e.g. both provider config and per-request, and aliases).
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

impl fmt::Debug for OAuthGuardInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        let redacted_url = self
            .base_url
            .as_deref()
            .map(|u| redact_secrets(u, &[]));
        f.debug_struct("OAuthGuardInput")
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("auth_mode", &self.auth_mode)
            .field("auth_modes", &self.auth_modes)
            .field("credential_type", &self.credential_type)
            .field("credential_types", &self.credential_types)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("base_url", &redacted_url)
            .field("headers", &redacted_headers)
            .field(
                "unsafe_allow_oauth_direct_http",
                &self.unsafe_allow_oauth_direct_http,
            )
            .finish()
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode_str(input: &str) -> String {
    let mut current = percent_decode_once(input);
    if current != input && current.contains('%') {
        current = percent_decode_once(&current);
    }
    current
}

fn strip_bearer_prefix(value: &str) -> &str {
    let trimmed = value.trim();
    if let Some(prefix) = trimmed.get(..6) {
        if prefix.eq_ignore_ascii_case("bearer") {
            if let Some(rest) = trimmed.get(6..) {
                if rest.starts_with(char::is_whitespace) || rest.starts_with(':') {
                    return rest.trim_start_matches(|c: char| c.is_whitespace() || c == ':').trim();
                }
            }
        }
    }
    trimmed
}

fn decode_basic_auth(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let prefix = trimmed.get(..5)?;
    if !prefix.eq_ignore_ascii_case("basic") {
        return None;
    }
    let rest = trimmed.get(5..)?;
    if !rest.starts_with(char::is_whitespace) && !rest.starts_with(':') {
        return None;
    }
    let encoded = rest
        .trim_start_matches(|c: char| c.is_whitespace() || c == ':')
        .trim()
        .trim_matches(|c| c == '"' || c == '\'');
    if encoded.is_empty() {
        return None;
    }
    let decoded_bytes = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .ok()?;
    Some(String::from_utf8_lossy(&decoded_bytes).into_owned())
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

fn scan_embedded_oauth_token(raw: &str, depth: u8) -> bool {
    if looks_like_oauth_credential(Some(raw)) {
        return true;
    }

    if depth < 2 {
        if let Some(decoded_basic) = decode_basic_auth(raw) {
            if scan_embedded_oauth_token(&decoded_basic, depth + 1) {
                return true;
            }
        }
    }

    // Pass 1: split on separators excluding '/' so Google refresh tokens (`1//...`) remain intact.
    for segment in raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | ',' | '&' | '=' | '#' | '?' | '"' | '\'' | ':' | '{' | '}' | '(' | ')' | '[' | ']'
            )
    }) {
        if segment.len() >= 5 && looks_like_oauth_credential(Some(segment)) {
            return true;
        }
        // Catch `1//<token>` refresh tokens embedded inside slash-delimited URL paths.
        if let Some(idx) = segment.find("/1//") {
            let candidate = &segment[idx + 1..];
            if candidate.len() >= 5 && looks_like_oauth_credential(Some(candidate)) {
                return true;
            }
        }
        // Pass 2: split on '/' to catch tokens inside URL paths or slash-delimited fields.
        if segment.contains('/') {
            for sub in segment.split('/') {
                if sub.len() >= 5 && looks_like_oauth_credential(Some(sub)) {
                    return true;
                }
            }
        }
    }

    false
}

fn contains_embedded_oauth_token(raw_value: Option<&str>) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    if scan_embedded_oauth_token(raw, 0) {
        return true;
    }
    let decoded = percent_decode_str(raw);
    decoded != raw && scan_embedded_oauth_token(&decoded, 0)
}

fn inspect_url_for_oauth(raw_url: Option<&str>) -> Option<String> {
    let raw = raw_url?;
    match Url::parse(raw) {
        Ok(parsed) => {
            let decoded_user = percent_decode_str(parsed.username());
            let decoded_pass = parsed.password().map(percent_decode_str);
            if contains_embedded_oauth_token(Some(decoded_user.as_str()))
                || contains_embedded_oauth_token(decoded_pass.as_deref())
            {
                return Some("URL credentials".to_string());
            }

            let decoded_path = percent_decode_str(parsed.path());
            if contains_embedded_oauth_token(Some(decoded_path.as_str())) {
                return Some("URL path".to_string());
            }
            if let Some(segments) = parsed.path_segments() {
                for seg in segments {
                    let decoded_seg = percent_decode_str(seg);
                    if contains_embedded_oauth_token(Some(decoded_seg.as_str())) {
                        return Some("URL path".to_string());
                    }
                }
            }

            for (key, value) in parsed.query_pairs() {
                let decoded_key = percent_decode_str(key.as_ref());
                let decoded_val = percent_decode_str(value.as_ref());
                let lower_key = decoded_key.to_ascii_lowercase();
                if lower_key == "access_token"
                    || lower_key == "oauth_token"
                    || lower_key == "id_token"
                    || contains_embedded_oauth_token(Some(decoded_key.as_str()))
                    || contains_embedded_oauth_token(Some(decoded_val.as_str()))
                {
                    return Some(format!("URL query parameter \"{decoded_key}\""));
                }
            }

            if let Some(fragment) = parsed.fragment() {
                let decoded_fragment = percent_decode_str(fragment);
                if contains_embedded_oauth_token(Some(decoded_fragment.as_str())) {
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
/// Rejects non-allowlisted authMode/credentialType values, conflicting aliases, or OAuth credentials
/// unless `unsafe_allow_oauth_direct_http == true`.
pub fn assert_direct_http_allowed(input: &OAuthGuardInput) -> Result<(), GatewayClientError> {
    if input.unsafe_allow_oauth_direct_http {
        return Ok(());
    }

    let mut all_auth_modes: Vec<&str> = Vec::new();
    if let Some(am) = input.auth_mode.as_deref() {
        all_auth_modes.push(am);
    }
    for am in &input.auth_modes {
        if let Some(s) = am.as_deref() {
            all_auth_modes.push(s);
        }
    }
    let mut seen_auth_modes: BTreeSet<String> = BTreeSet::new();
    for raw_mode in all_auth_modes {
        let normalized = raw_mode.trim().to_ascii_lowercase();
        if !ALLOWED_DIRECT_HTTP_AUTH_MODES.contains(&normalized.as_str()) {
            return Err(oauth_err(
                input,
                format!(
                    "Direct HTTP inference is forbidden for authMode \"{raw_mode}\". Only \"api_key\" and \"local\" are allowed. Use the official provider SDK or unmodified CLI adapter instead."
                ),
            ));
        }
        seen_auth_modes.insert(normalized);
    }
    if seen_auth_modes.len() > 1 {
        return Err(oauth_err(
            input,
            "Conflicting authMode values detected in direct HTTP configuration.",
        ));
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
    let mut seen_cred_types: BTreeSet<String> = BTreeSet::new();
    for raw_type in all_cred_types {
        let normalized = raw_type.trim().to_ascii_lowercase();
        if !ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES.contains(&normalized.as_str()) {
            return Err(oauth_err(
                input,
                format!(
                    "Direct HTTP inference is forbidden for credentialType \"{raw_type}\". Only \"api_key\", \"local\", and \"none\" are allowed. Use the official provider SDK or unmodified CLI adapter instead."
                ),
            ));
        }
        seen_cred_types.insert(normalized);
    }
    if seen_cred_types.len() > 1 {
        return Err(oauth_err(
            input,
            "Conflicting credentialType values detected in direct HTTP configuration.",
        ));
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
