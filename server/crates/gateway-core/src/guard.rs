use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::OnceLock;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::GuardError;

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

pub const PAID_API_KEY_PREFIXES: &[&str] = &[
    "sk-proj-",
    "sk-ant-api",
    "aiza",
    "xai-",
    "sk-live-",
    "sk-test-",
];

pub const RETIRED_PROVIDERS: &[&str] = &["kimi", "moonshot"];

const ALLOWED_DIRECT_HTTP_AUTH_MODES: &[&str] = &["api_key", "local", "ai_cloud_sso", "none"];
const ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES: &[&str] = &["api_key", "local", "ai_cloud_sso", "none"];

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthGuardInput {
    pub provider: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<String>,
    #[serde(default)]
    pub auth_modes: Vec<Option<String>>,
    #[serde(default)]
    pub credential_type: Option<String>,
    #[serde(default)]
    pub credential_types: Vec<Option<String>>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl fmt::Debug for OAuthGuardInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        let redacted_url = self.base_url.as_deref().map(|u| redact_secrets(u, &[]));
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
            .finish()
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
            r"(?:\b(?:sk-(?:ant-(?:oat|ort|api\d*)|proj|live|test|)[A-Za-z0-9._-]{4,}|ya29\.[A-Za-z0-9._-]+|gh[oupsr]_[A-Za-z0-9_]+|oauth2?_[A-Za-z0-9._-]+|aisg_[A-Za-z0-9._-]+|xai-[A-Za-z0-9._-]{6,}|AIza[A-Za-z0-9_-]{10,})\b|\b1//[A-Za-z0-9._-]{4,})",
        )
        .expect("valid tokens regex"),
    })
}

/// Redacts credentials, URL userinfo/query, and explicit secret values in linear time.
/// The Rust `regex` crate uses a finite-automaton engine with guaranteed O(n) matching and no ReDoS.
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
    result = patterns
        .tokens
        .replace_all(&result, "[REDACTED]")
        .into_owned();
    result
}

/// Returns true when the given provider identifier refers to a retired provider (`kimi` or `moonshot`).
pub fn is_retired_provider(provider: &str) -> bool {
    let lower = provider.trim().to_ascii_lowercase();
    RETIRED_PROVIDERS.iter().any(|retired| {
        lower == *retired
            || lower.starts_with(&format!("{retired}-"))
            || lower.starts_with(&format!("{retired}_"))
            || lower.starts_with(&format!("{retired}/"))
            || lower.contains(retired)
    })
}

fn check_retired_provider(provider: &str) -> Result<(), GuardError> {
    if is_retired_provider(provider) {
        return Err(GuardError::RetiredProvider {
            provider: provider.to_string(),
            message: "Kimi and Moonshot providers are retired and rejected by policy.".to_string(),
        });
    }
    Ok(())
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

fn strip_auth_wrappers(value: &str) -> &str {
    let mut trimmed = value.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if let Some(prefix) = trimmed.get(..6) {
        if prefix.eq_ignore_ascii_case("bearer") {
            if let Some(rest) = trimmed.get(6..) {
                if rest.starts_with(char::is_whitespace) || rest.starts_with(':') {
                    trimmed = rest
                        .trim_start_matches(|c: char| c.is_whitespace() || c == ':')
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'')
                        .trim();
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
    let header_segment = parts.next()?;
    let payload_segment = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || payload_segment.len() < 4 || !header_segment.starts_with("eyJ") {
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
    let token = strip_auth_wrappers(raw);
    if token.is_empty() {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if OAUTH_TOKEN_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }

    if let Some(jwt_payload) = decode_jwt_payload(token) {
        let has_oauth_claim = jwt_payload.contains_key("scope")
            || jwt_payload.contains_key("scp")
            || jwt_payload.contains_key("scopes")
            || jwt_payload.contains_key("azp")
            || jwt_payload.contains_key("client_id")
            || jwt_payload.contains_key("tid")
            || jwt_payload.contains_key("oid")
            || jwt_payload.contains_key("https://api.openai.com/auth");
        let iss = jwt_payload
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_provider_oauth_issuer = iss.contains("accounts.google.com")
            || iss.contains("auth.openai.com")
            || iss.contains("anthropic.com")
            || iss.contains("login.microsoftonline.com")
            || iss.contains("oauth")
            || iss.contains("oidc");
        if has_oauth_claim || is_provider_oauth_issuer {
            return true;
        }
    }

    false
}

pub fn looks_like_paid_api_key(raw_value: Option<&str>) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    let token = strip_auth_wrappers(raw);
    if token.is_empty() {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    PAID_API_KEY_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn scan_embedded_token<F>(raw: &str, depth: u8, matcher: &F) -> bool
where
    F: Fn(Option<&str>) -> bool,
{
    if matcher(Some(raw)) {
        return true;
    }

    if depth < 2 {
        if let Some(decoded_basic) = decode_basic_auth(raw) {
            if scan_embedded_token(&decoded_basic, depth + 1, matcher) {
                return true;
            }
        }
    }

    for segment in raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | ','
                    | '&'
                    | '='
                    | '#'
                    | '?'
                    | '"'
                    | '\''
                    | ':'
                    | '{'
                    | '}'
                    | '('
                    | ')'
                    | '['
                    | ']'
            )
    }) {
        if segment.len() >= 4 && matcher(Some(segment)) {
            return true;
        }
        if let Some(idx) = segment.find("/1//") {
            let candidate = &segment[idx + 1..];
            if candidate.len() >= 4 && matcher(Some(candidate)) {
                return true;
            }
        }
        if segment.contains('/') {
            for sub in segment.split('/') {
                if sub.len() >= 4 && matcher(Some(sub)) {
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
    if scan_embedded_token(raw, 0, &looks_like_oauth_credential) {
        return true;
    }
    let decoded = percent_decode_str(raw);
    decoded != raw && scan_embedded_token(&decoded, 0, &looks_like_oauth_credential)
}

fn contains_embedded_paid_api_key(raw_value: Option<&str>) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    if scan_embedded_token(raw, 0, &looks_like_paid_api_key) {
        return true;
    }
    let decoded = percent_decode_str(raw);
    decoded != raw && scan_embedded_token(&decoded, 0, &looks_like_paid_api_key)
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
                    || lower_key == "refresh_token"
                    || contains_embedded_oauth_token(Some(decoded_key.as_str()))
                    || contains_embedded_oauth_token(Some(decoded_val.as_str()))
                {
                    return Some(format!(
                        "URL query parameter \"{}\"",
                        redact_secrets(&decoded_key, &[])
                    ));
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

fn inspect_url_for_paid_api_key(raw_url: Option<&str>) -> Option<String> {
    let raw = raw_url?;
    match Url::parse(raw) {
        Ok(parsed) => {
            let decoded_user = percent_decode_str(parsed.username());
            let decoded_pass = parsed.password().map(percent_decode_str);
            if contains_embedded_paid_api_key(Some(decoded_user.as_str()))
                || contains_embedded_paid_api_key(decoded_pass.as_deref())
            {
                return Some("URL credentials".to_string());
            }

            let decoded_path = percent_decode_str(parsed.path());
            if contains_embedded_paid_api_key(Some(decoded_path.as_str())) {
                return Some("URL path".to_string());
            }

            for (key, value) in parsed.query_pairs() {
                let decoded_key = percent_decode_str(key.as_ref());
                let decoded_val = percent_decode_str(value.as_ref());
                let lower_key = decoded_key.to_ascii_lowercase();
                if lower_key == "api_key"
                    || lower_key == "key"
                    || contains_embedded_paid_api_key(Some(decoded_val.as_str()))
                {
                    return Some(format!(
                        "URL query parameter \"{}\"",
                        redact_secrets(&decoded_key, &[])
                    ));
                }
            }
        }
        Err(_) => {
            if contains_embedded_paid_api_key(Some(raw)) {
                return Some("URL".to_string());
            }
        }
    }
    None
}

fn collect_values<'a>(primary: &'a Option<String>, extras: &'a [Option<String>]) -> Vec<&'a str> {
    let mut out = Vec::new();
    if let Some(v) = primary.as_deref() {
        out.push(v);
    }
    for extra in extras {
        if let Some(v) = extra.as_deref() {
            out.push(v);
        }
    }
    out
}

/// Track A guard: hard-block OAuth tokens, non-allowlisted auth modes/credential types,
/// conflicting aliases, and retired providers on direct HTTP routes.
pub fn assert_direct_http_allowed(input: &OAuthGuardInput) -> Result<(), GuardError> {
    check_retired_provider(&input.provider)?;

    let mut seen_auth_modes = BTreeSet::new();
    for raw_mode in collect_values(&input.auth_mode, &input.auth_modes) {
        let normalized = raw_mode.trim().to_ascii_lowercase();
        if !ALLOWED_DIRECT_HTTP_AUTH_MODES.contains(&normalized.as_str()) {
            return Err(GuardError::OAuthOnDirectHttp {
                provider: input.provider.clone(),
                message: format!(
                    "auth_mode \"{}\" is forbidden on direct HTTP routes; allowed: {:?}",
                    redact_secrets(raw_mode, &[]),
                    ALLOWED_DIRECT_HTTP_AUTH_MODES
                ),
            });
        }
        seen_auth_modes.insert(normalized);
    }
    if seen_auth_modes.len() > 1 {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message: "conflicting auth_mode values detected on direct HTTP route".to_string(),
        });
    }

    let mut seen_cred_types = BTreeSet::new();
    for raw_type in collect_values(&input.credential_type, &input.credential_types) {
        let normalized = raw_type.trim().to_ascii_lowercase();
        if !ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES.contains(&normalized.as_str()) {
            return Err(GuardError::OAuthOnDirectHttp {
                provider: input.provider.clone(),
                message: format!(
                    "credential_type \"{}\" is forbidden on direct HTTP routes; allowed: {:?}",
                    redact_secrets(raw_type, &[]),
                    ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES
                ),
            });
        }
        seen_cred_types.insert(normalized);
    }
    if seen_cred_types.len() > 1 {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message: "conflicting credential_type values detected on direct HTTP route".to_string(),
        });
    }

    if contains_embedded_oauth_token(input.api_key.as_deref()) {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message: "detected an OAuth token in api_key on a direct HTTP route".to_string(),
        });
    }

    if let Some(url_hit) = inspect_url_for_oauth(input.base_url.as_deref()) {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message: format!("detected an OAuth credential in {url_hit} on a direct HTTP route"),
        });
    }

    for (header_name, header_value) in &input.headers {
        if contains_embedded_oauth_token(Some(header_value.as_str())) {
            return Err(GuardError::OAuthOnDirectHttp {
                provider: input.provider.clone(),
                message: format!(
                    "detected an OAuth token in HTTP header \"{}\" on a direct HTTP route",
                    redact_secrets(header_name, &[])
                ),
            });
        }
    }

    Ok(())
}

/// Track B guard: hard-block paid API keys and `api_key` credential/auth modes
/// on OAuth official SDK/CLI routes, and reject retired providers.
pub fn assert_oauth_track_allowed(input: &OAuthGuardInput) -> Result<(), GuardError> {
    check_retired_provider(&input.provider)?;

    for raw_mode in collect_values(&input.auth_mode, &input.auth_modes) {
        let normalized = raw_mode.trim().to_ascii_lowercase();
        if normalized == "api_key" {
            return Err(GuardError::PaidApiKeyOnOAuthTrack {
                provider: input.provider.clone(),
                message: "auth_mode \"api_key\" is forbidden on OAuth official SDK/CLI routes"
                    .to_string(),
            });
        }
    }

    for raw_type in collect_values(&input.credential_type, &input.credential_types) {
        let normalized = raw_type.trim().to_ascii_lowercase();
        if normalized == "api_key" {
            return Err(GuardError::PaidApiKeyOnOAuthTrack {
                provider: input.provider.clone(),
                message:
                    "credential_type \"api_key\" is forbidden on OAuth official SDK/CLI routes"
                        .to_string(),
            });
        }
    }

    if contains_embedded_paid_api_key(input.api_key.as_deref()) {
        return Err(GuardError::PaidApiKeyOnOAuthTrack {
            provider: input.provider.clone(),
            message: "detected a paid API key in api_key on an OAuth official SDK/CLI route"
                .to_string(),
        });
    }

    if let Some(url_hit) = inspect_url_for_paid_api_key(input.base_url.as_deref()) {
        return Err(GuardError::PaidApiKeyOnOAuthTrack {
            provider: input.provider.clone(),
            message: format!(
                "detected a paid API key in {url_hit} on an OAuth official SDK/CLI route"
            ),
        });
    }

    for (header_name, header_value) in &input.headers {
        if contains_embedded_paid_api_key(Some(header_value.as_str())) {
            return Err(GuardError::PaidApiKeyOnOAuthTrack {
                provider: input.provider.clone(),
                message: format!(
                    "detected a paid API key in HTTP header \"{}\" on an OAuth official SDK/CLI route",
                    redact_secrets(header_name, &[])
                ),
            });
        }
    }

    Ok(())
}
