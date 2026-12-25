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
    "sk-ant-",
    "sk-svcacct-",
    "sk-admin-",
    "sk-or-",
    "sk-live-",
    "sk-test-",
    "sk_live_",
    "sk_test_",
    "sk_car_",
    "akia",
    "aiza",
    "xai-",
];

pub const RETIRED_PROVIDERS: &[&str] = &["kimi", "moonshot"];

const ALLOWED_DIRECT_HTTP_AUTH_MODES: &[&str] = &["api_key", "local", "ai_cloud_sso", "none"];
const ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES: &[&str] = &["api_key", "local", "ai_cloud_sso", "none"];
const ALLOWED_OAUTH_TRACK_AUTH_MODES: &[&str] =
    &["oauth", "oauth_cli", "oauth_sdk", "class_b_lease", "none"];
const ALLOWED_OAUTH_TRACK_CREDENTIAL_TYPES: &[&str] =
    &["oauth", "oauth_cli", "oauth_sdk", "class_b_lease", "none"];
const API_KEY_HEADER_NAMES: &[&str] = &[
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "anthropic-api-key",
];
const AI_CLOUD_SSO_PROVIDERS: &[&str] = &[
    "bedrock",
    "vertex_ai",
    "vertexai",
    "vertex",
    "cloudflare_ai_gateway",
    "cloudflare-ai-gateway",
    "cloudflare",
];
const MAX_DECODE_ITERATIONS: usize = 5;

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
    #[serde(default, skip_serializing)]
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
    url_fragment_secret: Regex,
    auth_header: Regex,
    api_key_header: Regex,
    json_secret: Regex,
    bearer_or_basic: Regex,
    jwt: Regex,
    tokens: Regex,
}

fn redaction_patterns() -> &'static RedactionPatterns {
    static PATTERNS: OnceLock<RedactionPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| RedactionPatterns {
        url_userinfo: Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s]+)@")
            .expect("valid url_userinfo regex"),
        url_query: Regex::new(r#"(?i)([a-z][a-z0-9+.-]*://[^\s?#"'<>()]+)\?[^\s#"'<>()\]]+"#)
            .expect("valid url_query regex"),
        url_fragment_secret: Regex::new(
            r#"(?i)(#(?:[^\s"'<>()]*&)?(?:access_token|id_token|refresh_token|oauth_token|api_key|apikey|token|key)=)[^&\s"'<>()]+"#,
        )
        .expect("valid url_fragment_secret regex"),
        auth_header: Regex::new(
            r"(?i)(\b(?:authorization|proxy-authorization)\s*:\s*(?:(?:bearer|basic|token)\s+)?)\S+",
        )
        .expect("valid auth_header regex"),
        api_key_header: Regex::new(
            r"(?i)(\b(?:x-api-key|x-goog-api-key|api-key|anthropic-api-key)\s*:\s*)\S+",
        )
        .expect("valid api_key_header regex"),
        json_secret: Regex::new(
            r#"(?i)("(?:x-api-key|x-goog-api-key|api-key|anthropic-api-key|authorization|proxy-authorization|api_key|apikey|access_token|id_token|refresh_token|oauth_token)"\s*:\s*")([^"]*)(")"#,
        )
        .expect("valid json_secret regex"),
        bearer_or_basic: Regex::new(r"(?i)(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{6,}")
            .expect("valid bearer_or_basic regex"),
        jwt: Regex::new(r"\bey[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")
            .expect("valid jwt regex"),
        tokens: Regex::new(
            r"(?i)(?:(?:agw_[A-Za-z0-9_-]+|agw%5f[A-Za-z0-9._%-]+|sk-(?:ant-(?:oat|ort|api\d*|admin)|proj|svcacct|admin|or-v1|live|test|)[A-Za-z0-9._-]{4,}|sk_[A-Za-z0-9._-]{4,}|ya29\.[A-Za-z0-9._-]+|gh[oupsr]_[A-Za-z0-9_]+|oauth2?_[A-Za-z0-9._-]+|aisg_[A-Za-z0-9._-]+|xai-[A-Za-z0-9._-]{6,}|AIza[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{8,}|1//[A-Za-z0-9._-]{4,}|(?:aisg|oauth2?|gh[oupsr])%5f[A-Za-z0-9._%-]+|(?:sk|xai)%2d[A-Za-z0-9._%-]+|ya29%2e[A-Za-z0-9._%-]+|1%2f%2f[A-Za-z0-9._%-]+))",
        )
        .expect("valid tokens regex"),
    })
}

/// Redacts credentials, URL userinfo/query/fragment, JSON secret fields, JWTs,
/// and explicit secret values in linear time.
/// The Rust `regex` crate uses a finite-automaton engine with guaranteed O(n) matching and no ReDoS.
pub fn redact_secrets(text: &str, extra_secrets: &[&str]) -> String {
    let mut result = text.to_string();
    let mut sorted_secrets: Vec<&str> = extra_secrets.to_vec();
    sorted_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));

    for secret in sorted_secrets {
        if secret.len() >= 4 {
            result = result.replace(secret, "[REDACTED]");
            let trimmed = secret.trim();
            if trimmed.len() >= 4 && trimmed != secret {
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
        .url_fragment_secret
        .replace_all(&result, "${1}[REDACTED]")
        .into_owned();
    result = patterns
        .json_secret
        .replace_all(&result, "${1}[REDACTED]${3}")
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
        .bearer_or_basic
        .replace_all(&result, "${1}[REDACTED]")
        .into_owned();
    result = patterns.jwt.replace_all(&result, "[REDACTED]").into_owned();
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

fn check_retired_target(
    provider: &str,
    model: Option<&str>,
    base_url: Option<&str>,
) -> Result<(), GuardError> {
    if is_retired_provider(provider) {
        return Err(GuardError::RetiredProvider {
            provider: provider.to_string(),
            message: "Kimi and Moonshot providers are retired and rejected by policy.".to_string(),
        });
    }
    if let Some(m) = model {
        if is_retired_provider(m) {
            return Err(GuardError::RetiredProvider {
                provider: provider.to_string(),
                message: "Kimi and Moonshot models are retired and rejected by policy.".to_string(),
            });
        }
    }
    if let Some(raw_url) = base_url {
        let retired_host = match Url::parse(raw_url) {
            Ok(parsed) => parsed.host_str().map(is_retired_provider).unwrap_or(false),
            Err(_) => is_retired_provider(raw_url),
        };
        if retired_host {
            return Err(GuardError::RetiredProvider {
                provider: provider.to_string(),
                message: "Kimi and Moonshot hosts are retired and rejected by policy.".to_string(),
            });
        }
    }
    Ok(())
}

fn is_ai_cloud_sso_provider(provider: &str) -> bool {
    let normalized = provider.trim().to_ascii_lowercase();
    AI_CLOUD_SSO_PROVIDERS.contains(&normalized.as_str())
}

fn is_format_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{00AD}'
        )
}

fn strip_format_and_control(input: &str) -> String {
    input
        .chars()
        .filter(|&c| !is_format_or_control(c))
        .collect()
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

/// Iteratively percent-decodes until stable, up to `MAX_DECODE_ITERATIONS`.
/// Returns `Err(())` (fail closed) if the input is still changing after the limit.
fn percent_decode_checked(input: &str) -> Result<String, ()> {
    let mut current = input.to_string();
    for _ in 0..MAX_DECODE_ITERATIONS {
        if !current.contains('%') {
            return Ok(current);
        }
        let next = percent_decode_once(&current);
        if next == current {
            return Ok(current);
        }
        current = next;
    }
    if current.contains('%') && percent_decode_once(&current) != current {
        Err(())
    } else {
        Ok(current)
    }
}

fn strip_auth_wrappers(value: &str) -> &str {
    let mut trimmed = value.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    for _ in 0..MAX_DECODE_ITERATIONS {
        let mut changed = false;
        for scheme in ["bearer", "token"] {
            let len = scheme.len();
            if let Some(prefix) = trimmed.get(..len) {
                if prefix.eq_ignore_ascii_case(scheme) {
                    if let Some(rest) = trimmed.get(len..) {
                        if rest.starts_with(char::is_whitespace) || rest.starts_with(':') {
                            trimmed = rest
                                .trim_start_matches(|c: char| c.is_whitespace() || c == ':')
                                .trim()
                                .trim_matches(|c| c == '"' || c == '\'')
                                .trim();
                            changed = true;
                            break;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    trimmed
}

fn decode_base64_any(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() < 4
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return None;
    }
    STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .ok()
}

fn decode_base64_utf8(encoded: &str) -> Option<String> {
    let bytes = decode_base64_any(encoded)?;
    let s = String::from_utf8(bytes).ok()?;
    if s.is_empty()
        || !s
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
    {
        return None;
    }
    Some(s)
}

fn decode_basic_auth(value: &str) -> Option<String> {
    let trimmed = strip_auth_wrappers(value);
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
    let decoded_bytes = decode_base64_any(encoded)?;
    Some(String::from_utf8_lossy(&decoded_bytes).into_owned())
}

fn decode_base64url_json_object(segment: &str) -> Option<serde_json::Map<String, Value>> {
    if segment.len() < 2
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
    {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(segment)
        .or_else(|_| URL_SAFE.decode(segment))
        .or_else(|_| {
            let mut standard = segment.replace('-', "+").replace('_', "/");
            while !standard.len().is_multiple_of(4) {
                standard.push('=');
            }
            STANDARD.decode(standard)
        })
        .ok()?;
    let json = String::from_utf8(decoded).ok()?;
    let parsed: Value = serde_json::from_str(&json).ok()?;
    parsed.as_object().cloned()
}

fn is_base64url_segment(segment: &str) -> bool {
    segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}

fn decode_jwt_payload(token: &str) -> Option<serde_json::Map<String, Value>> {
    let mut parts = token.split('.');
    let header_segment = parts.next()?;
    let payload_segment = parts.next()?;
    let sig_segment = parts.next()?;
    if parts.next().is_some() || !is_base64url_segment(sig_segment) {
        return None;
    }
    let _header = decode_base64url_json_object(header_segment)?;
    decode_base64url_json_object(payload_segment)
}

fn is_jwt_or_jwe(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    match parts.len() {
        3 => {
            decode_base64url_json_object(parts[0]).is_some()
                && decode_base64url_json_object(parts[1]).is_some()
                && is_base64url_segment(parts[2])
        }
        5 => {
            decode_base64url_json_object(parts[0]).is_some()
                && is_base64url_segment(parts[1])
                && !parts[2].is_empty()
                && is_base64url_segment(parts[2])
                && !parts[3].is_empty()
                && is_base64url_segment(parts[3])
                && !parts[4].is_empty()
                && is_base64url_segment(parts[4])
        }
        _ => false,
    }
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
            || jwt_payload.contains_key("https://api.openai.com/auth")
            || (jwt_payload.contains_key("aud") && jwt_payload.contains_key("roles"));
        let iss = jwt_payload
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_provider_oauth_issuer = iss.contains("accounts.google.com")
            || iss.contains("auth.openai.com")
            || iss.contains("auth.x.ai")
            || iss.contains("anthropic.com")
            || iss.contains("login.microsoftonline.com")
            || iss.contains("sts.windows.net")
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
    if lower.starts_with("sk-ant-oat") || lower.starts_with("sk-ant-ort") {
        return false;
    }
    if is_unnamed_sk_key(token) || is_hex_api_key(token) {
        return true;
    }
    PAID_API_KEY_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// True for the forms of API keys that start with `sk-` and have no longer prefix that names them.
///
/// `sk-` alone proves nothing, for the same reason as `sk_` in [`is_hex_api_key`]. One of 65,536
/// random tokens starts with it, in any letter case. These forms are keys, because a random token
/// almost never has one of them:
///
/// - At least 16 lower-case letters and digits, and nothing else. DeepSeek uses 32 hex digits.
/// - Exactly 48 letters and digits, which is the old form of OpenAI.
/// - The mark `T3BlbkFJ`, which OpenAI puts into its keys.
fn is_unnamed_sk_key(token: &str) -> bool {
    token.strip_prefix("sk-").is_some_and(|rest| {
        let lower_case = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        rest.len() >= 16 && rest.bytes().all(lower_case)
            || rest.len() == 48 && rest.bytes().all(|b| b.is_ascii_alphanumeric())
            || rest.contains("T3BlbkFJ")
    })
}

/// True for `sk_` and at least 32 lower-case hex digits, which is the form of ElevenLabs keys.
///
/// `sk_` alone proves nothing. An opaque OAuth token is a random string, so it can start with these
/// characters by chance, in any letter case. A guard that refuses it breaks a valid login.
fn is_hex_api_key(token: &str) -> bool {
    token.strip_prefix("sk_").is_some_and(|rest| {
        rest.len() >= 32 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn scan_embedded_token_checked<F>(raw: &str, depth: usize, matcher: &F) -> Result<bool, ()>
where
    F: Fn(Option<&str>) -> bool,
{
    if matcher(Some(raw)) {
        return Ok(true);
    }

    let pct_decoded = percent_decode_checked(raw)?;
    if pct_decoded != raw {
        if depth >= MAX_DECODE_ITERATIONS {
            return Err(());
        }
        if scan_embedded_token_checked(&pct_decoded, depth + 1, matcher)? {
            return Ok(true);
        }
    }

    if let Some(decoded_basic) = decode_basic_auth(raw) {
        if depth >= MAX_DECODE_ITERATIONS {
            return Err(());
        }
        if decoded_basic != raw && scan_embedded_token_checked(&decoded_basic, depth + 1, matcher)?
        {
            return Ok(true);
        }
    }

    let stripped = strip_format_and_control(raw);
    if stripped != raw && matcher(Some(&stripped)) {
        return Ok(true);
    }

    // Split on any non-alphanumeric boundary except token-internal characters (`-`, `_`, `.`, `/`).
    // This catches `|`, `<`, `@`, `\`, backticks, zero-width spaces, control chars, etc.
    for target in [raw, stripped.as_str()] {
        for segment in target
            .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.' | '/'))
        {
            if segment.len() >= 4 && matcher(Some(segment)) {
                return Ok(true);
            }
            if let Some(idx) = segment.find("/1//") {
                let candidate = &segment[idx + 1..];
                if candidate.len() >= 4 && matcher(Some(candidate)) {
                    return Ok(true);
                }
            }
            if segment.contains('/') {
                for sub in segment.split('/') {
                    if sub.len() >= 4 && matcher(Some(sub)) {
                        return Ok(true);
                    }
                }
            }
            // Bare base64 payload check (avoid recursing on plain short words or already-matched tokens)
            if segment.len() >= 8 {
                if let Some(b64_decoded) = decode_base64_utf8(segment) {
                    if b64_decoded != segment && b64_decoded != raw {
                        if depth >= MAX_DECODE_ITERATIONS {
                            return Err(());
                        }
                        if scan_embedded_token_checked(&b64_decoded, depth + 1, matcher)? {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }

    Ok(false)
}

fn contains_embedded_oauth_token(raw_value: Option<&str>, allow_jwt_jwe: bool) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    let matcher = |candidate: Option<&str>| -> bool {
        if looks_like_oauth_credential(candidate) {
            return true;
        }
        if !allow_jwt_jwe {
            if let Some(c) = candidate {
                if is_jwt_or_jwe(strip_auth_wrappers(c)) {
                    return true;
                }
            }
        }
        false
    };
    // Fail closed if iterative decoding hits max depth while still changing.
    scan_embedded_token_checked(raw, 0, &matcher).unwrap_or(true)
}

fn contains_embedded_paid_api_key(raw_value: Option<&str>) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    // Fail closed if iterative decoding hits max depth while still changing.
    scan_embedded_token_checked(raw, 0, &looks_like_paid_api_key).unwrap_or(true)
}

fn is_oauth_param_name(name: &str) -> bool {
    matches!(
        name,
        "access_token" | "oauth_token" | "id_token" | "refresh_token" | "token"
    )
}

fn is_paid_api_key_param_name(name: &str) -> bool {
    matches!(name, "api_key" | "apikey" | "key" | "x-api-key")
}

fn scan_fragment_pairs<F, G>(fragment: &str, is_sensitive_key: F, check_val: G) -> bool
where
    F: Fn(&str) -> bool,
    G: Fn(&str) -> bool,
{
    for pair in fragment.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let dk = percent_decode_checked(k).unwrap_or_else(|_| k.to_string());
            let dv = percent_decode_checked(v).unwrap_or_else(|_| v.to_string());
            if is_sensitive_key(&dk.to_ascii_lowercase()) || check_val(&dk) || check_val(&dv) {
                return true;
            }
        } else if check_val(pair) {
            return true;
        }
    }
    false
}

fn inspect_url_for_oauth(raw_url: Option<&str>, allow_jwt_jwe: bool) -> Option<String> {
    let raw = raw_url?;
    let check = |s: &str| contains_embedded_oauth_token(Some(s), allow_jwt_jwe);
    match Url::parse(raw) {
        Ok(parsed) => {
            let decoded_user =
                percent_decode_checked(parsed.username()).unwrap_or_else(|_| return_sentinel());
            let decoded_pass = parsed
                .password()
                .map(|p| percent_decode_checked(p).unwrap_or_else(|_| return_sentinel()));
            if decoded_user == "\0"
                || decoded_pass.as_deref() == Some("\0")
                || check(&decoded_user)
                || decoded_pass.as_deref().is_some_and(check)
            {
                return Some("URL credentials".to_string());
            }

            if let Some(host) = parsed.host_str() {
                if check(host) {
                    return Some("URL hostname".to_string());
                }
            }

            match percent_decode_checked(parsed.path()) {
                Ok(decoded_path) => {
                    if check(&decoded_path) {
                        return Some("URL path".to_string());
                    }
                }
                Err(()) => return Some("URL path".to_string()),
            }
            if let Some(segments) = parsed.path_segments() {
                for seg in segments {
                    match percent_decode_checked(seg) {
                        Ok(decoded_seg) => {
                            if check(&decoded_seg) {
                                return Some("URL path".to_string());
                            }
                        }
                        Err(()) => return Some("URL path".to_string()),
                    }
                }
            }

            for (key, value) in parsed.query_pairs() {
                let decoded_key = match percent_decode_checked(key.as_ref()) {
                    Ok(k) => k,
                    Err(()) => return Some("URL query parameter".to_string()),
                };
                let decoded_val = match percent_decode_checked(value.as_ref()) {
                    Ok(v) => v,
                    Err(()) => return Some("URL query parameter".to_string()),
                };
                let lower_key = decoded_key.to_ascii_lowercase();
                if is_oauth_param_name(&lower_key) || check(&decoded_key) || check(&decoded_val) {
                    return Some(format!(
                        "URL query parameter \"{}\"",
                        redact_secrets(&decoded_key, &[])
                    ));
                }
            }

            if let Some(fragment) = parsed.fragment() {
                match percent_decode_checked(fragment) {
                    Ok(decoded_fragment) => {
                        if check(&decoded_fragment)
                            || scan_fragment_pairs(&decoded_fragment, is_oauth_param_name, check)
                        {
                            return Some("URL fragment".to_string());
                        }
                    }
                    Err(()) => return Some("URL fragment".to_string()),
                }
            }
        }
        Err(_) => {
            if check(raw) {
                return Some("URL".to_string());
            }
        }
    }
    None
}

fn inspect_url_for_paid_api_key(raw_url: Option<&str>) -> Option<String> {
    let raw = raw_url?;
    let check = |s: &str| contains_embedded_paid_api_key(Some(s));
    match Url::parse(raw) {
        Ok(parsed) => {
            let decoded_user =
                percent_decode_checked(parsed.username()).unwrap_or_else(|_| return_sentinel());
            let decoded_pass = parsed
                .password()
                .map(|p| percent_decode_checked(p).unwrap_or_else(|_| return_sentinel()));
            if decoded_user == "\0"
                || decoded_pass.as_deref() == Some("\0")
                || check(&decoded_user)
                || decoded_pass.as_deref().is_some_and(check)
            {
                return Some("URL credentials".to_string());
            }

            if let Some(host) = parsed.host_str() {
                if check(host) {
                    return Some("URL hostname".to_string());
                }
            }

            match percent_decode_checked(parsed.path()) {
                Ok(decoded_path) => {
                    if check(&decoded_path) {
                        return Some("URL path".to_string());
                    }
                }
                Err(()) => return Some("URL path".to_string()),
            }
            if let Some(segments) = parsed.path_segments() {
                for seg in segments {
                    match percent_decode_checked(seg) {
                        Ok(decoded_seg) => {
                            if check(&decoded_seg) {
                                return Some("URL path".to_string());
                            }
                        }
                        Err(()) => return Some("URL path".to_string()),
                    }
                }
            }

            for (key, value) in parsed.query_pairs() {
                let decoded_key = match percent_decode_checked(key.as_ref()) {
                    Ok(k) => k,
                    Err(()) => return Some("URL query parameter".to_string()),
                };
                let decoded_val = match percent_decode_checked(value.as_ref()) {
                    Ok(v) => v,
                    Err(()) => return Some("URL query parameter".to_string()),
                };
                let lower_key = decoded_key.to_ascii_lowercase();
                if is_paid_api_key_param_name(&lower_key)
                    || check(&decoded_key)
                    || check(&decoded_val)
                {
                    return Some(format!(
                        "URL query parameter \"{}\"",
                        redact_secrets(&decoded_key, &[])
                    ));
                }
            }

            if let Some(fragment) = parsed.fragment() {
                match percent_decode_checked(fragment) {
                    Ok(decoded_fragment) => {
                        if check(&decoded_fragment)
                            || scan_fragment_pairs(
                                &decoded_fragment,
                                is_paid_api_key_param_name,
                                check,
                            )
                        {
                            return Some("URL fragment".to_string());
                        }
                    }
                    Err(()) => return Some("URL fragment".to_string()),
                }
            }
        }
        Err(_) => {
            if check(raw) {
                return Some("URL".to_string());
            }
        }
    }
    None
}

fn return_sentinel() -> String {
    "\0".to_string()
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
    check_retired_target(
        &input.provider,
        input.model.as_deref(),
        input.base_url.as_deref(),
    )?;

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

    let uses_ai_cloud_sso =
        seen_auth_modes.contains("ai_cloud_sso") || seen_cred_types.contains("ai_cloud_sso");
    if uses_ai_cloud_sso && !is_ai_cloud_sso_provider(&input.provider) {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message:
                "ai_cloud_sso is only allowed for bedrock, vertex_ai, and cloudflare_ai_gateway"
                    .to_string(),
        });
    }

    if contains_embedded_oauth_token(input.api_key.as_deref(), uses_ai_cloud_sso) {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message: "detected an OAuth token in api_key on a direct HTTP route".to_string(),
        });
    }

    if let Some(url_hit) = inspect_url_for_oauth(input.base_url.as_deref(), uses_ai_cloud_sso) {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message: format!("detected an OAuth credential in {url_hit} on a direct HTTP route"),
        });
    }

    for (header_name, header_value) in &input.headers {
        if contains_embedded_oauth_token(Some(header_value.as_str()), uses_ai_cloud_sso) {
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

/// Track B guard: hard-block paid API keys, non-allowlisted auth/credential modes,
/// API-key headers, and retired providers on OAuth official SDK/CLI routes.
pub fn assert_oauth_track_allowed(input: &OAuthGuardInput) -> Result<(), GuardError> {
    check_retired_target(
        &input.provider,
        input.model.as_deref(),
        input.base_url.as_deref(),
    )?;

    for raw_mode in collect_values(&input.auth_mode, &input.auth_modes) {
        let normalized = raw_mode.trim().to_ascii_lowercase();
        if !ALLOWED_OAUTH_TRACK_AUTH_MODES.contains(&normalized.as_str()) {
            return Err(GuardError::PaidApiKeyOnOAuthTrack {
                provider: input.provider.clone(),
                message: format!(
                    "auth_mode \"{}\" is forbidden on OAuth official SDK/CLI routes; allowed: {:?}",
                    redact_secrets(raw_mode, &[]),
                    ALLOWED_OAUTH_TRACK_AUTH_MODES
                ),
            });
        }
    }

    for raw_type in collect_values(&input.credential_type, &input.credential_types) {
        let normalized = raw_type.trim().to_ascii_lowercase();
        if !ALLOWED_OAUTH_TRACK_CREDENTIAL_TYPES.contains(&normalized.as_str()) {
            return Err(GuardError::PaidApiKeyOnOAuthTrack {
                provider: input.provider.clone(),
                message: format!(
                    "credential_type \"{}\" is forbidden on OAuth official SDK/CLI routes; allowed: {:?}",
                    redact_secrets(raw_type, &[]),
                    ALLOWED_OAUTH_TRACK_CREDENTIAL_TYPES
                ),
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
        let lower_name = header_name.trim().to_ascii_lowercase();
        if API_KEY_HEADER_NAMES.contains(&lower_name.as_str()) {
            return Err(GuardError::PaidApiKeyOnOAuthTrack {
                provider: input.provider.clone(),
                message: format!(
                    "API-key header \"{}\" is forbidden on OAuth official SDK/CLI routes",
                    redact_secrets(header_name, &[])
                ),
            });
        }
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
