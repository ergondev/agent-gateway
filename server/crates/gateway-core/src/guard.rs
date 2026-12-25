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
    "sk-ant-sid",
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
];

pub const RETIRED_PROVIDERS: &[&str] = &["kimi", "moonshot"];

/// Sign-in services, and model APIs that take only a subscription login.
/// Each entry also covers its subdomains. A direct HTTP upstream never points at them.
const OAUTH_HOSTS: &[&str] = &[
    // OpenAI and ChatGPT.
    "auth.openai.com",
    "auth0.openai.com",
    "chat.openai.com",
    "chatgpt.com",
    // Anthropic.
    "claude.ai",
    "console.anthropic.com",
    "platform.claude.com",
    // Google, with the Code Assist API of the Gemini CLI login.
    "accounts.google.com",
    "cloudcode-pa.googleapis.com",
    "oauth2.googleapis.com",
    "oauthaccountmanager.googleapis.com",
    "sts.googleapis.com",
    // Microsoft.
    "b2clogin.com",
    "ciamlogin.com",
    "login.live.com",
    "login.microsoft.com",
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "login.windows.net",
    "sts.windows.net",
    // xAI.
    "accounts.x.ai",
    "auth.x.ai",
    // GitHub Copilot.
    "githubcopilot.com",
    // Identity platforms.
    "amazoncognito.com",
    "appleid.apple.com",
    "auth0.com",
    "okta.com",
    "oktapreview.com",
    "onelogin.com",
];

/// Tokens with a vendor format that normal text does not contain.
const DISTINCT_OAUTH_PREFIXES: &[&str] =
    &["aisg_", "sk-ant-oat", "sk-ant-ort", "sk-ant-sid", "ya29."];
/// Vendor formats with a short prefix. They need a minimum length, because `1//2` is also arithmetic.
const SHORT_OAUTH_PREFIXES: &[&str] = &["gho_", "ghu_", "ghs_", "ghr_", "1//"];
const MIN_SHORT_PREFIX_TOKEN_LEN: usize = 20;
/// No real token is longer. Its claims would need much memory, so nothing parses them.
const MAX_JWT_BYTES: usize = 64 * 1024;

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

/// Whether the host belongs to a sign-in service or to an API for subscription logins.
pub fn is_oauth_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    OAUTH_HOSTS.iter().any(|known| {
        host.strip_suffix(known)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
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
        let retired_url = match Url::parse(raw_url) {
            Ok(parsed) => {
                let host_retired = parsed.host_str().map(is_retired_provider).unwrap_or(false);
                let decoded_path =
                    percent_decode_checked(parsed.path()).unwrap_or_else(|_| parsed.path().into());
                let path_retired = is_retired_provider(&decoded_path);
                host_retired || path_retired
            }
            Err(_) => {
                let decoded = percent_decode_checked(raw_url).unwrap_or_else(|_| raw_url.into());
                is_retired_provider(&decoded)
            }
        };
        if retired_url {
            return Err(GuardError::RetiredProvider {
                provider: provider.to_string(),
                message: "Kimi and Moonshot hosts or paths are retired and rejected by policy."
                    .to_string(),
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

/// Decodes percent-encoding one time.
pub fn percent_decode_once(input: &str) -> String {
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

/// Decodes percent-encoding until the text does not change. `None` means that the text is still
/// encoded after the limit, so the caller must refuse it.
pub fn percent_decode_fully(raw: &str) -> Option<String> {
    percent_decode_checked(raw).ok()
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
    // One more than the longest form is enough to refuse the text.
    let parts: Vec<&str> = token.splitn(6, '.').collect();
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

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

pub fn looks_like_oauth_credential(raw_value: Option<&str>) -> bool {
    let Some(raw) = raw_value else {
        return false;
    };
    let token = strip_auth_wrappers(raw);
    if token.is_empty() {
        return false;
    }
    if OAUTH_TOKEN_PREFIXES
        .iter()
        .any(|prefix| starts_with_ignore_case(token, prefix))
    {
        return true;
    }

    is_oauth_jwt(token)
}

fn is_oauth_jwt(token: &str) -> bool {
    let Some(claims) = decode_jwt_payload(token) else {
        return false;
    };
    let has_oauth_claim = claims.contains_key("scope")
        || claims.contains_key("scp")
        || claims.contains_key("scopes")
        || claims.contains_key("azp")
        || claims.contains_key("client_id")
        || claims.contains_key("tid")
        || claims.contains_key("oid")
        || claims.contains_key("https://api.openai.com/auth")
        || (claims.contains_key("aud") && claims.contains_key("roles"));
    let iss = jwt_issuer(&claims);
    has_oauth_claim
        || iss.contains("accounts.google.com")
        || FOREIGN_JWT_ISSUERS.iter().any(|known| iss.contains(known))
        || iss.contains("oauth")
        || iss.contains("oidc")
}

/// Issuers of provider logins outside Google.
const FOREIGN_JWT_ISSUERS: &[&str] = &[
    "auth.openai.com",
    "auth.x.ai",
    "anthropic.com",
    "login.microsoftonline.com",
    "sts.windows.net",
];

fn jwt_issuer(claims: &serde_json::Map<String, Value>) -> String {
    claims
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Whether the whole text is one OAuth or session token, with or without `Bearer`.
///
/// Text that only mentions a token does not match, so this check is safe for prompts.
pub fn is_oauth_token_value(raw: &str) -> bool {
    let token = strip_auth_wrappers(raw);
    let has_token_prefix = DISTINCT_OAUTH_PREFIXES
        .iter()
        .any(|prefix| token.len() > prefix.len() && token.starts_with(prefix))
        || (token.len() >= MIN_SHORT_PREFIX_TOKEN_LEN
            && SHORT_OAUTH_PREFIXES
                .iter()
                .any(|prefix| token.starts_with(prefix)));
    if has_token_prefix {
        // Base64 data can also start with `1//`, but a Google token has only URL-safe characters.
        let (rest, others) = match token.strip_prefix("1//") {
            Some(rest) => (rest, "-_"),
            None => (token, "-._~+/=%"),
        };
        return rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || others.contains(c));
    }
    // The rest looks for a JWT. Most text ends here, before the search through all of it.
    if !token.starts_with("ey") {
        return false;
    }
    let segments = token.split('.').count();
    matches!(segments, 3 | 5)
        && token.split('.').all(is_base64url_segment)
        // Five segments are an encrypted token, and session tokens have that form.
        && (token.len() > MAX_JWT_BYTES
            || is_oauth_jwt(token)
            || (segments == 5 && is_jwt_or_jwe(token)))
}

/// Whether an OAuth or session token is anywhere in the text, also when it is percent-encoded or
/// base64-encoded. Every JWT counts. Use it for values that carry credentials or identifiers.
///
/// Text that is still encoded after the decode limit counts as a token.
pub fn contains_oauth_credential(raw: &str) -> bool {
    mentions_distinct_prefix(raw) || contains_embedded_oauth_token(Some(raw), false)
}

/// The same check for a credential of a Google service, which can be a Google access token or a JWT
/// that Google accepts. A refresh token is never an access token, so it does not pass.
pub fn contains_foreign_oauth_credential(raw: &str) -> bool {
    let matcher = |candidate: Option<&str>| {
        let Some(candidate) = candidate else {
            return false;
        };
        let token = strip_auth_wrappers(candidate);
        let lower = token.to_ascii_lowercase();
        OAUTH_TOKEN_PREFIXES
            .iter()
            .any(|prefix| *prefix != "ya29." && lower.starts_with(prefix))
            || decode_jwt_payload(token).is_some_and(|claims| {
                let iss = jwt_issuer(&claims);
                FOREIGN_JWT_ISSUERS.iter().any(|known| iss.contains(known))
            })
    };
    let lower = raw.to_ascii_lowercase();
    DISTINCT_OAUTH_PREFIXES
        .iter()
        .any(|prefix| *prefix != "ya29." && lower.contains(prefix))
        || scan_embedded_token_checked(raw, 0, &matcher).unwrap_or(true)
}

fn mentions_distinct_prefix(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    DISTINCT_OAUTH_PREFIXES
        .iter()
        .any(|prefix| lower.contains(prefix))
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
    if is_unnamed_sk_key(token)
        || is_hex_api_key(token)
        || is_google_api_key(token)
        || is_aws_access_key_id(token)
        || is_xai_api_key(token)
    {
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

/// True for Google API keys: starts with `AIza` followed by at least 35 base64url characters.
///
/// `aiza` alone matches ordinary names and e-mail addresses such as `aizawa@example.com`.
/// Leading-prefix matching ensures trailing punctuation (`.`, `.json`, `-`, `_`) cannot hide a key.
fn is_google_api_key(token: &str) -> bool {
    token.strip_prefix("AIza").is_some_and(|rest| {
        let len = rest
            .bytes()
            .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            .count();
        len >= 35
    })
}

/// True for AWS access key IDs: starts with `AKIA` followed by 16 upper-case letters or digits,
/// with no ASCII alphanumeric character immediately after those 16 characters.
///
/// `akia` alone matches ordinary names and e-mail addresses such as `akiane@example.com`.
/// Leading-prefix matching ensures trailing punctuation (`.`, `.json`, `-`, `_`) cannot hide a key.
fn is_aws_access_key_id(token: &str) -> bool {
    token.strip_prefix("AKIA").is_some_and(|rest| {
        let bytes = rest.as_bytes();
        bytes.len() >= 16
            && bytes[..16]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && !bytes.get(16).is_some_and(u8::is_ascii_alphanumeric)
    })
}

/// True for xAI API keys: starts with `xai-` (optionally skipping a single `token-` segment),
/// followed by a leading `[A-Za-z0-9_]` run that is either:
/// - at least 32 characters, OR
/// - at least 20 characters containing at least one ASCII uppercase letter and at least one ASCII digit.
///
/// `xai-` alone matches ordinary identifiers and numbered e-mail addresses such as
/// `xai-ops@example.com`, `xai-engineering2@example.com`, and `xai-prod2026team@example.com`.
fn is_xai_api_key(token: &str) -> bool {
    token.strip_prefix("xai-").is_some_and(|rest| {
        let after_optional_token = rest.strip_prefix("token-").unwrap_or(rest);
        let run_len = after_optional_token
            .bytes()
            .take_while(|&b| b.is_ascii_alphanumeric() || b == b'_')
            .count();
        if run_len >= 32 {
            return true;
        }
        if run_len >= 20 {
            let run = &after_optional_token.as_bytes()[..run_len];
            return run.iter().any(u8::is_ascii_uppercase) && run.iter().any(u8::is_ascii_digit);
        }
        false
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
    let mut targets = vec![raw];
    if stripped != raw {
        if matcher(Some(&stripped)) {
            return Ok(true);
        }
        targets.push(&stripped);
    }

    // Split on any non-alphanumeric boundary except token-internal characters (`-`, `_`, `.`, `/`).
    // This catches `|`, `<`, `@`, `\`, backticks, zero-width spaces, control chars, etc.
    for target in targets {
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

fn oauth_host_of(raw_url: Option<&str>) -> Option<String> {
    let raw = raw_url?.trim();
    // Without a scheme the text is not a URL yet, but a client could still add one.
    let url = Url::parse(raw)
        .ok()
        .filter(Url::has_host)
        .or_else(|| Url::parse(&format!("https://{raw}")).ok())?;
    let host = url.host_str()?;
    is_oauth_host(host).then(|| host.to_string())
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

    if let Some(host) = oauth_host_of(input.base_url.as_deref()) {
        return Err(GuardError::OAuthOnDirectHttp {
            provider: input.provider.clone(),
            message: format!(
                "base_url points at \"{host}\", which serves OAuth logins; direct HTTP routes need an API host"
            ),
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
