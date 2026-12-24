use std::collections::BTreeMap;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::Stream;
use gateway_core::{
    assert_direct_http_allowed, is_retired_provider, looks_like_oauth_credential, redact_secrets,
    CredentialKind, GatewayConfig, GuardError, MetricsRegistry, OAuthGuardInput, ProviderKind,
    Track, UpstreamConfig,
};
use http::header::{ACCEPT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::Value;
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use url::form_urlencoded;
use url::Url;

use crate::cloud_auth::{sign_bedrock_request, CloudAuthHook};
use crate::error::ProxyError;
use crate::failover::{should_failover_status, CooldownTracker};
use crate::sse::{SseInspectingStream, SseStreamMetrics};
use crate::ssrf::{validate_upstream_url, SsrfDnsResolver};
use crate::translate::{
    check_translation_allowed, translate_request, translate_response, ApiDialect,
};

pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Extra lookahead bytes read for error responses so redaction never splits a secret
/// at the 64 KiB boundary (tail bytes beyond `MAX_ERROR_BODY_BYTES` are dropped after redaction).
const ERROR_BODY_LOOKAHEAD_BYTES: usize = 4 * 1024;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_CONCURRENCY: usize = 256;
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";
const MAX_JSON_NESTING_DEPTH: usize = 64;

pub const HEADER_GATEWAY_UPSTREAM: &str = "x-gateway-upstream";
pub const HEADER_GATEWAY_TRANSLATE: &str = "x-gateway-translate";

/// Strict outbound header allowlist. All caller auth headers, hop-by-hop headers,
/// `accept-encoding`, `openai-organization`, and `openai-project` are excluded.
pub const HEADER_ALLOWLIST: &[&str] = &[
    "content-type",
    "accept",
    "user-agent",
    "anthropic-version",
    "anthropic-beta",
    "openai-beta",
    "x-request-id",
    "x-correlation-id",
    "traceparent",
    "tracestate",
];

const CALLER_AUTH_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "anthropic-api-key",
    "cf-aig-authorization",
];

const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "key",
    "api_key",
    "apikey",
    "access_token",
    "oauth_token",
    "id_token",
    "refresh_token",
    "token",
    "authorization",
    "auth",
    "bearer",
    "secret",
    "client_secret",
];

const RESPONSE_HEADER_ALLOWLIST: &[&str] = &[
    "content-type",
    "x-request-id",
    "openai-organization",
    "openai-processing-ms",
    "openai-version",
    "anthropic-organization-id",
    "request-id",
    "retry-after",
    "cache-control",
];

const GEMINI_ALLOWED_ACTIONS: &[&str] =
    &["generateContent", "streamGenerateContent", "countTokens"];

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, ProxyError>> + Send>>;

pub enum ProxyResponseBody {
    Buffered(Bytes),
    Streaming(ByteStream),
}

pub struct ProxyResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: ProxyResponseBody,
    pub upstream_name: String,
    pub translated: bool,
}

#[derive(Debug, Clone)]
pub struct ProxyRequest {
    pub method: Method,
    pub path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub source_dialect: Option<ApiDialect>,
    pub preferred_providers: Vec<ProviderKind>,
    pub translate_opt_in: bool,
    pub model_hint: Option<String>,
}

/// Extracted metadata from a streaming JSON scan of the request body.
#[derive(Debug, Default, Clone)]
pub struct RequestBodyInspection {
    pub model: Option<String>,
    pub models: Vec<String>,
}

/// Validates a Gemini model identifier against `[A-Za-z0-9._-]+`, rejecting
/// path traversal (`..`), percent-encoding, whitespace, and control characters.
pub fn validate_gemini_model_id(model: &str) -> Result<&str, ProxyError> {
    if model.is_empty() || model.len() > 256 {
        return Err(ProxyError::InvalidUrl(
            "Gemini model identifier is empty or too long".to_string(),
        ));
    }
    if model.contains("..") || model == "." {
        return Err(ProxyError::InvalidUrl(
            "path traversal is not allowed in Gemini model identifier".to_string(),
        ));
    }
    if !model
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProxyError::InvalidUrl(
            "Gemini model identifier must match [A-Za-z0-9._-]+".to_string(),
        ));
    }
    Ok(model)
}

/// Validates a `/v1beta/models/{*path}` tail strictly against
/// `[A-Za-z0-9._-]+:(generateContent|streamGenerateContent|countTokens)`.
pub fn validate_gemini_model_path(model_path: &str) -> Result<(&str, &str), ProxyError> {
    if model_path.contains(['%', '\\', '?', '#', '/'])
        || model_path.contains("..")
        || model_path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ProxyError::InvalidUrl(
            "invalid characters in Gemini model path".to_string(),
        ));
    }
    let Some((model, action)) = model_path.split_once(':') else {
        return Err(ProxyError::InvalidUrl(
            "Gemini model path must be of the form <model>:<action>".to_string(),
        ));
    };
    if action.contains(':') || !GEMINI_ALLOWED_ACTIONS.contains(&action) {
        return Err(ProxyError::InvalidUrl(format!(
            "unsupported Gemini model action \"{action}\""
        )));
    }
    validate_gemini_model_id(model)?;
    Ok((model, action))
}

/// Returns the allowed query parameter names for a given route path.
fn allowed_query_params_for_path(path: &str) -> &'static [&'static str] {
    if path.starts_with("/v1beta/models/") {
        &["alt"]
    } else {
        &[]
    }
}

/// Parses, validates, allowlists, and cleanly re-encodes a query string.
/// Rejects any OAuth/API-key-like parameter names or values on decoded keys/values,
/// and rejects retired provider identifiers (`kimi`/`moonshot`).
fn sanitize_query_string(path: &str, raw_query: &str) -> Result<Option<String>, ProxyError> {
    let allowlist = allowed_query_params_for_path(path);
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    let mut count = 0usize;

    for (key, value) in form_urlencoded::parse(raw_query.as_bytes()) {
        let lower_key = key.trim().to_ascii_lowercase();
        let lower_val = value.trim().to_ascii_lowercase();

        if SENSITIVE_QUERY_PARAMS.contains(&lower_key.as_str())
            || contains_oauth_or_aisg(&key)
            || contains_oauth_or_aisg(&value)
        {
            return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
                provider: "direct_http".to_string(),
                message: format!(
                    "query parameter \"{}\" contains a forbidden OAuth, aisg_, or API-key credential",
                    redact_secrets(&key, &[])
                ),
            }));
        }

        if is_retired_provider(&lower_key) || is_retired_provider(&lower_val) {
            return Err(ProxyError::Guard(GuardError::RetiredProvider {
                provider: "direct_http".to_string(),
                message: "Kimi and Moonshot are retired and rejected by policy.".to_string(),
            }));
        }

        if allowlist.contains(&lower_key.as_str()) {
            serializer.append_pair(&key, &value);
            count += 1;
        }
    }

    if count == 0 {
        Ok(None)
    } else {
        Ok(Some(serializer.finish()))
    }
}

/// Performs a streaming serde scan of a JSON request body without allocating a full
/// `serde_json::Value` tree. Rejects invalid JSON (including UTF-8 BOM, excess nesting,
/// lone surrogates) and duplicate top-level `model` keys.
pub fn inspect_request_body_json(body: &[u8]) -> Result<RequestBodyInspection, ProxyError> {
    if body.is_empty() {
        return Ok(RequestBodyInspection::default());
    }
    if body.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ProxyError::InvalidRequest(
            "JSON request body must not start with a UTF-8 BOM".to_string(),
        ));
    }
    // Check brace/bracket nesting depth cheaply before deserializing.
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_NESTING_DEPTH {
                    return Err(ProxyError::InvalidRequest(format!(
                        "JSON nesting depth exceeds maximum of {MAX_JSON_NESTING_DEPTH}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }

    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let inspection = deserializer
        .deserialize_any(RequestBodyVisitor)
        .map_err(|e| ProxyError::InvalidRequest(format!("invalid JSON request body: {e}")))?;
    deserializer
        .end()
        .map_err(|e| ProxyError::InvalidRequest(format!("trailing data in JSON body: {e}")))?;
    Ok(inspection)
}

struct ModelsVecVisitor;

impl<'de> Visitor<'de> for ModelsVecVisitor {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of model identifiers")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut out = Vec::new();
        while let Some(item) = seq.next_element::<ModelEntry>()? {
            if let Some(s) = item.0 {
                out.push(s);
            }
        }
        Ok(out)
    }
}

struct ModelEntry(Option<String>);

impl<'de> de::Deserialize<'de> for ModelEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EntryVisitor;
        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = ModelEntry;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string or any JSON value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ModelEntry(Some(v.to_string())))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(ModelEntry(Some(v)))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ModelEntry(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ModelEntry(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ModelEntry(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ModelEntry(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ModelEntry(None))
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ModelEntry(None))
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(ModelEntry(None))
            }
        }
        deserializer.deserialize_any(EntryVisitor)
    }
}

struct ModelsField(Vec<String>);

impl<'de> de::Deserialize<'de> for ModelsField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer
            .deserialize_seq(ModelsVecVisitor)
            .map(ModelsField)
    }
}

struct RequestBodyVisitor;

impl<'de> Visitor<'de> for RequestBodyVisitor {
    type Value = RequestBodyInspection;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut model: Option<String> = None;
        let mut saw_model = false;
        let mut models: Vec<String> = Vec::new();

        while let Some(key) = map.next_key::<String>()? {
            if key == "model" {
                if saw_model {
                    return Err(de::Error::custom("duplicate \"model\" key in JSON body"));
                }
                saw_model = true;
                let entry: ModelEntry = map.next_value()?;
                model = entry
                    .0
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            } else if key == "models" {
                let list: ModelsField = map.next_value()?;
                models.extend(list.0);
            } else {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        }

        Ok(RequestBodyInspection { model, models })
    }
}

/// Checks caller-supplied authentication headers and hard-blocks OAuth / `aisg_` tokens
/// on Track A direct HTTP routes.
pub fn check_caller_auth_headers(
    headers: &HeaderMap,
    provider_label: &str,
) -> Result<(), ProxyError> {
    for &header_name in CALLER_AUTH_HEADER_NAMES {
        for value in headers.get_all(header_name) {
            let Ok(raw) = value.to_str() else {
                continue;
            };
            if contains_oauth_or_aisg(raw) {
                return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
                    provider: provider_label.to_string(),
                    message: format!(
                        "caller header \"{header_name}\" contains an OAuth or aisg_ credential, which is forbidden on direct HTTP routes"
                    ),
                }));
            }
        }
    }
    Ok(())
}

fn contains_oauth_or_aisg(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("aisg_") || lower.contains("sk-ant-oat") || lower.contains("sk-ant-ort") {
        return true;
    }
    looks_like_oauth_credential(Some(trimmed))
}

fn default_base_url_for_provider(provider: ProviderKind) -> Option<&'static str> {
    match provider {
        ProviderKind::OpenAi => Some("https://api.openai.com"),
        ProviderKind::Anthropic => Some("https://api.anthropic.com"),
        ProviderKind::Gemini => Some("https://generativelanguage.googleapis.com"),
        ProviderKind::Xai => Some("https://api.x.ai"),
        ProviderKind::Zai => Some("https://api.z.ai"),
        _ => None,
    }
}

fn provider_target_dialect(
    provider: ProviderKind,
    source: Option<ApiDialect>,
) -> Option<ApiDialect> {
    match provider {
        ProviderKind::Anthropic => Some(ApiDialect::AnthropicMessages),
        ProviderKind::Gemini => Some(ApiDialect::GeminiGenerateContent),
        ProviderKind::OpenAi
        | ProviderKind::Xai
        | ProviderKind::Zai
        | ProviderKind::OpenCode
        | ProviderKind::SubQ
        | ProviderKind::LocalLlm
        | ProviderKind::Basalt => Some(ApiDialect::OpenAiChat),
        ProviderKind::Bedrock | ProviderKind::VertexAi | ProviderKind::CloudflareAiGateway => {
            source
        }
        ProviderKind::Deepgram | ProviderKind::ElevenLabs => None,
    }
}

fn target_path_for_dialect(
    dialect: ApiDialect,
    source_path: &str,
    model: Option<&str>,
) -> Result<String, ProxyError> {
    match dialect {
        ApiDialect::OpenAiChat => Ok("/v1/chat/completions".to_string()),
        ApiDialect::AnthropicMessages => Ok("/v1/messages".to_string()),
        ApiDialect::GeminiGenerateContent => {
            if let Some(rest) = source_path.strip_prefix("/v1beta/models/") {
                validate_gemini_model_path(rest)?;
                Ok(format!("/v1beta/models/{rest}"))
            } else {
                let m = model.unwrap_or("gemini-2.0-flash");
                validate_gemini_model_id(m)?;
                Ok(format!("/v1beta/models/{m}:generateContent"))
            }
        }
    }
}

/// Builds a validated upstream URL from `base_url`, request path, and sanitized query string.
/// Uses `url.path_segments_mut()` rather than raw string concatenation and asserts that the
/// resulting path still starts with the configured upstream base path.
pub fn build_upstream_url(
    upstream: &UpstreamConfig,
    path: &str,
    query: Option<&str>,
) -> Result<Url, ProxyError> {
    let base = upstream
        .base_url
        .as_deref()
        .or_else(|| default_base_url_for_provider(upstream.provider))
        .ok_or_else(|| {
            ProxyError::InvalidUrl(format!(
                "upstream \"{}\" requires an explicit base_url",
                upstream.name
            ))
        })?;

    if !path.starts_with('/') {
        return Err(ProxyError::InvalidUrl(
            "request path must start with '/'".into(),
        ));
    }
    if path.contains(['?', '#', '\\']) || path.contains("..") {
        return Err(ProxyError::InvalidUrl(
            "path traversal or URL delimiter is not allowed".into(),
        ));
    }

    if let Some(gemini_tail) = path.strip_prefix("/v1beta/models/") {
        validate_gemini_model_path(gemini_tail)?;
    }

    let allow_http_local = matches!(
        upstream.provider,
        ProviderKind::LocalLlm | ProviderKind::Basalt
    );

    let mut url = validate_upstream_url(base, allow_http_local)?;
    let base_path = url.path().trim_end_matches('/').to_string();

    // Append request path segments safely via `path_segments_mut()`.
    {
        let mut segs = url
            .path_segments_mut()
            .map_err(|_| ProxyError::InvalidUrl("upstream base URL cannot be a base".into()))?;
        segs.pop_if_empty();
        for segment in path.trim_start_matches('/').split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(ProxyError::InvalidUrl(
                    "invalid or traversal path segment".into(),
                ));
            }
            segs.push(segment);
        }
    }

    // Re-encode only allowlisted query params after running OAuth/retired checks on decoded keys/values.
    url.set_query(None);
    if let Some(raw_q) = query {
        if let Some(sanitized) = sanitize_query_string(path, raw_q)? {
            url.set_query(Some(&sanitized));
        }
    }

    // Assert the resulting path still starts with the configured upstream base path.
    if !base_path.is_empty() && !url.path().starts_with(&base_path) {
        return Err(ProxyError::InvalidUrl(
            "resolved upstream path escaped configured base path".into(),
        ));
    }

    validate_upstream_url(url.as_str(), allow_http_local)
}

fn make_sensitive_header_value(raw: &str, label: &str) -> Result<HeaderValue, ProxyError> {
    let mut val = HeaderValue::from_str(raw).map_err(|_| {
        ProxyError::InvalidRequest(format!("{label} contains invalid HTTP header characters"))
    })?;
    val.set_sensitive(true);
    Ok(val)
}

/// Strips all caller auth & hop-by-hop headers via strict allowlist and injects
/// only the gateway-held upstream credential header(s).
/// Returns `(headers, secret_values_to_redact)`.
pub fn build_upstream_headers(
    caller_headers: &HeaderMap,
    upstream: &UpstreamConfig,
) -> Result<(HeaderMap, Vec<String>), ProxyError> {
    let mut out = HeaderMap::new();
    let mut secrets = Vec::new();

    for &name in HEADER_ALLOWLIST {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            for value in caller_headers.get_all(&header_name) {
                out.append(header_name.clone(), value.clone());
            }
        }
    }

    // Force uncompressed responses so SSE inspection, redaction, and translation stay consistent.
    out.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    // Apply static headers configured on the upstream.
    for (k, v) in &upstream.headers {
        let lower = k.trim().to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || lower == "transfer-encoding"
            || lower == "accept-encoding"
        {
            continue;
        }
        let name = HeaderName::from_bytes(lower.as_bytes()).map_err(|_| {
            ProxyError::InvalidRequest(format!(
                "upstream \"{}\" has invalid header name \"{lower}\"",
                upstream.name
            ))
        })?;
        let is_auth = CALLER_AUTH_HEADER_NAMES.contains(&lower.as_str());
        let val = if is_auth {
            secrets.push(v.clone());
            make_sensitive_header_value(v, &format!("upstream header \"{lower}\""))?
        } else {
            HeaderValue::from_str(v).map_err(|_| {
                ProxyError::InvalidRequest(format!(
                    "upstream \"{}\" header \"{lower}\" has invalid value",
                    upstream.name
                ))
            })?
        };
        out.insert(name, val);
    }

    // Inject gateway-held API key according to upstream provider conventions.
    if let Some(ref api_key) = upstream.api_key {
        if !api_key.trim().is_empty() {
            secrets.push(api_key.clone());
            match upstream.provider {
                ProviderKind::Anthropic => {
                    let val = make_sensitive_header_value(api_key, "upstream Anthropic API key")?;
                    out.insert(HeaderName::from_static("x-api-key"), val);
                    if !out.contains_key("anthropic-version") {
                        out.insert(
                            HeaderName::from_static("anthropic-version"),
                            HeaderValue::from_static(DEFAULT_ANTHROPIC_VERSION),
                        );
                    }
                }
                ProviderKind::Gemini => {
                    let val = make_sensitive_header_value(api_key, "upstream Gemini API key")?;
                    out.insert(HeaderName::from_static("x-goog-api-key"), val);
                }
                ProviderKind::Bedrock
                | ProviderKind::VertexAi
                | ProviderKind::CloudflareAiGateway => {
                    let val = make_sensitive_header_value(
                        &format!("Bearer {api_key}"),
                        "upstream cloud API key",
                    )?;
                    out.insert(http::header::AUTHORIZATION, val);
                }
                _ => {
                    let val = make_sensitive_header_value(
                        &format!("Bearer {api_key}"),
                        "upstream API key",
                    )?;
                    out.insert(http::header::AUTHORIZATION, val);
                }
            }
        }
    }

    if !out.contains_key(CONTENT_TYPE) {
        out.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }

    Ok((out, secrets))
}

fn filter_response_headers(upstream_headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for &name in RESPONSE_HEADER_ALLOWLIST {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            for val in upstream_headers.get_all(&header_name) {
                out.append(header_name.clone(), val.clone());
            }
        }
    }
    out
}

fn assert_upstream_track_a(
    upstream: &UpstreamConfig,
    model: Option<&str>,
) -> Result<(), ProxyError> {
    if upstream.track != Track::DirectHttp {
        return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
            provider: upstream.provider.as_str().to_string(),
            message: format!(
                "upstream \"{}\" is not configured for direct_http",
                upstream.name
            ),
        }));
    }
    if upstream.credential_kind == CredentialKind::OAuth {
        return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
            provider: upstream.provider.as_str().to_string(),
            message: format!(
                "upstream \"{}\" uses oauth credentials and is forbidden on direct_http",
                upstream.name
            ),
        }));
    }

    let guard_input = OAuthGuardInput {
        provider: upstream.provider.as_str().to_string(),
        model: model.map(str::to_string),
        auth_mode: upstream.auth_mode.clone(),
        auth_modes: Vec::new(),
        credential_type: Some(upstream.credential_kind.as_str().to_string()),
        credential_types: Vec::new(),
        api_key: upstream.api_key.clone(),
        base_url: upstream.base_url.clone(),
        headers: upstream.headers.clone(),
    };
    assert_direct_http_allowed(&guard_input)?;
    Ok(())
}

fn check_retired_identifier(id: &str, context: &str) -> Result<(), ProxyError> {
    if is_retired_provider(id) {
        return Err(ProxyError::Guard(GuardError::RetiredProvider {
            provider: id.to_string(),
            message: format!("Kimi and Moonshot {context} are retired and rejected by policy."),
        }));
    }
    Ok(())
}

/// Core Track A direct HTTP proxy engine with defense-in-depth guards, SSRF checks,
/// DNS rebinding protection, pre-stream failover/cooldowns, zero-delay SSE error inspection,
/// cloud auth hooks, concurrency limits, and opt-in cross-dialect translation.
#[derive(Clone)]
pub struct DirectHttpProxy {
    client: reqwest::Client,
    config: Arc<GatewayConfig>,
    cooldowns: CooldownTracker,
    sse_metrics: Arc<SseStreamMetrics>,
    registry: Option<Arc<MetricsRegistry>>,
    cloud_auth: Arc<BTreeMap<String, CloudAuthHook>>,
    concurrency: Arc<Semaphore>,
}

impl DirectHttpProxy {
    pub fn new(
        config: Arc<GatewayConfig>,
        registry: Option<Arc<MetricsRegistry>>,
    ) -> Result<Self, ProxyError> {
        Self::with_timeouts_and_concurrency(
            config,
            registry,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_READ_TIMEOUT,
            DEFAULT_MAX_CONCURRENCY,
        )
    }

    pub fn with_timeouts_and_concurrency(
        config: Arc<GatewayConfig>,
        registry: Option<Arc<MetricsRegistry>>,
        connect_timeout: Duration,
        read_timeout: Duration,
        max_concurrency: usize,
    ) -> Result<Self, ProxyError> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(SsrfDnsResolver))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .read_timeout(read_timeout)
            .build()
            .map_err(|e| {
                ProxyError::UpstreamTransport(format!(
                    "failed to build HTTP client: {}",
                    e.without_url()
                ))
            })?;

        Ok(Self {
            client,
            config,
            cooldowns: CooldownTracker::default(),
            sse_metrics: Arc::new(SseStreamMetrics::new()),
            registry,
            cloud_auth: Arc::new(BTreeMap::new()),
            concurrency: Arc::new(Semaphore::new(max_concurrency.max(1))),
        })
    }

    pub fn with_cooldown_tracker(mut self, cooldowns: CooldownTracker) -> Self {
        self.cooldowns = cooldowns;
        self
    }

    pub fn with_cloud_auth(mut self, cloud_auth: BTreeMap<String, CloudAuthHook>) -> Self {
        self.cloud_auth = Arc::new(cloud_auth);
        self
    }

    pub fn cooldowns(&self) -> &CooldownTracker {
        &self.cooldowns
    }

    pub fn sse_metrics(&self) -> &Arc<SseStreamMetrics> {
        &self.sse_metrics
    }

    /// Selects enabled upstreams matching the request.
    /// Fails over strictly within a single provider (`upstream.provider`) unless an
    /// explicit `x-gateway-upstream` header or opt-in translation fallback is requested.
    fn select_upstreams<'a>(
        &'a self,
        req: &ProxyRequest,
    ) -> Result<Vec<&'a UpstreamConfig>, ProxyError> {
        if let Some(requested_name) = req
            .headers
            .get(HEADER_GATEWAY_UPSTREAM)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            check_retired_identifier(requested_name, "providers")?;
            let upstream = self
                .config
                .upstreams
                .iter()
                .find(|u| u.name == requested_name && u.enabled)
                .ok_or_else(|| ProxyError::NoMatchingUpstream {
                    route: format!("{} (upstream={requested_name})", req.path),
                })?;
            return Ok(vec![upstream]);
        }

        // Collect Track A upstreams strictly from the FIRST matching preferred provider
        // so failover never silently crosses vendor boundaries without consent.
        let mut matches = Vec::new();
        for &provider in &req.preferred_providers {
            let provider_matches: Vec<&UpstreamConfig> = self
                .config
                .upstreams
                .iter()
                .filter(|u| u.enabled && u.track == Track::DirectHttp && u.provider == provider)
                .collect();
            if !provider_matches.is_empty() {
                matches = provider_matches;
                break;
            }
        }

        // If opt-in translation is requested and no native provider matched, allow enabled
        // Track A ApiKey/Local upstreams from the first matching provider as a target.
        if matches.is_empty() && req.translate_opt_in {
            if let Some(first_provider) = self
                .config
                .upstreams
                .iter()
                .find(|u| {
                    u.enabled
                        && u.track == Track::DirectHttp
                        && matches!(
                            u.credential_kind,
                            CredentialKind::ApiKey | CredentialKind::Local
                        )
                })
                .map(|u| u.provider)
            {
                matches = self
                    .config
                    .upstreams
                    .iter()
                    .filter(|u| {
                        u.enabled
                            && u.track == Track::DirectHttp
                            && u.provider == first_provider
                            && matches!(
                                u.credential_kind,
                                CredentialKind::ApiKey | CredentialKind::Local
                            )
                    })
                    .collect();
            }
        }

        if matches.is_empty() {
            for &provider in &req.preferred_providers {
                if let Some(u) =
                    self.config.upstreams.iter().find(|u| {
                        u.enabled && u.provider == provider && u.track != Track::DirectHttp
                    })
                {
                    return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
                        provider: u.provider.as_str().to_string(),
                        message: format!(
                            "upstream \"{}\" uses oauth_official_sdk_cli and cannot serve direct HTTP routes",
                            u.name
                        ),
                    }));
                }
            }
            return Err(ProxyError::NoMatchingUpstream {
                route: req.path.clone(),
            });
        }

        Ok(matches)
    }

    pub async fn forward(&self, req: ProxyRequest) -> Result<ProxyResponse, ProxyError> {
        let _permit = self
            .concurrency
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ProxyError::UpstreamTransport("proxy concurrency closed".into()))?;

        // Validate path strictly for Gemini routes and check decoded path for retired providers.
        if let Some(gemini_tail) = req.path.strip_prefix("/v1beta/models/") {
            validate_gemini_model_path(gemini_tail)?;
        }
        check_retired_identifier(&req.path, "models/paths")?;

        // Streaming JSON scan: rejects invalid JSON (BOM, nesting, duplicate `model` keys)
        // and extracts `model` + `models[]` without allocating a full Value tree.
        let body_info = inspect_request_body_json(&req.body)?;

        let effective_model = req.model_hint.as_deref().or(body_info.model.as_deref());

        if let Some(model) = req.model_hint.as_deref() {
            check_retired_identifier(model, "models")?;
        }
        if let Some(model) = body_info.model.as_deref() {
            check_retired_identifier(model, "models")?;
        }
        for model in &body_info.models {
            check_retired_identifier(model, "models")?;
        }

        // Hard-block caller-supplied OAuth / aisg_ tokens on direct HTTP routes.
        check_caller_auth_headers(&req.headers, "direct_http")?;

        // Validate query string upfront (allowlist + decoded OAuth/API-key/retired checks).
        if let Some(ref q) = req.query {
            let _ = sanitize_query_string(&req.path, q)?;
        }

        let all_candidates = self.select_upstreams(&req)?;

        // Defense in depth: re-check guard on every candidate upstream BEFORE cooldown selection.
        for candidate in &all_candidates {
            assert_upstream_track_a(candidate, effective_model)?;
        }

        let now = Instant::now();
        let healthy =
            self.cooldowns
                .select_candidates_for_model(&all_candidates, effective_model, now);
        if healthy.is_empty() {
            let provider = all_candidates
                .first()
                .map(|u| u.provider.as_str())
                .unwrap_or("unknown")
                .to_string();
            return Err(ProxyError::NoHealthyUpstream { provider });
        }

        let mut last_status: Option<u16> = None;
        let mut last_error_body: Option<(StatusCode, HeaderMap, Bytes, String)> = None;
        let mut attempts = 0usize;

        for (idx, upstream) in healthy.iter().enumerate() {
            attempts += 1;
            let has_more = idx + 1 < healthy.len();

            // Determine whether cross-dialect translation is needed for this upstream.
            let target_dialect = provider_target_dialect(upstream.provider, req.source_dialect);
            let needs_translation = match (req.source_dialect, target_dialect) {
                (Some(src), Some(dst)) => src != dst,
                _ => false,
            };

            let (outbound_path, outbound_body, translated) = if needs_translation {
                let src = req.source_dialect.expect("source dialect present");
                let dst = target_dialect.expect("target dialect present");
                check_translation_allowed(upstream, req.translate_opt_in)?;
                let parsed: Value = serde_json::from_slice(&req.body).map_err(|e| {
                    ProxyError::TranslationFailed(format!("invalid JSON request body: {e}"))
                })?;
                let converted = translate_request(src, dst, &parsed, effective_model)?;
                let encoded = serde_json::to_vec(&converted).map_err(|e| {
                    ProxyError::TranslationFailed(format!(
                        "failed to encode translated request: {e}"
                    ))
                })?;
                let path = target_path_for_dialect(dst, &req.path, effective_model)?;
                (path, Bytes::from(encoded), true)
            } else {
                (req.path.clone(), req.body.clone(), false)
            };

            let url = build_upstream_url(upstream, &outbound_path, req.query.as_deref())?;
            let (mut headers, mut secrets) = build_upstream_headers(&req.headers, upstream)?;

            // Apply AI-scoped cloud auth hook only when both provider AND credential_kind match.
            if let Some(hook) = self.cloud_auth.get(&upstream.name) {
                if upstream.credential_kind != CredentialKind::AiCloudSso {
                    return Err(ProxyError::CloudAuth(format!(
                        "CloudAuthHook for upstream \"{}\" requires credential_kind = \"ai_cloud_sso\"",
                        upstream.name
                    )));
                }
                match hook {
                    CloudAuthHook::Bedrock(creds) => {
                        if upstream.provider != ProviderKind::Bedrock {
                            return Err(ProxyError::CloudAuth(format!(
                                "Bedrock CloudAuthHook does not match provider \"{}\"",
                                upstream.provider.as_str()
                            )));
                        }
                        for s in creds.secrets() {
                            secrets.push(s.to_string());
                        }
                        let mut extra = BTreeMap::new();
                        if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
                            extra.insert("content-type".to_string(), ct.to_string());
                        }
                        let signed = sign_bedrock_request(
                            creds,
                            req.method.as_str(),
                            &url,
                            &extra,
                            &outbound_body,
                            SystemTime::now(),
                        )?;
                        for (k, v) in signed {
                            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                                ProxyError::CloudAuth(format!(
                                    "invalid Bedrock header name \"{k}\""
                                ))
                            })?;
                            let is_auth = k.eq_ignore_ascii_case("authorization")
                                || k.eq_ignore_ascii_case("x-amz-security-token");
                            let val = if is_auth {
                                make_sensitive_header_value(&v, &format!("Bedrock header \"{k}\""))?
                            } else {
                                HeaderValue::from_str(&v).map_err(|_| {
                                    ProxyError::CloudAuth(format!(
                                        "invalid Bedrock header value for \"{k}\""
                                    ))
                                })?
                            };
                            headers.insert(name, val);
                        }
                    }
                    CloudAuthHook::VertexAi(provider) => {
                        if upstream.provider != ProviderKind::VertexAi {
                            return Err(ProxyError::CloudAuth(format!(
                                "VertexAi CloudAuthHook does not match provider \"{}\"",
                                upstream.provider.as_str()
                            )));
                        }
                        let token = provider.access_token().await?;
                        secrets.push(token.clone());
                        let val = make_sensitive_header_value(
                            &format!("Bearer {token}"),
                            "Vertex AI access token",
                        )?;
                        headers.insert(http::header::AUTHORIZATION, val);
                    }
                    CloudAuthHook::CloudflareAiGateway(cf_auth) => {
                        if upstream.provider != ProviderKind::CloudflareAiGateway {
                            return Err(ProxyError::CloudAuth(format!(
                                "CloudflareAiGateway CloudAuthHook does not match provider \"{}\"",
                                upstream.provider.as_str()
                            )));
                        }
                        let (cf_headers, cf_secrets) = cf_auth.build_headers()?;
                        secrets.extend(cf_secrets);
                        for (k, v) in cf_headers {
                            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                                ProxyError::CloudAuth(format!(
                                    "invalid Cloudflare header name \"{k}\""
                                ))
                            })?;
                            let val = make_sensitive_header_value(
                                &v,
                                &format!("Cloudflare header \"{k}\""),
                            )?;
                            headers.insert(name, val);
                        }
                    }
                }
            }

            let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

            let resp = match self
                .client
                .request(req.method.clone(), url)
                .headers(headers)
                .body(outbound_body)
                .send()
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    let msg = redact_secrets(&err.without_url().to_string(), &secret_refs);
                    warn!(upstream = %upstream.name, error = %msg, "upstream transport failure");
                    self.cooldowns.record_failure_for_model(
                        &upstream.name,
                        effective_model,
                        502,
                        None,
                        Instant::now(),
                    );
                    if has_more {
                        continue;
                    }
                    return Err(ProxyError::AllUpstreamsFailed {
                        attempts,
                        last_status,
                        message: msg,
                    });
                }
            };

            let status = resp.status();
            let status_u16 = status.as_u16();
            let resp_headers = filter_response_headers(resp.headers());

            if should_failover_status(status_u16) {
                let retry_after = resp
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|v| v.to_str().ok());
                let cooldown = self.cooldowns.record_failure_for_model(
                    &upstream.name,
                    effective_model,
                    status_u16,
                    retry_after,
                    Instant::now(),
                );
                debug!(
                    upstream = %upstream.name,
                    status = status_u16,
                    cooldown_secs = cooldown.as_secs(),
                    has_more,
                    "upstream returned failover status; applying cooldown"
                );
                last_status = Some(status_u16);
                if has_more {
                    continue;
                }
                let redacted =
                    read_and_redact_error_body(resp, MAX_ERROR_BODY_BYTES, &secret_refs).await;
                last_error_body = Some((status, resp_headers, redacted, upstream.name.clone()));
                break;
            }

            if !status.is_success() {
                let redacted =
                    read_and_redact_error_body(resp, MAX_ERROR_BODY_BYTES, &secret_refs).await;
                return Ok(ProxyResponse {
                    status,
                    headers: resp_headers,
                    body: ProxyResponseBody::Buffered(redacted),
                    upstream_name: upstream.name.clone(),
                    translated,
                });
            }

            self.cooldowns
                .record_success_for_model(&upstream.name, effective_model);

            let is_sse = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

            if is_sse {
                let provider_label = upstream.provider.as_str().to_string();
                let upstream_label = upstream.name.clone();
                let mapped_stream = SseInspectingStream::new(
                    resp.bytes_stream(),
                    Arc::clone(&self.sse_metrics),
                    self.registry.clone(),
                    provider_label,
                    upstream_label.clone(),
                );
                let byte_stream: ByteStream =
                    Box::pin(futures_util::StreamExt::map(mapped_stream, |res| {
                        res.map_err(|e| {
                            ProxyError::UpstreamTransport(redact_secrets(
                                &e.without_url().to_string(),
                                &[],
                            ))
                        })
                    }));
                return Ok(ProxyResponse {
                    status,
                    headers: resp_headers,
                    body: ProxyResponseBody::Streaming(byte_stream),
                    upstream_name: upstream_label,
                    translated,
                });
            }

            if translated {
                let body_bytes = resp.bytes().await.map_err(|e| {
                    ProxyError::UpstreamTransport(redact_secrets(
                        &e.without_url().to_string(),
                        &secret_refs,
                    ))
                })?;
                let src = req.source_dialect.expect("source dialect present");
                let dst = target_dialect.expect("target dialect present");
                let parsed: Value = serde_json::from_slice(&body_bytes).map_err(|e| {
                    ProxyError::TranslationFailed(format!("invalid JSON upstream response: {e}"))
                })?;
                let converted = translate_response(dst, src, &parsed, effective_model)?;
                let encoded = serde_json::to_vec(&converted).map_err(|e| {
                    ProxyError::TranslationFailed(format!(
                        "failed to encode translated response: {e}"
                    ))
                })?;
                return Ok(ProxyResponse {
                    status,
                    headers: resp_headers,
                    body: ProxyResponseBody::Buffered(Bytes::from(encoded)),
                    upstream_name: upstream.name.clone(),
                    translated: true,
                });
            }

            // Stream non-translated success responses directly to avoid unbounded buffering.
            let byte_stream: ByteStream =
                Box::pin(futures_util::StreamExt::map(resp.bytes_stream(), |res| {
                    res.map_err(|e| {
                        ProxyError::UpstreamTransport(redact_secrets(
                            &e.without_url().to_string(),
                            &[],
                        ))
                    })
                }));
            return Ok(ProxyResponse {
                status,
                headers: resp_headers,
                body: ProxyResponseBody::Streaming(byte_stream),
                upstream_name: upstream.name.clone(),
                translated: false,
            });
        }

        if let Some((status, headers, body, upstream_name)) = last_error_body {
            return Ok(ProxyResponse {
                status,
                headers,
                body: ProxyResponseBody::Buffered(body),
                upstream_name,
                translated: false,
            });
        }

        Err(ProxyError::AllUpstreamsFailed {
            attempts,
            last_status,
            message: "no upstream succeeded".to_string(),
        })
    }
}

/// Reads an error response body up to `max_bytes + ERROR_BODY_LOOKAHEAD_BYTES`,
/// redacts secrets across the full buffer (so a secret straddling the `max_bytes`
/// boundary is still caught), and truncates back to `max_bytes` on a UTF-8 boundary.
async fn read_and_redact_error_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    extra_secrets: &[&str],
) -> Bytes {
    let limit = max_bytes.saturating_add(ERROR_BODY_LOOKAHEAD_BYTES);
    let mut out = Vec::new();
    let mut truncated = false;
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let take = remaining.min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            truncated = true;
            break;
        }
    }

    let text = String::from_utf8_lossy(&out);
    let redacted = redact_secrets(&text, extra_secrets);
    if redacted.len() > max_bytes || truncated {
        let mut end = max_bytes.min(redacted.len());
        while end > 0 && !redacted.is_char_boundary(end) {
            end -= 1;
        }
        Bytes::from(redacted[..end].to_string())
    } else {
        Bytes::from(redacted)
    }
}
