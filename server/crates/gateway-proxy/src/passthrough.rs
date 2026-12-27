//! The Track A engine. It checks a request, selects an upstream, and forwards the request over HTTP.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateway_core::{
    assert_direct_http_allowed, contains_oauth_credential, is_retired_provider,
    percent_decode_fully, CredentialKind, GatewayConfig, GuardError, MetricsRegistry,
    OAuthGuardInput, ProviderKind, RouteClass, Track, UpstreamConfig,
};
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, RETRY_AFTER,
    TRANSFER_ENCODING,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use tokio::sync::watch;
use tokio::time::timeout_at;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::form_urlencoded;
use url::Url;

use crate::admission::{Admission, Caller, ProxyPermit};
use crate::cloud_auth::CloudAuthHook;
use crate::error::ProxyError;
use crate::failover::{should_failover_status, CooldownTracker};
use crate::inspect::{inspect_request_body_json, json_size_bound};
use crate::payload::{is_error_payload, JsonInspector, MAX_HELD_BYTES};
use crate::pump::{
    relay, relay_with_prefix, send_all, send_prefix_and_fail, ByteStream, Filter, StreamReport,
};
use crate::redact::Secrets;
use crate::sse::{SseInspector, SseStreamMetrics, TokenUsage};
use crate::ssrf::{validate_upstream_url, SsrfDnsResolver};
use crate::translate::{
    check_translation_allowed, translate_request, translate_response_with_redactor, ApiDialect,
};

/// Longer error bodies of an upstream are cut.
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// A translated document is parsed in memory, where each key and value costs much more than its text.
const MAX_TRANSLATED_JSON_VALUES: usize = 64 * 1024;
const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";
const GEMINI_MODELS_PATH: &str = "/v1beta/models/";
const GEMINI_GENERATE: &str = "generateContent";
const GEMINI_STREAM: &str = "streamGenerateContent";

pub const HEADER_GATEWAY_UPSTREAM: &str = "x-gateway-upstream";
pub const HEADER_GATEWAY_TRANSLATE: &str = "x-gateway-translate";

/// The only headers of a caller that go to an upstream.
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

/// The only headers of an upstream that go to the caller. Account and organisation IDs belong to the
/// operator, so they are not here.
const RESPONSE_HEADER_ALLOWLIST: &[&str] = &[
    "content-type",
    "x-request-id",
    "openai-processing-ms",
    "openai-version",
    "request-id",
    "retry-after",
    "cache-control",
];

const GEMINI_ALLOWED_ACTIONS: &[&str] = &[GEMINI_GENERATE, GEMINI_STREAM, "countTokens"];

pub enum ProxyResponseBody {
    Buffered(Bytes),
    Streaming(ByteStream),
}

const QUOTA_RESPONSE_HEADERS: &[&str] = &[
    "x-quota-5h-used-pct",
    "x-quota-5h-resets-at",
    "x-quota-day-used-pct",
    "x-quota-day-resets-at",
    "x-quota-7d-used-pct",
    "x-quota-7d-resets-at",
    "x-quota-month-used-pct",
    "x-quota-month-resets-at",
    "anthropic-ratelimit-unified-5h-utilization",
    "anthropic-ratelimit-unified-5h-reset",
    "anthropic-ratelimit-unified-7d-utilization",
    "anthropic-ratelimit-unified-7d-reset",
];

fn extract_quota_headers(upstream_headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for &name in QUOTA_RESPONSE_HEADERS {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            if let Some(value) = upstream_headers.get(&header_name) {
                out.insert(header_name, value.clone());
            }
        }
    }
    out
}

pub struct ProxyResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    /// Internal-only provider quota/ratelimit headers extracted from the upstream response before
    /// caller-facing header filtering. Never forwarded to the caller.
    pub quota_headers: HeaderMap,
    pub body: ProxyResponseBody,
    pub upstream_name: String,
    pub provider: ProviderKind,
    pub model: Option<String>,
    pub stream_usage: Option<watch::Receiver<TokenUsage>>,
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
    if path.starts_with(GEMINI_MODELS_PATH) {
        &["alt"]
    } else {
        &[]
    }
}

/// Keeps the allowed parameters of a query string. Refuses credentials and retired providers in all of
/// them.
fn sanitize_query_string(path: &str, raw_query: &str) -> Result<Option<String>, ProxyError> {
    let allowed = allowed_query_params_for_path(path);
    let mut out = form_urlencoded::Serializer::new(String::new());
    let mut is_empty = true;
    for (key, value) in form_urlencoded::parse(raw_query.as_bytes()) {
        // A server behind the upstream can decode the text again, so look below each encoding.
        let decoded = percent_decode_fully(&key).zip(percent_decode_fully(&value));
        let Some((name, text)) = decoded.filter(|(name, text)| {
            !SENSITIVE_QUERY_PARAMS.contains(&name.trim().to_ascii_lowercase().as_str())
                && !contains_oauth_credential(name)
                && !contains_oauth_credential(text)
        }) else {
            return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
                provider: "direct_http".to_string(),
                message: "a query parameter contains an OAuth, aisg_ or API-key credential"
                    .to_string(),
            }));
        };
        check_retired_identifier(&name, "models")?;
        check_retired_identifier(&text, "models")?;
        if allowed.contains(&key.to_ascii_lowercase().as_str()) {
            out.append_pair(&key, &value);
            is_empty = false;
        }
    }
    Ok((!is_empty).then(|| out.finish()))
}

/// Refuses OAuth and `aisg_` tokens in the headers that carry credentials, and in all headers that go to
/// an upstream.
pub fn check_caller_auth_headers(
    headers: &HeaderMap,
    provider_label: &str,
) -> Result<(), ProxyError> {
    for &name in CALLER_AUTH_HEADER_NAMES.iter().chain(HEADER_ALLOWLIST) {
        for value in headers.get_all(name) {
            // A value can have bytes that are not UTF-8. They must not hide a token.
            if contains_oauth_credential(&String::from_utf8_lossy(value.as_bytes())) {
                return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
                    provider: provider_label.to_string(),
                    message: format!(
                        "caller header \"{name}\" contains an OAuth or aisg_ credential, which is forbidden on direct HTTP routes"
                    ),
                }));
            }
        }
    }
    Ok(())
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

/// The dialect in which a provider expects a chat request.
fn target_dialect(provider: ProviderKind, source: ApiDialect) -> Option<ApiDialect> {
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
            Some(source)
        }
        ProviderKind::Deepgram | ProviderKind::ElevenLabs => None,
    }
}

fn target_path(dialect: ApiDialect, model: Option<&str>) -> Result<String, ProxyError> {
    match dialect {
        ApiDialect::OpenAiChat => Ok("/v1/chat/completions".to_string()),
        ApiDialect::AnthropicMessages => Ok("/v1/messages".to_string()),
        ApiDialect::GeminiGenerateContent => {
            let model = validate_gemini_model_id(model.unwrap_or_default())?;
            Ok(format!("{GEMINI_MODELS_PATH}{model}:{GEMINI_GENERATE}"))
        }
    }
}

/// Builds the URL of an upstream request. Refuses an address that the provider must not use.
pub fn build_upstream_url(
    upstream: &UpstreamConfig,
    path: &str,
    query: Option<&str>,
) -> Result<Url, ProxyError> {
    upstream_url(upstream, path, query, upstream.is_local())
}

fn upstream_url(
    upstream: &UpstreamConfig,
    path: &str,
    query: Option<&str>,
    allow_local: bool,
) -> Result<Url, ProxyError> {
    let invalid = |reason: &str| ProxyError::InvalidUrl(reason.to_string());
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
    if let Some(tail) = path.strip_prefix(GEMINI_MODELS_PATH) {
        validate_gemini_model_path(tail)?;
    }
    let segments = path
        .strip_prefix('/')
        .ok_or_else(|| invalid("request path must start with '/'"))?;
    if path.contains(['?', '#', '\\']) || path.contains("..") {
        return Err(invalid("path traversal or URL delimiter is not allowed"));
    }

    let mut url = validate_upstream_url(base, allow_local)?;
    {
        let mut url_segments = url
            .path_segments_mut()
            .map_err(|()| invalid("upstream base URL cannot be a base"))?;
        url_segments.pop_if_empty();
        for segment in segments.split('/') {
            if matches!(segment, "" | ".") {
                return Err(invalid("invalid or traversal path segment"));
            }
            url_segments.push(segment);
        }
    }
    let query = query
        .map(|raw| sanitize_query_string(path, raw))
        .transpose()?;
    url.set_query(query.flatten().as_deref());
    url.set_fragment(None);
    Ok(url)
}

fn secret_header_value(raw: &str) -> Result<HeaderValue, ProxyError> {
    let mut value = HeaderValue::from_str(raw).map_err(|_| {
        ProxyError::InvalidRequest(
            "a header or key of the upstream has characters that HTTP does not allow".to_string(),
        )
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Builds the headers of an upstream request: the allowed headers of the caller, the headers that the
/// operator configured, and the key of the gateway.
pub fn build_upstream_headers(
    caller_headers: &HeaderMap,
    upstream: &UpstreamConfig,
) -> Result<HeaderMap, ProxyError> {
    let mut out = HeaderMap::new();
    for &name in HEADER_ALLOWLIST {
        for value in caller_headers.get_all(name) {
            out.append(HeaderName::from_static(name), value.clone());
        }
    }
    // A compressed body would pass the inspection and the redaction unread.
    out.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    for (name, value) in &upstream.headers {
        let name = HeaderName::try_from(name.trim()).map_err(|_| {
            ProxyError::InvalidRequest(format!(
                "upstream \"{}\" has the invalid header name {name:?}",
                upstream.name
            ))
        })?;
        if ![HOST, CONTENT_LENGTH, TRANSFER_ENCODING, ACCEPT_ENCODING].contains(&name) {
            out.insert(name, secret_header_value(value)?);
        }
    }

    if let Some(key) = upstream.api_key.as_deref().filter(|k| !k.trim().is_empty()) {
        let (name, value) = match upstream.provider {
            ProviderKind::Anthropic => (HeaderName::from_static("x-api-key"), key.to_string()),
            ProviderKind::Gemini => (HeaderName::from_static("x-goog-api-key"), key.to_string()),
            _ => (AUTHORIZATION, format!("Bearer {key}")),
        };
        out.insert(name, secret_header_value(&value)?);
    }

    if upstream.provider == ProviderKind::Anthropic {
        out.entry("anthropic-version")
            .or_insert(HeaderValue::from_static(DEFAULT_ANTHROPIC_VERSION));
    }
    out.entry(CONTENT_TYPE)
        .or_insert(HeaderValue::from_static("application/json"));
    Ok(out)
}

fn filter_response_headers(upstream_headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for &name in RESPONSE_HEADER_ALLOWLIST {
        for value in upstream_headers.get_all(name) {
            out.append(HeaderName::from_static(name), value.clone());
        }
    }
    out
}

/// How the body of an answer arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    Events,
    /// One JSON document. A client cannot use a part of it.
    JsonDocument,
    /// JSON values that a client reads one by one, so they must not wait for the end of the body.
    JsonStream,
    Other,
}

impl BodyKind {
    /// `path` is the path of the upstream request. Without `alt=sse`, Gemini streams a JSON array and
    /// gives it the content type of a document.
    fn new(headers: &HeaderMap, path: &str) -> Self {
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let media_type = content_type.split(';').next().unwrap_or_default().trim();
        let is_gemini_stream = path
            .strip_prefix(GEMINI_MODELS_PATH)
            .and_then(|tail| tail.split_once(':'))
            .is_some_and(|(_, action)| action == GEMINI_STREAM);
        let is_document = media_type.ends_with("/json")
            || (media_type.ends_with("+json") && media_type != "application/stream+json");
        if media_type == "text/event-stream" {
            Self::Events
        } else if is_document && !is_gemini_stream {
            Self::JsonDocument
        } else if media_type.contains("json") {
            Self::JsonStream
        } else {
            Self::Other
        }
    }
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

/// Logs a failed exchange with an upstream, and names it for the client without any address.
pub(crate) fn transport_error(upstream: &str, error: reqwest::Error) -> ProxyError {
    let error = error.without_url();
    let mut reason = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        reason.push_str(": ");
        reason.push_str(&cause.to_string());
        source = cause.source();
    }
    warn!(upstream, reason, "upstream transport failure");
    if error.is_connect() {
        ProxyError::UpstreamUnreachable
    } else if error.is_timeout() {
        ProxyError::UpstreamTimeout
    } else {
        ProxyError::UpstreamTransport("the connection to the upstream failed".to_string())
    }
}

/// Reads a body into `out` until it has more than `max_bytes`. Returns whether that was the whole body.
/// The last part stays complete, so `out` and the rest of `response` together are always the whole body.
async fn read_capped(
    response: &mut reqwest::Response,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<bool, reqwest::Error> {
    while let Some(part) = response.chunk().await? {
        out.extend_from_slice(&part);
        if out.len() > max_bytes {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Does work that can take long for a large request, away from the threads that serve the connections.
/// The work keeps the permit to its end, also when the client goes away before that.
async fn run_blocking<T: Send + 'static>(
    permit: &Arc<ProxyPermit>,
    work: impl FnOnce(&ProxyPermit) -> T + Send + 'static,
) -> T {
    let permit = Arc::clone(permit);
    match tokio::task::spawn_blocking(move || work(&permit)).await {
        Ok(result) => result,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// What the gateway needs to know about a request that passed the policy.
struct Checked {
    model: Option<String>,
    /// The allowed part of the query string.
    query: Option<String>,
}

/// A request in the form that the upstreams expect. All candidates have the same provider, so there is
/// one form for all of them.
struct Outbound {
    path: String,
    query: Option<String>,
    body: Bytes,
    translation: Option<Translation>,
}

#[derive(Clone, Copy)]
struct Translation {
    caller: ApiDialect,
    upstream: ApiDialect,
}

/// Forwards requests to the configured upstreams.
#[derive(Clone)]
pub struct DirectHttpProxy {
    /// Connects only to public addresses, and only with TLS.
    remote_client: reqwest::Client,
    /// Can also connect to this host and to private networks.
    local_client: reqwest::Client,
    config: Arc<GatewayConfig>,
    cooldowns: CooldownTracker,
    sse_metrics: Arc<SseStreamMetrics>,
    registry: Option<Arc<MetricsRegistry>>,
    cloud_auth: Arc<BTreeMap<String, CloudAuthHook>>,
    admission: Arc<Admission>,
}

impl DirectHttpProxy {
    /// Fails when an upstream in the configuration is not valid.
    pub fn new(
        config: Arc<GatewayConfig>,
        registry: Option<Arc<MetricsRegistry>>,
    ) -> Result<Self, ProxyError> {
        config.validate_upstreams()?;
        let client = |allow_local: bool| {
            reqwest::Client::builder()
                .no_proxy()
                .https_only(!allow_local)
                .dns_resolver(Arc::new(SsrfDnsResolver::new(allow_local)))
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(
                    config.limits.upstream_connect_timeout_secs.into(),
                ))
                .read_timeout(Duration::from_secs(
                    config.limits.upstream_read_timeout_secs.into(),
                ))
                .build()
                .map_err(|e| {
                    ProxyError::UpstreamTransport(format!("failed to build HTTP client: {e}"))
                })
        };
        Ok(Self {
            remote_client: client(false)?,
            local_client: client(true)?,
            admission: Arc::new(Admission::new(&config.limits)),
            config,
            cooldowns: CooldownTracker::default(),
            sse_metrics: Arc::default(),
            registry,
            cloud_auth: Arc::default(),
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

    fn is_local(&self, upstream: &UpstreamConfig) -> bool {
        self.config.allow_local_upstreams_for_tests || upstream.is_local()
    }

    /// Waits for a free slot. Do this before you read the body, so that a waiting request stays small.
    pub async fn admit(&self, caller: Caller<'_>) -> Result<ProxyPermit, ProxyError> {
        self.admission
            .admit(caller)
            .await
            .ok_or(ProxyError::Overloaded {
                retry_after_secs: self.config.retry_after_secs,
            })
    }

    /// Forwards a request that belongs to no app.
    pub async fn forward(&self, req: ProxyRequest) -> Result<ProxyResponse, ProxyError> {
        let permit = self
            .admit(Caller {
                model_policy_mode: gateway_core::ModelPolicyMode::Denylist,
                ..Caller::default()
            })
            .await?;
        self.forward_admitted(permit, req).await
    }

    /// Returns the provider of the upstream(s) that would serve `req`, without sending any traffic.
    pub fn resolve_target_provider(&self, req: &ProxyRequest) -> Result<ProviderKind, ProxyError> {
        let candidates = self.select_upstreams(req)?;
        candidates
            .first()
            .map(|upstream| upstream.provider)
            .ok_or_else(|| ProxyError::NoMatchingUpstream {
                route: req.path.clone(),
            })
    }

    /// Forwards a request. The response keeps the permit until its body ends.
    pub async fn forward_admitted(
        &self,
        permit: ProxyPermit,
        req: ProxyRequest,
    ) -> Result<ProxyResponse, ProxyError> {
        self.forward_admitted_with_abort(permit, req, None).await
    }

    /// Forwards a request with an optional cancellation token (e.g. from `Turn::aborted`) that
    /// immediately aborts both in-flight upstream requests and active response streams.
    pub async fn forward_admitted_with_abort(
        &self,
        permit: ProxyPermit,
        req: ProxyRequest,
        abort: Option<CancellationToken>,
    ) -> Result<ProxyResponse, ProxyError> {
        let limits = &self.config.limits;
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(limits.upstream_total_timeout_secs.into());

        let (permit, req) = (Arc::new(permit), Arc::new(req));
        let request = Arc::clone(&req);
        let checked = run_blocking(&permit, move |permit| check_request(permit, &request)).await?;
        let model = checked.model.as_deref();
        let candidates = self.select_upstreams(&req)?;
        for candidate in &candidates {
            assert_upstream_track_a(candidate, model)?;
        }
        let outbound =
            prepare_outbound(&permit, &req, &checked, &candidates, limits.max_body_bytes).await?;

        let app = permit.app().to_string();
        let cooldowns = self.cooldowns.for_app(&app);
        let is_model_route = matches!(
            RouteClass::classify(req.method.as_str(), &req.path),
            Ok(RouteClass::Model)
        );
        let healthy = cooldowns.select(&candidates, model, Instant::now());
        let mut last_status = None;
        for (index, upstream) in healthy.iter().enumerate() {
            if abort.as_ref().is_some_and(CancellationToken::is_cancelled) {
                return Err(ProxyError::Aborted);
            }
            let attempts = index + 1;
            let has_more = attempts < healthy.len();
            let sent = match abort.as_ref() {
                Some(token) => tokio::select! {
                    biased;
                    () = token.cancelled() => Err(ProxyError::Aborted),
                    res = timeout_at(deadline, self.send(upstream, &req, &outbound)) => {
                        res.unwrap_or(Err(ProxyError::UpstreamTimeout))
                    }
                },
                None => timeout_at(deadline, self.send(upstream, &req, &outbound))
                    .await
                    .unwrap_or(Err(ProxyError::UpstreamTimeout)),
            };
            let (response, secrets) = match sent {
                Ok(sent) => sent,
                Err(error @ ProxyError::UpstreamUnreachable) => {
                    if is_model_route {
                        cooldowns.record_connect_failure(&upstream.name, Instant::now());
                    }
                    if has_more {
                        continue;
                    }
                    return Err(ProxyError::AllUpstreamsFailed {
                        attempts,
                        last_status,
                        message: error.to_string(),
                    });
                }
                // The upstream can have the request already. Another attempt could pay a second time for
                // the same answer, so the caller must decide.
                Err(error) => {
                    if is_model_route
                        && matches!(
                            error,
                            ProxyError::UpstreamTimeout | ProxyError::UpstreamTransport(_)
                        )
                    {
                        let status = error.status_code().as_u16();
                        cooldowns.record_status(
                            &upstream.name,
                            model,
                            status,
                            None,
                            Instant::now(),
                        );
                    }
                    return Err(error);
                }
            };

            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                if is_model_route {
                    let retry_after = response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(|value| value.to_str().ok());
                    let cooldown = cooldowns.record_status(
                        &upstream.name,
                        model,
                        status.as_u16(),
                        retry_after,
                        Instant::now(),
                    );
                    debug!(
                        upstream = %upstream.name,
                        status = status.as_u16(),
                        cooldown_secs = cooldown.as_secs(),
                        has_more,
                        "upstream returned an error status"
                    );
                    if has_more && should_failover_status(status.as_u16()) {
                        last_status = Some(status.as_u16());
                        continue;
                    }
                } else {
                    debug!(
                        upstream = %upstream.name,
                        status = status.as_u16(),
                        path = %req.path,
                        "non-model upstream returned an error status; skipping cooldown and failover"
                    );
                }
            } else if status.is_success() && is_model_route {
                cooldowns.record_success(&upstream.name, model);
            }

            let headers = filter_response_headers(response.headers());
            let quota_headers = extract_quota_headers(response.headers());
            let (body, stream_usage) = self
                .answer(
                    upstream,
                    response,
                    secrets,
                    &outbound,
                    model,
                    permit,
                    deadline,
                    abort.clone(),
                )
                .await?;
            return Ok(ProxyResponse {
                status,
                headers,
                quota_headers,
                upstream_name: upstream.name.clone(),
                provider: upstream.provider,
                model: checked.model.clone(),
                body,
                stream_usage,
            });
        }
        Err(ProxyError::NoMatchingUpstream {
            route: req.path.clone(),
        })
    }

    /// Selects the enabled upstreams of one provider, so that a request never goes to another vendor
    /// without the consent of the caller.
    fn select_upstreams(&self, req: &ProxyRequest) -> Result<Vec<&UpstreamConfig>, ProxyError> {
        let no_match = || ProxyError::NoMatchingUpstream {
            route: req.path.clone(),
        };
        let enabled = || self.config.upstreams.iter().filter(|u| u.enabled);

        if let Some(name) = req.headers.get(HEADER_GATEWAY_UPSTREAM) {
            if !self.config.allow_upstream_pinning {
                return Err(ProxyError::UpstreamPinningDisabled);
            }
            let name = name.to_str().map_err(|_| no_match())?.trim();
            check_retired_identifier(name, "providers")?;
            let upstream = enabled().find(|u| u.name == name).ok_or_else(no_match)?;
            return Ok(vec![upstream]);
        }

        let direct = || enabled().filter(|u| u.track == Track::DirectHttp);
        let is_target = |upstream: &&UpstreamConfig| {
            matches!(
                upstream.credential_kind,
                CredentialKind::ApiKey | CredentialKind::Local
            ) && req
                .source_dialect
                .is_some_and(|source| target_dialect(upstream.provider, source).is_some())
        };
        let native = req
            .preferred_providers
            .iter()
            .copied()
            .find(|provider| direct().any(|u| u.provider == *provider));
        if let Some(provider) = native {
            return Ok(direct().filter(|u| u.provider == provider).collect());
        }
        if req.translate_opt_in {
            if let Some(first) = direct().find(is_target) {
                return Ok(direct()
                    .filter(|u| u.provider == first.provider)
                    .filter(is_target)
                    .collect());
            }
        }

        match enabled().find(|u| req.preferred_providers.contains(&u.provider)) {
            Some(oauth) => Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
                provider: oauth.provider.as_str().to_string(),
                message: format!(
                    "upstream \"{}\" uses oauth_official_sdk_cli and cannot serve direct HTTP routes",
                    oauth.name
                ),
            })),
            None => Err(no_match()),
        }
    }

    /// Sends the request to one upstream, and waits for the head of the response.
    async fn send(
        &self,
        upstream: &UpstreamConfig,
        req: &ProxyRequest,
        outbound: &Outbound,
    ) -> Result<(reqwest::Response, Secrets), ProxyError> {
        if outbound.translation.is_some() {
            check_translation_allowed(upstream, req.translate_opt_in)?;
        }
        let is_local = self.is_local(upstream);
        let url = upstream_url(
            upstream,
            &outbound.path,
            outbound.query.as_deref(),
            is_local,
        )?;
        let mut headers = build_upstream_headers(&req.headers, upstream)?;
        let sign_in = match self.cloud_auth.get(&upstream.name) {
            Some(hook) => {
                hook.authorize(upstream, &req.method, &url, &mut headers, &outbound.body)
                    .await?
            }
            None => Vec::new(),
        };
        let client = if is_local {
            &self.local_client
        } else {
            &self.remote_client
        };
        let response = client
            .request(req.method.clone(), url)
            .headers(headers)
            .body(outbound.body.clone())
            .send()
            .await
            .map_err(|error| transport_error(&upstream.name, error))?;
        Ok((response, Secrets::new(upstream, &sign_in)))
    }

    /// Turns the body of an upstream response into the body for the caller.
    #[allow(clippy::too_many_arguments)]
    async fn answer(
        &self,
        upstream: &UpstreamConfig,
        mut response: reqwest::Response,
        secrets: Secrets,
        outbound: &Outbound,
        model: Option<&str>,
        permit: Arc<ProxyPermit>,
        deadline: tokio::time::Instant,
        abort: Option<CancellationToken>,
    ) -> Result<(ProxyResponseBody, Option<watch::Receiver<TokenUsage>>), ProxyError> {
        if !response.status().is_success() {
            let mut body = Vec::new();
            let read = read_capped(&mut response, &mut body, MAX_ERROR_BODY_BYTES);
            let is_complete = matches!(timeout_at(deadline, read).await, Ok(Ok(true)));
            let clean = run_blocking(&permit, move |_| {
                secrets.redact_error_body(body, is_complete, MAX_ERROR_BODY_BYTES)
            });
            return Ok((ProxyResponseBody::Buffered(clean.await), None));
        }

        let kind = BodyKind::new(response.headers(), &outbound.path);
        let Some(translation) = outbound.translation else {
            let mut stream_usage = None;
            let filter = match kind {
                BodyKind::JsonDocument => {
                    return self
                        .answer_document(upstream, response, secrets, permit, deadline, abort)
                        .await;
                }
                BodyKind::Events => {
                    let (usage_tx, usage_rx) = watch::channel(TokenUsage::default());
                    stream_usage = Some(usage_rx);
                    let report = StreamReport {
                        metrics: Arc::clone(&self.sse_metrics),
                        registry: self.registry.clone(),
                        provider: upstream.provider.as_str(),
                        usage_tx: Some(usage_tx),
                    };
                    Filter::Events(Box::new(SseInspector::with_secrets(secrets)), report)
                }
                BodyKind::JsonStream => {
                    let (usage_tx, usage_rx) = watch::channel(TokenUsage::default());
                    stream_usage = Some(usage_rx);
                    Filter::Json(Box::new(JsonInspector::new(secrets)), Some(usage_tx))
                }
                BodyKind::Other => Filter::Plain(Box::new(secrets.filter())),
            };
            return Ok((
                ProxyResponseBody::Streaming(relay(
                    upstream.name.clone(),
                    response,
                    filter,
                    permit,
                    deadline,
                    abort,
                )),
                stream_usage,
            ));
        };

        let unusable = |reason: String| Err(ProxyError::UpstreamResponse(reason));
        if kind == BodyKind::Events {
            return unusable("an event stream cannot be translated".to_string());
        }
        let max_bytes = self.config.limits.max_body_bytes;
        let mut body = Vec::new();
        let is_complete = timeout_at(deadline, read_capped(&mut response, &mut body, max_bytes))
            .await
            .map_err(|_| ProxyError::UpstreamTimeout)?
            .map_err(|error| transport_error(&upstream.name, error))?;
        if !is_complete {
            return unusable(format!("the body has more than {max_bytes} bytes"));
        }
        let model = model.map(str::to_string);
        let (answer, usage) = run_blocking(&permit, move |_| {
            translate_response_body(body, translation, model.as_deref(), &secrets, max_bytes)
        })
        .await?;
        let usage_rx = usage.map(|u| {
            let (_tx, rx) = watch::channel(u);
            rx
        });
        Ok((
            ProxyResponseBody::Streaming(send_all(answer, permit, deadline)),
            usage_rx,
        ))
    }

    /// Holds a JSON document until it is clear whether it is an error. The start of a larger document
    /// goes through the inspector, and the rest follows while it arrives.
    async fn answer_document(
        &self,
        upstream: &UpstreamConfig,
        mut response: reqwest::Response,
        secrets: Secrets,
        permit: Arc<ProxyPermit>,
        deadline: tokio::time::Instant,
        abort: Option<CancellationToken>,
    ) -> Result<(ProxyResponseBody, Option<watch::Receiver<TokenUsage>>), ProxyError> {
        let mut body = Vec::new();
        let read = read_capped(&mut response, &mut body, MAX_HELD_BYTES);
        let read = timeout_at(deadline, read)
            .await
            .map_err(|_| ProxyError::UpstreamTimeout)?;
        if matches!(read, Ok(true)) {
            let clean = run_blocking(&permit, move |_| {
                let is_error =
                    serde_json::from_slice(&body).is_ok_and(|json| is_error_payload(&json));
                if is_error {
                    let text = String::from_utf8_lossy(&body);
                    secrets.redact_error_text(&text).into_bytes()
                } else {
                    secrets.filter().clean(&body)
                }
            });
            return Ok((ProxyResponseBody::Buffered(clean.await.into()), None));
        }
        let (prefix, inspector) = run_blocking(&permit, move |_| {
            let mut inspector = JsonInspector::new(secrets);
            (inspector.push(&body), inspector)
        })
        .await;
        let (usage_tx, usage_rx) = watch::channel(inspector.usage().clone());
        Ok((
            ProxyResponseBody::Streaming(match read {
                Ok(_) => relay_with_prefix(
                    upstream.name.clone(),
                    response,
                    prefix.into(),
                    Filter::Json(Box::new(inspector), Some(usage_tx)),
                    permit,
                    deadline,
                    abort,
                ),
                Err(error) => send_prefix_and_fail(
                    prefix.into(),
                    transport_error(&upstream.name, error),
                    permit,
                    deadline,
                ),
            }),
            Some(usage_rx),
        ))
    }
}

/// Applies the policy to a request.
fn check_request(permit: &ProxyPermit, req: &ProxyRequest) -> Result<Checked, ProxyError> {
    check_retired_identifier(&req.path, "models/paths")?;
    let path_model = match req.path.strip_prefix(GEMINI_MODELS_PATH) {
        Some(tail) => Some(validate_gemini_model_path(tail)?.0),
        None => None,
    };
    check_caller_auth_headers(&req.headers, "direct_http")?;
    let query = match &req.query {
        Some(query) => sanitize_query_string(&req.path, query)?,
        None => None,
    };

    let body = inspect_request_body_json(&req.body)?;
    let models: Vec<&str> = path_model
        .into_iter()
        .chain(body.model.as_deref())
        .chain(body.models.iter().map(String::as_str))
        .chain(body.tool_models.iter().map(String::as_str))
        .collect();
    for model in &models {
        check_retired_identifier(model, "models")?;
    }
    permit.check_models(models.iter().copied())?;
    let model = path_model.or(body.model.as_deref()).map(str::to_string);
    Ok(Checked { model, query })
}

/// Translates the request when the candidates use another dialect than the caller.
async fn prepare_outbound(
    permit: &Arc<ProxyPermit>,
    req: &ProxyRequest,
    checked: &Checked,
    candidates: &[&UpstreamConfig],
    max_body_bytes: usize,
) -> Result<Outbound, ProxyError> {
    let translation = req
        .source_dialect
        .zip(candidates.first())
        .and_then(|(caller, first)| {
            let upstream = target_dialect(first.provider, caller)?;
            (upstream != caller).then_some(Translation { caller, upstream })
        });
    let Some(translation) = translation else {
        return Ok(Outbound {
            path: req.path.clone(),
            query: checked.query.clone(),
            body: req.body.clone(),
            translation: None,
        });
    };

    for candidate in candidates {
        check_translation_allowed(candidate, req.translate_opt_in)?;
    }
    let failed = |reason: String| ProxyError::TranslationFailed(reason);
    if let Some(tail) = req.path.strip_prefix(GEMINI_MODELS_PATH) {
        // The other actions stream, or count tokens for free. They must not become a paid request.
        let (_, action) = validate_gemini_model_path(tail)?;
        if action != GEMINI_GENERATE {
            return Err(failed(format!("the action \"{action}\" is not supported")));
        }
    }
    if !matches!(checked.query.as_deref(), None | Some("alt=json")) {
        return Err(failed("query parameters are not supported".to_string()));
    }
    let (body, model) = (req.body.clone(), checked.model.clone());
    let body = run_blocking(permit, move |_| {
        translate_request_body(&body, translation, model.as_deref(), max_body_bytes)
    })
    .await?;
    Ok(Outbound {
        path: target_path(translation.upstream, checked.model.as_deref())?,
        query: None,
        body,
        translation: Some(translation),
    })
}

/// Translates a request body, and limits the memory that this takes.
fn translate_request_body(
    body: &[u8],
    translation: Translation,
    model: Option<&str>,
    max_body_bytes: usize,
) -> Result<Bytes, ProxyError> {
    let failed = |reason: String| ProxyError::TranslationFailed(reason);
    if json_size_bound(body) > MAX_TRANSLATED_JSON_VALUES {
        return Err(failed(format!(
            "the body has more than {MAX_TRANSLATED_JSON_VALUES} keys and values"
        )));
    }
    let json = serde_json::from_slice(body)
        .map_err(|e| failed(format!("invalid JSON request body: {e}")))?;
    let translated =
        translate_request(translation.caller, translation.upstream, &json, model)?.to_string();
    if translated.len() > max_body_bytes {
        return Err(failed(format!(
            "the translated body has more than {max_body_bytes} bytes"
        )));
    }
    Ok(translated.into())
}

/// Translates the body of an answer, and removes the credentials of the upstream from it.
fn translate_response_body(
    body: Vec<u8>,
    translation: Translation,
    model: Option<&str>,
    secrets: &Secrets,
    max_body_bytes: usize,
) -> Result<(Bytes, Option<TokenUsage>), ProxyError> {
    let unusable = |reason: &str| ProxyError::UpstreamResponse(reason.to_string());
    if json_size_bound(&body) > MAX_TRANSLATED_JSON_VALUES {
        return Err(unusable("the body has too many values"));
    }
    let json = serde_json::from_slice(&body).map_err(|_| unusable("the body is not valid JSON"))?;
    drop(body);
    let usage = crate::payload::extract_usage(&json);
    let translated = translate_response_with_redactor(
        translation.upstream,
        translation.caller,
        &json,
        model,
        |text| secrets.redact_error_text(text),
    )
    .map_err(|error| match error {
        ProxyError::UpstreamResponse(reason) | ProxyError::TranslationFailed(reason) => {
            ProxyError::UpstreamResponse(secrets.redact_error_text(&reason))
        }
        other => other,
    })?;
    let serialized = translated.to_string();
    if serialized.len() > max_body_bytes {
        return Err(ProxyError::UpstreamResponse(format!(
            "the translated body has more than {max_body_bytes} bytes"
        )));
    }
    let clean = secrets.filter().clean(serialized.as_bytes());
    if clean.len() > max_body_bytes {
        return Err(ProxyError::UpstreamResponse(format!(
            "the translated body has more than {max_body_bytes} bytes"
        )));
    }
    Ok((clean.into(), usage))
}

#[cfg(test)]
mod tests {
    use gateway_core::LimitsConfig;

    use super::*;

    #[tokio::test]
    async fn blocking_work_keeps_its_slot_after_the_client_goes_away() {
        let admission = Admission::new(&LimitsConfig {
            max_concurrent_requests: 1,
            queue_timeout_secs: 0,
            ..LimitsConfig::default()
        });
        let permit = Arc::new(admission.admit(Caller::default()).await.unwrap());
        let (finish, wait) = std::sync::mpsc::channel::<()>();
        let work = run_blocking(&permit, move |_| wait.recv());
        let answer = tokio::time::timeout(Duration::from_millis(20), work).await;
        assert!(answer.is_err());
        drop(permit);
        assert!(admission.admit(Caller::default()).await.is_none());

        finish.send(()).unwrap();
        let next = async {
            while admission.admit(Caller::default()).await.is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let answer = tokio::time::timeout(Duration::from_secs(10), next).await;
        assert!(answer.is_ok());
    }

    #[tokio::test]
    async fn check_request_enforces_allowed_and_retired_models_on_hosted_tools() {
        let admission = Admission::new(&LimitsConfig::default());
        let allowed = ["claude-sonnet-4-6".to_string(), "gpt-5.2".to_string()];
        let permit = admission
            .admit(Caller {
                app: "app",
                model_policy_mode: gateway_core::ModelPolicyMode::Allowlist,
                allowed_models: &allowed,
            })
            .await
            .unwrap();
        let make_req = |path: &str, body: &str| ProxyRequest {
            method: Method::POST,
            path: path.to_string(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::from(body.to_string()),
            source_dialect: None,
            preferred_providers: Vec::new(),
            translate_opt_in: false,
        };

        // /v1/messages hosted advisor tool with disallowed model
        let err = check_request(
            &permit,
            &make_req(
                "/v1/messages",
                r#"{"model":"claude-sonnet-4-6","tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-opus-4-6"}]}"#,
            ),
        )
        .err()
        .expect("expected disallowed model error");
        assert!(matches!(err, ProxyError::ModelNotAllowed { .. }), "{err}");

        // /v1/messages hosted advisor tool with retired model
        let err = check_request(
            &permit,
            &make_req(
                "/v1/messages",
                r#"{"model":"claude-sonnet-4-6","tools":[{"type":"advisor_20260301","name":"advisor","model":"kimi-k2"}]}"#,
            ),
        )
        .err()
        .expect("expected retired model error");
        assert!(matches!(err, ProxyError::Guard(_)), "{err}");

        // /v1/responses hosted image tool with disallowed model
        let err = check_request(
            &permit,
            &make_req(
                "/v1/responses",
                r#"{"model":"gpt-5.2","tools":[{"type":"image_generation","model":"gpt-image-1"}]}"#,
            ),
        )
        .err()
        .expect("expected disallowed model error");
        assert!(matches!(err, ProxyError::ModelNotAllowed { .. }), "{err}");

        // /v1/responses hosted image tool with retired model
        let err = check_request(
            &permit,
            &make_req(
                "/v1/responses",
                r#"{"model":"gpt-5.2","tools":[{"type":"image_generation","model":"kimi-k2"}]}"#,
            ),
        )
        .err()
        .expect("expected retired model error");
        assert!(matches!(err, ProxyError::Guard(_)), "{err}");
    }

    #[test]
    fn translate_response_body_enforces_max_body_bytes() {
        let body = serde_json::json!({
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "hello world" },
                "finish_reason": "stop"
            }]
        })
        .to_string()
        .into_bytes();
        let translation = Translation {
            caller: ApiDialect::AnthropicMessages,
            upstream: ApiDialect::OpenAiChat,
        };
        let err = translate_response_body(body, translation, Some("m"), &Secrets::default(), 32)
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_GATEWAY);
        assert!(err.to_string().contains("32 bytes"), "{err}");
    }

    #[tokio::test]
    async fn count_tokens_connect_failure_does_not_cool_down_upstream() {
        use std::collections::BTreeMap;

        use gateway_core::{CredentialKind, Track};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Bind and immediately drop so the primary address refuses connections deterministically.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let secondary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let secondary_addr = secondary_listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = secondary_listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"totalTokens\":42}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            }
        });

        let config = Arc::new(GatewayConfig {
            upstreams: vec![
                UpstreamConfig {
                    name: "gemini-primary".to_string(),
                    provider: ProviderKind::Gemini,
                    track: Track::DirectHttp,
                    credential_kind: CredentialKind::ApiKey,
                    auth_mode: None,
                    api_key: Some("fake-paid-gemini-key-1".to_string()),
                    base_url: Some(format!("http://{primary_addr}")),
                    headers: BTreeMap::new(),
                    enabled: true,
                },
                UpstreamConfig {
                    name: "gemini-secondary".to_string(),
                    provider: ProviderKind::Gemini,
                    track: Track::DirectHttp,
                    credential_kind: CredentialKind::ApiKey,
                    auth_mode: None,
                    api_key: Some("fake-paid-gemini-key-2".to_string()),
                    base_url: Some(format!("http://{secondary_addr}")),
                    headers: BTreeMap::new(),
                    enabled: true,
                },
            ],
            allow_local_upstreams_for_tests: true,
            ..GatewayConfig::default()
        });
        let proxy = DirectHttpProxy::new(Arc::clone(&config), None).unwrap();
        let allowed = ["gemini-2.5-flash".to_string()];
        // Send 3 failures to match DEFAULT_5XX_FAILURE_THRESHOLD so removing the is_model_route
        // guard would definitely cool down gemini-primary.
        for _ in 0..3 {
            let req = ProxyRequest {
                method: Method::POST,
                path: "/v1beta/models/gemini-2.5-flash:countTokens".to_string(),
                query: None,
                headers: HeaderMap::new(),
                body: Bytes::from_static(br#"{"contents":[]}"#),
                source_dialect: Some(ApiDialect::GeminiGenerateContent),
                preferred_providers: vec![ProviderKind::Gemini],
                translate_opt_in: false,
            };
            let permit = proxy
                .admit(Caller {
                    app: "app-ct",
                    model_policy_mode: gateway_core::ModelPolicyMode::Allowlist,
                    allowed_models: &allowed,
                })
                .await
                .expect("admit caller");
            let resp = proxy
                .forward_admitted(permit, req)
                .await
                .expect("countTokens should fail over to secondary");
            assert_eq!(resp.status, StatusCode::OK);
            assert_eq!(resp.upstream_name, "gemini-secondary");
        }

        // Primary must NOT be cooled down for a subsequent generateContent call.
        assert!(
            proxy.cooldowns.is_empty(),
            "countTokens connect failures must not record any cooldowns"
        );
        let candidates: Vec<&UpstreamConfig> = config.upstreams.iter().collect();
        let healthy = proxy.cooldowns.for_app("app-ct").select(
            &candidates,
            Some("gemini-2.5-flash"),
            Instant::now(),
        );
        assert_eq!(healthy[0].name, "gemini-primary");
        assert_eq!(healthy[1].name, "gemini-secondary");
        let _ = server_task.await;
    }
}
