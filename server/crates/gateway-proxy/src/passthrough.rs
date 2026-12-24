use std::collections::BTreeMap;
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
use http::header::{CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde_json::Value;
use tracing::{debug, warn};
use url::Url;

use crate::cloud_auth::{sign_bedrock_request, CloudAuthHook};
use crate::error::ProxyError;
use crate::failover::{should_failover_status, CooldownTracker};
use crate::sse::{SseInspectingStream, SseStreamMetrics};
use crate::ssrf::validate_upstream_url;
use crate::translate::{
    check_translation_allowed, translate_request, translate_response, ApiDialect,
};

pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";

pub const HEADER_GATEWAY_UPSTREAM: &str = "x-gateway-upstream";
pub const HEADER_GATEWAY_TRANSLATE: &str = "x-gateway-translate";

/// Strict outbound header allowlist. All caller auth headers and hop-by-hop headers are stripped.
pub const HEADER_ALLOWLIST: &[&str] = &[
    "content-type",
    "accept",
    "accept-encoding",
    "user-agent",
    "anthropic-version",
    "anthropic-beta",
    "openai-beta",
    "openai-organization",
    "openai-project",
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

fn target_path_for_dialect(dialect: ApiDialect, source_path: &str, model: Option<&str>) -> String {
    match dialect {
        ApiDialect::OpenAiChat => "/v1/chat/completions".to_string(),
        ApiDialect::AnthropicMessages => "/v1/messages".to_string(),
        ApiDialect::GeminiGenerateContent => {
            if source_path.starts_with("/v1beta/models/") {
                source_path.to_string()
            } else {
                let m = model.unwrap_or("gemini-2.0-flash");
                format!("/v1beta/models/{m}:generateContent")
            }
        }
    }
}

/// Builds a validated upstream URL from `base_url`, request path, and sanitized query string.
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

    let trimmed_base = base.trim_end_matches('/');
    let trimmed_path = if path.starts_with('/') {
        path
    } else {
        return Err(ProxyError::InvalidUrl(
            "request path must start with '/'".into(),
        ));
    };

    if trimmed_path.contains("..") {
        return Err(ProxyError::InvalidUrl(
            "path traversal is not allowed".into(),
        ));
    }

    let mut full = format!("{trimmed_base}{trimmed_path}");

    if let Some(raw_q) = query {
        let filtered: Vec<&str> = raw_q
            .split('&')
            .filter(|pair| {
                if pair.is_empty() {
                    return false;
                }
                let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
                !SENSITIVE_QUERY_PARAMS.contains(&key.as_str())
            })
            .collect();
        if !filtered.is_empty() {
            full.push('?');
            full.push_str(&filtered.join("&"));
        }
    }

    let allow_http_local = matches!(
        upstream.provider,
        ProviderKind::LocalLlm | ProviderKind::Basalt
    );
    validate_upstream_url(&full, allow_http_local)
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

    // Apply static non-auth headers configured on the upstream.
    for (k, v) in &upstream.headers {
        let lower = k.trim().to_ascii_lowercase();
        if lower == "host" || lower == "content-length" || lower == "transfer-encoding" {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            out.insert(name, val);
            if CALLER_AUTH_HEADER_NAMES.contains(&lower.as_str()) {
                secrets.push(v.clone());
            }
        }
    }

    // Inject gateway-held API key according to upstream provider conventions.
    if let Some(ref api_key) = upstream.api_key {
        if !api_key.trim().is_empty() {
            secrets.push(api_key.clone());
            match upstream.provider {
                ProviderKind::Anthropic => {
                    if let Ok(val) = HeaderValue::from_str(api_key) {
                        out.insert(HeaderName::from_static("x-api-key"), val);
                    }
                    if !out.contains_key("anthropic-version") {
                        out.insert(
                            HeaderName::from_static("anthropic-version"),
                            HeaderValue::from_static(DEFAULT_ANTHROPIC_VERSION),
                        );
                    }
                }
                ProviderKind::Gemini => {
                    if let Ok(val) = HeaderValue::from_str(api_key) {
                        out.insert(HeaderName::from_static("x-goog-api-key"), val);
                    }
                }
                ProviderKind::Bedrock
                | ProviderKind::VertexAi
                | ProviderKind::CloudflareAiGateway => {
                    // Handled by CloudAuthHook when configured; otherwise fallback Bearer if present.
                    if let Ok(val) = HeaderValue::from_str(&format!("Bearer {api_key}")) {
                        out.insert(http::header::AUTHORIZATION, val);
                    }
                }
                _ => {
                    if let Ok(val) = HeaderValue::from_str(&format!("Bearer {api_key}")) {
                        out.insert(http::header::AUTHORIZATION, val);
                    }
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

/// Core Track A direct HTTP proxy engine with defense-in-depth guards, SSRF checks,
/// pre-stream failover/cooldowns, zero-delay SSE error inspection, cloud auth hooks,
/// and opt-in cross-dialect translation.
#[derive(Clone)]
pub struct DirectHttpProxy {
    client: reqwest::Client,
    config: Arc<GatewayConfig>,
    cooldowns: CooldownTracker,
    sse_metrics: Arc<SseStreamMetrics>,
    registry: Option<Arc<MetricsRegistry>>,
    cloud_auth: Arc<BTreeMap<String, CloudAuthHook>>,
}

impl DirectHttpProxy {
    pub fn new(
        config: Arc<GatewayConfig>,
        registry: Option<Arc<MetricsRegistry>>,
    ) -> Result<Self, ProxyError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .build()
            .map_err(|e| {
                ProxyError::UpstreamTransport(format!("failed to build HTTP client: {e}"))
            })?;

        Ok(Self {
            client,
            config,
            cooldowns: CooldownTracker::default(),
            sse_metrics: Arc::new(SseStreamMetrics::new()),
            registry,
            cloud_auth: Arc::new(BTreeMap::new()),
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
    /// If `x-gateway-upstream` header is specified, targets that upstream explicitly
    /// (and rejects it if it is Track B / OAuth / retired).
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
            if is_retired_provider(requested_name) {
                return Err(ProxyError::Guard(GuardError::RetiredProvider {
                    provider: requested_name.to_string(),
                    message: "Kimi and Moonshot providers are retired and rejected by policy."
                        .to_string(),
                }));
            }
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

        // First collect Track A upstreams matching preferred providers in order.
        let mut matches = Vec::new();
        for &provider in &req.preferred_providers {
            for u in &self.config.upstreams {
                if u.enabled && u.track == Track::DirectHttp && u.provider == provider {
                    matches.push(u);
                }
            }
        }

        // If opt-in translation is requested and no native provider matched, allow any
        // enabled Track A ApiKey/Local upstream as a fallback target.
        if matches.is_empty() && req.translate_opt_in {
            for u in &self.config.upstreams {
                if u.enabled
                    && u.track == Track::DirectHttp
                    && matches!(
                        u.credential_kind,
                        CredentialKind::ApiKey | CredentialKind::Local
                    )
                {
                    matches.push(u);
                }
            }
        }

        if matches.is_empty() {
            // If a Track B upstream matched the provider, reject clearly via guard.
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
        let model_hint = req.model_hint.as_deref();

        // Reject retired model identifiers from both model_hint and JSON request body
        // before selecting any upstream (defense in depth).
        if let Some(model) = model_hint {
            if is_retired_provider(model) {
                return Err(ProxyError::Guard(GuardError::RetiredProvider {
                    provider: model.to_string(),
                    message: "Kimi and Moonshot models are retired and rejected by policy."
                        .to_string(),
                }));
            }
        }
        if is_retired_provider(&req.path) {
            return Err(ProxyError::Guard(GuardError::RetiredProvider {
                provider: "direct_http".to_string(),
                message: "Kimi and Moonshot models/paths are retired and rejected by policy."
                    .to_string(),
            }));
        }
        if let Ok(parsed) = serde_json::from_slice::<Value>(&req.body) {
            if let Some(body_model) = parsed.get("model").and_then(Value::as_str) {
                if is_retired_provider(body_model) {
                    return Err(ProxyError::Guard(GuardError::RetiredProvider {
                        provider: body_model.to_string(),
                        message: "Kimi and Moonshot models are retired and rejected by policy."
                            .to_string(),
                    }));
                }
            }
        }

        // Hard-block caller-supplied OAuth / aisg_ tokens on direct HTTP routes.
        check_caller_auth_headers(&req.headers, "direct_http")?;

        // Check query string for retired provider hints.
        if let Some(ref q) = req.query {
            if is_retired_provider(q)
                && (q.to_ascii_lowercase().contains("kimi")
                    || q.to_ascii_lowercase().contains("moonshot"))
            {
                return Err(ProxyError::Guard(GuardError::RetiredProvider {
                    provider: "direct_http".to_string(),
                    message: "Kimi and Moonshot are retired and rejected by policy.".to_string(),
                }));
            }
        }

        let all_candidates = self.select_upstreams(&req)?;

        // Defense in depth: re-check guard on every candidate upstream BEFORE cooldown selection.
        for candidate in &all_candidates {
            assert_upstream_track_a(candidate, model_hint)?;
        }

        let now = Instant::now();
        let healthy = self.cooldowns.select_candidates(&all_candidates, now);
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
                let converted = translate_request(src, dst, &parsed, model_hint)?;
                let encoded = serde_json::to_vec(&converted).map_err(|e| {
                    ProxyError::TranslationFailed(format!(
                        "failed to encode translated request: {e}"
                    ))
                })?;
                let path = target_path_for_dialect(dst, &req.path, model_hint);
                (path, Bytes::from(encoded), true)
            } else {
                (req.path.clone(), req.body.clone(), false)
            };

            let url = build_upstream_url(upstream, &outbound_path, req.query.as_deref())?;
            let (mut headers, mut secrets) = build_upstream_headers(&req.headers, upstream)?;

            // Apply AI-scoped cloud auth hook if configured for this upstream.
            if let Some(hook) = self.cloud_auth.get(&upstream.name) {
                match hook {
                    CloudAuthHook::Bedrock(creds) => {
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
                            if let (Ok(name), Ok(val)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(&v),
                            ) {
                                headers.insert(name, val);
                            }
                        }
                    }
                    CloudAuthHook::VertexAi(provider) => {
                        let token = provider.access_token().await?;
                        secrets.push(token.clone());
                        if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
                            headers.insert(http::header::AUTHORIZATION, val);
                        }
                    }
                    CloudAuthHook::CloudflareAiGateway(cf_auth) => {
                        let (cf_headers, cf_secrets) = cf_auth.build_headers()?;
                        secrets.extend(cf_secrets);
                        for (k, v) in cf_headers {
                            if let (Ok(name), Ok(val)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(&v),
                            ) {
                                headers.insert(name, val);
                            }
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
                    let msg = redact_secrets(&err.to_string(), &secret_refs);
                    warn!(upstream = %upstream.name, error = %msg, "upstream transport failure");
                    self.cooldowns
                        .record_failure(&upstream.name, 502, None, Instant::now());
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
                let cooldown = self.cooldowns.record_failure(
                    &upstream.name,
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
                let raw_err = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES).await;
                let redacted = redact_body_bytes(&raw_err, &secret_refs);
                last_error_body = Some((status, resp_headers, redacted, upstream.name.clone()));
                break;
            }

            if !status.is_success() {
                let raw_err = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES).await;
                let redacted = redact_body_bytes(&raw_err, &secret_refs);
                return Ok(ProxyResponse {
                    status,
                    headers: resp_headers,
                    body: ProxyResponseBody::Buffered(redacted),
                    upstream_name: upstream.name.clone(),
                    translated,
                });
            }

            self.cooldowns.record_success(&upstream.name);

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
                            ProxyError::UpstreamTransport(redact_secrets(&e.to_string(), &[]))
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

            let body_bytes = resp.bytes().await.map_err(|e| {
                ProxyError::UpstreamTransport(redact_secrets(&e.to_string(), &secret_refs))
            })?;

            if translated {
                let src = req.source_dialect.expect("source dialect present");
                let dst = target_dialect.expect("target dialect present");
                let parsed: Value = serde_json::from_slice(&body_bytes).map_err(|e| {
                    ProxyError::TranslationFailed(format!("invalid JSON upstream response: {e}"))
                })?;
                let converted = translate_response(dst, src, &parsed, model_hint)?;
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

            return Ok(ProxyResponse {
                status,
                headers: resp_headers,
                body: ProxyResponseBody::Buffered(body_bytes),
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

async fn read_bounded_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Bytes {
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = remaining.min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            break;
        }
    }
    Bytes::from(out)
}

fn redact_body_bytes(raw: &Bytes, extra_secrets: &[&str]) -> Bytes {
    let text = String::from_utf8_lossy(raw);
    let redacted = redact_secrets(&text, extra_secrets);
    Bytes::from(redacted)
}
