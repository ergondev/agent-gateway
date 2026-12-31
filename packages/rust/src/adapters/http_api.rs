use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};

use crate::contract::{
    system_clock, AuthMode, BoxFuture, Clock, FinishReason, GatewayAdapter, InferenceRequest,
    MessageRole, PartialUsageMetrics, ProviderId, ResponseFormat, TimingMetrics, ToolCall,
    UsageMetrics,
};
use crate::errors::{
    classify_http_status, normalize_error_message, redact_secrets, ErrorContext,
    GatewayClientError, GatewayErrorCode,
};
use crate::events::{EventFactory, EventStream};
use crate::messages::{
    content_to_plain_text, normalize_messages, safe_parse_json, validate_inference_request,
};
use crate::oauth_guard::{assert_direct_http_allowed, OAuthGuardInput};
use crate::sse::{
    SseParseOptions, SseParser, DEFAULT_MAX_SSE_EVENT_BYTES, DEFAULT_MAX_SSE_LINE_BYTES,
};
use crate::usage::{compute_cost_usd_micros, merge_usage, ModelPricing};

pub const DEFAULT_MAX_ERROR_BODY_BYTES: usize = 8_192;
pub const DEFAULT_MAX_TOOL_ARGS_BYTES: usize = 4_194_304;

const BLOCKED_METADATA_DOMAINS: &[&str] = &[
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.google.internal",
    "metadata.goog",
];

const BLOCKED_METADATA_DNS_ERR_PREFIX: &str = "Blocked metadata IP resolved for host";

const HTTP_SUPPORTED_PROVIDERS: &[ProviderId] = &[
    ProviderId::Openai,
    ProviderId::Anthropic,
    ProviderId::Gemini,
    ProviderId::Xai,
    ProviderId::Zai,
    ProviderId::Opencode,
    ProviderId::Subq,
    ProviderId::BedrockMantle,
    ProviderId::Local,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpProtocolDialect {
    Openai,
    Anthropic,
    Gemini,
}

#[derive(Clone, Default)]
pub struct HttpProviderEndpointConfig {
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub dialect: Option<HttpProtocolDialect>,
    pub headers: BTreeMap<String, String>,
    pub credential_type: Option<String>,
    pub anthropic_version: Option<String>,
    /// Explicitly mark this endpoint as an agent-gateway instance so `x-gateway-*` attribution headers are sent.
    pub is_gateway: Option<bool>,
}

impl fmt::Debug for HttpProviderEndpointConfig {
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
        f.debug_struct("HttpProviderEndpointConfig")
            .field("base_url", &redacted_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("dialect", &self.dialect)
            .field("headers", &redacted_headers)
            .field("credential_type", &self.credential_type)
            .field("anthropic_version", &self.anthropic_version)
            .field("is_gateway", &self.is_gateway)
            .finish()
    }
}

#[derive(Clone)]
pub struct HttpRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("HttpRequest")
            .field("url", &redact_secrets(&self.url, &[]))
            .field("headers", &redacted_headers)
            .field("body", &self.body)
            .finish()
    }
}

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, String>> + Send>>;

pub struct HttpResponse {
    pub status: u16,
    pub status_text: String,
    pub body: ByteStream,
}

pub trait HttpTransport: Send + Sync {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, String>>;
}

/// Default production HTTP transport using `reqwest` with redirects disabled (`Policy::none()`).
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    pub fn new() -> Result<Self, GatewayClientError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                GatewayClientError::new(
                    GatewayErrorCode::ProviderUnavailable,
                    format!("Failed to initialize HTTP client: {err}"),
                )
            })?;
        Ok(Self { client })
    }
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client with redirect::Policy::none()");
        Self { client }
    }
}

impl HttpTransport for ReqwestTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, String>> {
        Box::pin(async move {
            let parsed_url = Url::parse(&request.url).map_err(|_| "Invalid HTTP request URL".to_string())?;
            if let Some(host) = parsed_url.host() {
                if is_blocked_metadata_host(&host) {
                    return Err(format!("{BLOCKED_METADATA_DNS_ERR_PREFIX}: metadata host blocked"));
                }
                if let Host::Domain(domain) = host {
                    let port = parsed_url.port_or_known_default().unwrap_or(443);
                    let addrs = tokio::net::lookup_host((domain, port))
                        .await
                        .map_err(|e| format!("Failed to resolve host: {e}"))?;
                    for addr in addrs {
                        if is_blocked_metadata_ip(addr.ip()) {
                            return Err(format!(
                                "{BLOCKED_METADATA_DNS_ERR_PREFIX}: resolved to blocked metadata IP"
                            ));
                        }
                    }
                }
            } else {
                return Err("HTTP request URL is missing a host".to_string());
            }

            let mut req = self.client.post(&request.url).body(request.body);
            for (k, v) in &request.headers {
                req = req.header(k.as_str(), v.as_str());
            }
            let resp = req
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            let status = resp.status();
            let status_code = status.as_u16();
            let status_text = status.canonical_reason().unwrap_or("").to_string();
            let stream = resp
                .bytes_stream()
                .map(|chunk| chunk.map_err(|e| e.without_url().to_string()));
            Ok(HttpResponse {
                status: status_code,
                status_text,
                body: Box::pin(stream),
            })
        })
    }
}

#[derive(Clone)]
pub struct HttpApiAdapterOptions {
    pub providers: BTreeMap<ProviderId, HttpProviderEndpointConfig>,
    pub default_base_url: Option<String>,
    pub default_api_key: Option<String>,
    pub default_dialect: Option<HttpProtocolDialect>,
    pub default_headers: BTreeMap<String, String>,
    /// Explicitly mark `default_base_url` as an agent-gateway instance so `x-gateway-*` attribution headers are sent.
    pub default_is_gateway: bool,
    pub pricing: BTreeMap<String, ModelPricing>,
    /// DANGEROUS OVERRIDE: Allows direct HTTP requests with OAuth tokens or authMode "oauth".
    /// Default: false (hard P0 OAuth guard active).
    pub unsafe_allow_oauth_direct_http: bool,
    /// Allow per-request `adapter_options.baseUrl` overrides (default: false).
    pub allow_per_request_base_url: bool,
    pub max_line_bytes: usize,
    pub max_event_bytes: usize,
    pub max_error_body_bytes: usize,
    pub max_tool_args_bytes: usize,
    pub transport: Option<Arc<dyn HttpTransport>>,
    pub clock: Clock,
}

impl Default for HttpApiAdapterOptions {
    fn default() -> Self {
        Self {
            providers: BTreeMap::new(),
            default_base_url: None,
            default_api_key: None,
            default_dialect: None,
            default_headers: BTreeMap::new(),
            default_is_gateway: false,
            pricing: BTreeMap::new(),
            unsafe_allow_oauth_direct_http: false,
            allow_per_request_base_url: false,
            max_line_bytes: DEFAULT_MAX_SSE_LINE_BYTES,
            max_event_bytes: DEFAULT_MAX_SSE_EVENT_BYTES,
            max_error_body_bytes: DEFAULT_MAX_ERROR_BODY_BYTES,
            max_tool_args_bytes: DEFAULT_MAX_TOOL_ARGS_BYTES,
            transport: None,
            clock: system_clock(),
        }
    }
}

fn default_endpoint(provider: ProviderId) -> Option<(&'static str, HttpProtocolDialect)> {
    match provider {
        ProviderId::Openai => Some(("https://api.openai.com/v1", HttpProtocolDialect::Openai)),
        ProviderId::Anthropic => {
            Some(("https://api.anthropic.com", HttpProtocolDialect::Anthropic))
        }
        ProviderId::Gemini => Some((
            "https://generativelanguage.googleapis.com/v1beta",
            HttpProtocolDialect::Gemini,
        )),
        ProviderId::Xai => Some(("https://api.x.ai/v1", HttpProtocolDialect::Openai)),
        ProviderId::Zai => Some(("https://api.z.ai/api/paas/v4", HttpProtocolDialect::Openai)),
        ProviderId::Opencode => Some(("https://opencode.ai/zen/v1", HttpProtocolDialect::Openai)),
        ProviderId::Subq => Some(("https://api.subq.ai/v1", HttpProtocolDialect::Openai)),
        ProviderId::BedrockMantle => Some((
            "https://bedrock-mantle.us-east-1.amazonaws.com/v1",
            HttpProtocolDialect::Openai,
        )),
        ProviderId::Local => Some(("http://127.0.0.1:11434/v1", HttpProtocolDialect::Openai)),
        _ => None,
    }
}

pub(crate) fn is_blocked_metadata_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 169.254.0.0/16 (IMDS 169.254.169.254, ECS 169.254.170.2 / 169.254.170.23, link-local)
    ip.is_link_local()
        // Alibaba Cloud metadata
        || octets == [100, 100, 100, 200]
        // Oracle Cloud metadata
        || octets == [192, 0, 0, 192]
}

pub(crate) fn is_blocked_metadata_ipv6(ip: Ipv6Addr) -> bool {
    // Unmap IPv4-mapped IPv6 (::ffff:a.b.c.d)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_metadata_ipv4(v4);
    }
    // Unmap deprecated IPv4-compatible IPv6 (::a.b.c.d), excluding :: and ::1
    if !ip.is_loopback() && !ip.is_unspecified() {
        if let Some(v4) = ip.to_ipv4() {
            if is_blocked_metadata_ipv4(v4) {
                return true;
            }
        }
    }
    // fe80::/10 link-local IPv6
    let segments = ip.segments();
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // AWS EC2 IPv6 IMDS fd00:ec2::254
    ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
}

pub(crate) fn is_blocked_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_metadata_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_metadata_ipv6(v6),
    }
}

fn is_blocked_metadata_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(v4) => is_blocked_metadata_ipv4(*v4),
        Host::Ipv6(v6) => is_blocked_metadata_ipv6(*v6),
        Host::Domain(domain) => {
            let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(ip) = normalized.parse::<IpAddr>() {
                return is_blocked_metadata_ip(ip);
            }
            BLOCKED_METADATA_DOMAINS.contains(&normalized.as_str())
                || normalized.ends_with(".metadata.google.internal")
                || normalized.ends_with(".metadata.goog")
        }
    }
}

fn parse_and_validate_base_url(
    raw_url: &str,
    provider: ProviderId,
    model: &str,
) -> Result<Url, GatewayClientError> {
    let parsed = Url::parse(raw_url).map_err(|_| {
        GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!("Invalid HTTP baseUrl for provider \"{provider}\""),
        )
        .with_provider(provider.as_str())
        .with_model(model)
    })?;

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!(
                "Unsupported HTTP baseUrl scheme \"{}\" for provider \"{provider}\"",
                parsed.scheme()
            ),
        )
        .with_provider(provider.as_str())
        .with_model(model));
    }

    if parsed.fragment().is_some() {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!("HTTP baseUrl for provider \"{provider}\" must not contain a URL fragment"),
        )
        .with_provider(provider.as_str())
        .with_model(model));
    }

    let Some(host) = parsed.host() else {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!("HTTP baseUrl for provider \"{provider}\" is missing a host"),
        )
        .with_provider(provider.as_str())
        .with_model(model));
    };

    if is_blocked_metadata_host(&host) {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!("Blocked metadata host in baseUrl for provider \"{provider}\""),
        )
        .with_provider(provider.as_str())
        .with_model(model));
    }

    Ok(parsed)
}

fn map_openai_finish_reason(reason: &str) -> FinishReason {
    match reason {
        "stop" => FinishReason::Stop,
        "length" => FinishReason::Length,
        "tool_calls" | "function_call" => FinishReason::ToolCalls,
        "content_filter" => FinishReason::ContentFilter,
        _ => FinishReason::Unknown,
    }
}

fn map_anthropic_stop_reason(reason: &str) -> FinishReason {
    match reason {
        "end_turn" | "stop_sequence" => FinishReason::Stop,
        "max_tokens" => FinishReason::Length,
        "tool_use" => FinishReason::ToolCalls,
        "refusal" => FinishReason::ContentFilter,
        _ => FinishReason::Unknown,
    }
}

fn map_gemini_finish_reason(reason: &str) -> FinishReason {
    match reason {
        "STOP" => FinishReason::Stop,
        "MAX_TOKENS" => FinishReason::Length,
        "SAFETY" | "RECITATION" | "PROHIBITED_CONTENT" => FinishReason::ContentFilter,
        _ => FinishReason::Unknown,
    }
}

fn percent_encode_model_segment(model: &str) -> String {
    let mut out = String::with_capacity(model.len());
    for b in model.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn extract_opt_str(
    opts: Option<&BTreeMap<String, Value>>,
    key: &str,
    provider: ProviderId,
    model: &str,
    err_code: GatewayErrorCode,
) -> Result<Option<String>, GatewayClientError> {
    let Some(val) = opts.and_then(|m| m.get(key)) else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(GatewayClientError::new(
            err_code,
            format!("adapterOptions.{key} must be a string"),
        )
        .with_provider(provider.as_str())
        .with_model(model)),
    }
}

fn push_secret_and_bare_token(secrets: &mut Vec<String>, raw: &str) {
    if raw.is_empty() {
        return;
    }
    secrets.push(raw.to_string());
    let trimmed = raw.trim();
    for scheme in ["bearer", "basic", "token"] {
        let slen = scheme.len();
        if let Some(prefix) = trimmed.get(..slen) {
            if prefix.eq_ignore_ascii_case(scheme) {
                if let Some(rest) = trimmed.get(slen..) {
                    if rest.starts_with(char::is_whitespace) || rest.starts_with(':') {
                        let bare = rest
                            .trim_start_matches(|c: char| c.is_whitespace() || c == ':')
                            .trim();
                        if !bare.is_empty() {
                            secrets.push(bare.to_string());
                        }
                    }
                }
            }
        }
    }
}

struct ResolvedEndpoint {
    base_url: String,
    dialect: HttpProtocolDialect,
    api_key: Option<String>,
    headers: BTreeMap<String, String>,
    credential_types: Vec<Option<String>>,
    anthropic_version: String,
    override_auth_modes: Vec<Option<String>>,
    is_gateway: bool,
}

const MAX_ATTRIBUTION_HEADER_BYTES: usize = 128;

fn is_allowed_attribution_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
}

fn validate_attribution_header_value(
    header_name: &str,
    raw_value: &str,
    provider: ProviderId,
    model: &str,
) -> Result<Option<String>, GatewayClientError> {
    if raw_value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b.is_ascii_control())
    {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!(
                "Invalid attribution header \"{header_name}\": contains forbidden control or newline character"
            ),
        )
        .with_provider(provider.as_str())
        .with_model(model));
    }
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_ATTRIBUTION_HEADER_BYTES {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!(
                "Invalid attribution header \"{header_name}\": exceeds max length of {MAX_ATTRIBUTION_HEADER_BYTES} bytes"
            ),
        )
        .with_provider(provider.as_str())
        .with_model(model));
    }
    if !trimmed.bytes().all(is_allowed_attribution_byte) {
        return Err(GatewayClientError::new(
            GatewayErrorCode::InvalidRequest,
            format!(
                "Invalid attribution header \"{header_name}\": may only contain printable ASCII slug characters [A-Za-z0-9._:/-]"
            ),
        )
        .with_provider(provider.as_str())
        .with_model(model));
    }
    Ok(Some(trimmed.to_string()))
}

/// Direct HTTP adapter for paid API keys and local/self-hosted endpoints ONLY.
/// Enforces the hard P0 OAuth guard rejecting OAuth credentials or authMode "oauth".
pub struct HttpApiAdapter {
    options: HttpApiAdapterOptions,
    transport: Arc<dyn HttpTransport>,
}

impl HttpApiAdapter {
    pub fn new(options: HttpApiAdapterOptions) -> Self {
        let transport = options
            .transport
            .clone()
            .unwrap_or_else(|| Arc::new(ReqwestTransport::default()));
        Self { options, transport }
    }

    fn resolve_endpoint(
        &self,
        request: &InferenceRequest,
    ) -> Result<ResolvedEndpoint, GatewayClientError> {
        let provider_cfg = self.options.providers.get(&request.provider);
        let defaults = default_endpoint(request.provider);
        let adapter_opts = request.adapter_options.as_ref();

        let configured_base_url = provider_cfg
            .and_then(|c| c.base_url.as_deref())
            .or(self.options.default_base_url.as_deref())
            .or(defaults.map(|(u, _)| u));

        let req_base_url_camel = extract_opt_str(
            adapter_opts,
            "baseUrl",
            request.provider,
            &request.model,
            GatewayErrorCode::InvalidRequest,
        )?;
        let req_base_url_snake = extract_opt_str(
            adapter_opts,
            "base_url",
            request.provider,
            &request.model,
            GatewayErrorCode::InvalidRequest,
        )?;
        if let (Some(a), Some(b)) = (&req_base_url_camel, &req_base_url_snake) {
            if a != b {
                return Err(GatewayClientError::new(
                    GatewayErrorCode::InvalidRequest,
                    "Conflicting adapterOptions.baseUrl and adapterOptions.base_url values",
                )
                .with_provider(request.provider.as_str())
                .with_model(&request.model));
            }
        }
        let requested_base_url = req_base_url_camel.or(req_base_url_snake);

        if requested_base_url.is_some() && !self.options.allow_per_request_base_url {
            return Err(GatewayClientError::new(
                GatewayErrorCode::InvalidRequest,
                "Per-request adapterOptions.baseUrl overrides are disabled. Configure providers.<id>.baseUrl or set allow_per_request_base_url = true.",
            )
            .with_provider(request.provider.as_str())
            .with_model(&request.model));
        }

        let base_url = requested_base_url
            .as_deref()
            .or(configured_base_url)
            .ok_or_else(|| {
                GatewayClientError::new(
                    GatewayErrorCode::InvalidRequest,
                    format!("No HTTP baseUrl configured for provider \"{}\"", request.provider),
                )
                .with_provider(request.provider.as_str())
                .with_model(&request.model)
            })?;

        let parsed_target = parse_and_validate_base_url(base_url, request.provider, &request.model)?;

        let dialect = provider_cfg
            .and_then(|c| c.dialect)
            .or(self.options.default_dialect)
            .or(defaults.map(|(_, d)| d))
            .unwrap_or(HttpProtocolDialect::Openai);

        let req_api_key_camel = extract_opt_str(
            adapter_opts,
            "apiKey",
            request.provider,
            &request.model,
            GatewayErrorCode::InvalidRequest,
        )?;
        let req_api_key_snake = extract_opt_str(
            adapter_opts,
            "api_key",
            request.provider,
            &request.model,
            GatewayErrorCode::InvalidRequest,
        )?;
        if let (Some(a), Some(b)) = (&req_api_key_camel, &req_api_key_snake) {
            if a != b {
                return Err(GatewayClientError::new(
                    GatewayErrorCode::InvalidRequest,
                    "Conflicting adapterOptions.apiKey and adapterOptions.api_key values",
                )
                .with_provider(request.provider.as_str())
                .with_model(&request.model));
            }
        }
        let requested_api_key = req_api_key_camel.or(req_api_key_snake);

        let mut configured_api_key = provider_cfg
            .and_then(|c| c.api_key.clone())
            .or_else(|| self.options.default_api_key.clone());

        // When a per-request baseUrl override targets a different origin (or no configured baseUrl
        // exists), drop ALL configured headers and configured/default API keys even if the request
        // supplies its own apiKey.
        let is_cross_origin_override = if requested_base_url.is_some() {
            match configured_base_url.and_then(|cfg_url| Url::parse(cfg_url).ok()) {
                Some(parsed_cfg) => parsed_cfg.origin() != parsed_target.origin(),
                None => true,
            }
        } else {
            false
        };

        if is_cross_origin_override {
            configured_api_key = None;
        }

        let api_key = requested_api_key.or(configured_api_key);

        let mut headers = if is_cross_origin_override {
            BTreeMap::new()
        } else {
            let mut h = self.options.default_headers.clone();
            if let Some(cfg) = provider_cfg {
                for (k, v) in &cfg.headers {
                    h.insert(k.clone(), v.clone());
                }
            }
            h
        };
        if let Some(req_headers) = adapter_opts
            .and_then(|m| m.get("headers"))
            .and_then(Value::as_object)
        {
            for (k, v) in req_headers {
                if let Some(s) = v.as_str() {
                    headers.insert(k.clone(), s.to_string());
                }
            }
        }

        let req_cred_type_camel = extract_opt_str(
            adapter_opts,
            "credentialType",
            request.provider,
            &request.model,
            GatewayErrorCode::OauthDirectHttpForbidden,
        )?;
        let req_cred_type_snake = extract_opt_str(
            adapter_opts,
            "credential_type",
            request.provider,
            &request.model,
            GatewayErrorCode::OauthDirectHttpForbidden,
        )?;

        let req_auth_mode_camel = extract_opt_str(
            adapter_opts,
            "authMode",
            request.provider,
            &request.model,
            GatewayErrorCode::OauthDirectHttpForbidden,
        )?;
        let req_auth_mode_snake = extract_opt_str(
            adapter_opts,
            "auth_mode",
            request.provider,
            &request.model,
            GatewayErrorCode::OauthDirectHttpForbidden,
        )?;

        let default_origin_matches_target = !is_cross_origin_override
            && self
                .options
                .default_base_url
                .as_deref()
                .and_then(|u| Url::parse(u).ok())
                .is_some_and(|u| u.origin() == parsed_target.origin());
        let is_gateway = if is_cross_origin_override {
            false
        } else if let Some(flag) = provider_cfg.and_then(|c| c.is_gateway) {
            flag
        } else if default_origin_matches_target {
            self.options.default_is_gateway
        } else {
            false
        };

        Ok(ResolvedEndpoint {
            base_url: parsed_target.as_str().trim_end_matches('/').to_string(),
            dialect,
            api_key,
            headers,
            credential_types: vec![
                provider_cfg.and_then(|c| c.credential_type.clone()),
                req_cred_type_camel,
                req_cred_type_snake,
            ],
            anthropic_version: provider_cfg
                .and_then(|c| c.anthropic_version.clone())
                .unwrap_or_else(|| "2023-06-01".to_string()),
            override_auth_modes: vec![req_auth_mode_camel, req_auth_mode_snake],
            is_gateway,
        })
    }

    fn build_request(&self, request: &InferenceRequest, endpoint: &ResolvedEndpoint) -> HttpRequest {
        let normalized = normalize_messages(request);
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        headers.insert("accept".to_string(), "text/event-stream".to_string());
        for (k, v) in &endpoint.headers {
            headers.insert(k.clone(), v.clone());
        }

        let has_header_ci = |map: &BTreeMap<String, String>, target: &str| {
            map.keys().any(|k| k.eq_ignore_ascii_case(target))
        };

        if endpoint.is_gateway {
            if let Some(meta) = &request.metadata {
                for (header_name, raw_value) in [
                    ("x-gateway-project", meta.project.as_deref()),
                    ("x-gateway-issue", meta.issue.as_deref()),
                    ("x-gateway-agent", meta.agent.as_deref()),
                    ("x-gateway-session", meta.session_id.as_deref()),
                ] {
                    if let Some(raw) = raw_value {
                        let trimmed = raw.trim();
                        if !trimmed.is_empty()
                            && trimmed.len() <= MAX_ATTRIBUTION_HEADER_BYTES
                            && trimmed.bytes().all(is_allowed_attribution_byte)
                            && !has_header_ci(&headers, header_name)
                        {
                            headers.insert(header_name.to_string(), trimmed.to_string());
                        }
                    }
                }
            }
        }

        match endpoint.dialect {
            HttpProtocolDialect::Anthropic => {
                if let Some(key) = &endpoint.api_key {
                    if !has_header_ci(&headers, "x-api-key") {
                        headers.insert("x-api-key".to_string(), key.clone());
                    }
                }
                if !has_header_ci(&headers, "anthropic-version") {
                    headers.insert(
                        "anthropic-version".to_string(),
                        endpoint.anthropic_version.clone(),
                    );
                }

                let msgs: Vec<Value> = normalized
                    .messages
                    .iter()
                    .map(|m| {
                        json!({
                            "role": if m.role == MessageRole::Assistant { "assistant" } else { "user" },
                            "content": content_to_plain_text(&m.content),
                        })
                    })
                    .collect();

                let mut payload = serde_json::Map::new();
                payload.insert("model".into(), json!(request.model));
                payload.insert("stream".into(), json!(true));
                payload.insert("max_tokens".into(), json!(request.max_tokens.unwrap_or(4096)));
                payload.insert("messages".into(), Value::Array(msgs));
                if let Some(sys) = normalized.system {
                    payload.insert("system".into(), json!(sys));
                }
                if let Some(temp) = request.temperature {
                    payload.insert("temperature".into(), json!(temp));
                }
                if let Some(tools) = &request.tools {
                    if !tools.is_empty() {
                        let mapped: Vec<Value> = tools
                            .iter()
                            .map(|t| {
                                json!({
                                    "name": t.name,
                                    "description": t.description,
                                    "input_schema": t.input_schema,
                                })
                            })
                            .collect();
                        payload.insert("tools".into(), Value::Array(mapped));
                    }
                }
                if let Some(effort) = request.reasoning_effort {
                    if effort != crate::contract::ReasoningEffort::None {
                        payload.insert(
                            "thinking".into(),
                            json!({ "type": "enabled", "budget_tokens": 2048 }),
                        );
                    }
                }

                let url = if endpoint.base_url.ends_with("/v1/messages") {
                    endpoint.base_url.clone()
                } else {
                    format!("{}/v1/messages", endpoint.base_url)
                };
                HttpRequest {
                    url,
                    headers,
                    body: Value::Object(payload).to_string(),
                }
            }
            HttpProtocolDialect::Gemini => {
                if let Some(key) = &endpoint.api_key {
                    if !has_header_ci(&headers, "x-goog-api-key") {
                        headers.insert("x-goog-api-key".to_string(), key.clone());
                    }
                }

                let contents: Vec<Value> = normalized
                    .messages
                    .iter()
                    .map(|m| {
                        json!({
                            "role": if m.role == MessageRole::Assistant { "model" } else { "user" },
                            "parts": [{ "text": content_to_plain_text(&m.content) }],
                        })
                    })
                    .collect();

                let mut payload = serde_json::Map::new();
                payload.insert("contents".into(), Value::Array(contents));
                if let Some(sys) = normalized.system {
                    payload.insert(
                        "systemInstruction".into(),
                        json!({ "parts": [{ "text": sys }] }),
                    );
                }

                let mut gen_cfg = serde_json::Map::new();
                if let Some(temp) = request.temperature {
                    gen_cfg.insert("temperature".into(), json!(temp));
                }
                if let Some(max_tokens) = request.max_tokens {
                    gen_cfg.insert("maxOutputTokens".into(), json!(max_tokens));
                }
                if let Some(rf) = &request.response_format {
                    match rf {
                        ResponseFormat::Text => {}
                        ResponseFormat::JsonObject => {
                            gen_cfg.insert("responseMimeType".into(), json!("application/json"));
                        }
                        ResponseFormat::JsonSchema { json_schema } => {
                            gen_cfg.insert("responseMimeType".into(), json!("application/json"));
                            gen_cfg.insert("responseSchema".into(), json_schema.schema.clone());
                        }
                    }
                }
                if !gen_cfg.is_empty() {
                    payload.insert("generationConfig".into(), Value::Object(gen_cfg));
                }
                if let Some(tools) = &request.tools {
                    if !tools.is_empty() {
                        let decls: Vec<Value> = tools
                            .iter()
                            .map(|t| {
                                json!({
                                    "name": t.name,
                                    "description": t.description,
                                    "parameters": t.input_schema,
                                })
                            })
                            .collect();
                        payload.insert("tools".into(), json!([{ "functionDeclarations": decls }]));
                    }
                }

                let encoded_model = percent_encode_model_segment(&request.model);
                let url = format!(
                    "{}/models/{}:streamGenerateContent?alt=sse",
                    endpoint.base_url, encoded_model
                );
                HttpRequest {
                    url,
                    headers,
                    body: Value::Object(payload).to_string(),
                }
            }
            HttpProtocolDialect::Openai => {
                if let Some(key) = &endpoint.api_key {
                    if !has_header_ci(&headers, "authorization") {
                        headers.insert("authorization".to_string(), format!("Bearer {key}"));
                    }
                }

                let mut msgs: Vec<Value> = Vec::new();
                if let Some(sys) = normalized.system {
                    msgs.push(json!({ "role": "system", "content": sys }));
                }
                for m in &normalized.messages {
                    let mut obj = serde_json::Map::new();
                    obj.insert("role".into(), json!(m.role.as_str()));
                    obj.insert("content".into(), json!(content_to_plain_text(&m.content)));
                    if let Some(name) = &m.name {
                        obj.insert("name".into(), json!(name));
                    }
                    if let Some(tc_id) = &m.tool_call_id {
                        obj.insert("tool_call_id".into(), json!(tc_id));
                    }
                    msgs.push(Value::Object(obj));
                }

                let mut payload = serde_json::Map::new();
                payload.insert("model".into(), json!(request.model));
                payload.insert("stream".into(), json!(true));
                payload.insert("stream_options".into(), json!({ "include_usage": true }));
                payload.insert("messages".into(), Value::Array(msgs));
                if let Some(temp) = request.temperature {
                    payload.insert("temperature".into(), json!(temp));
                }
                if let Some(max_tokens) = request.max_tokens {
                    payload.insert("max_tokens".into(), json!(max_tokens));
                }
                if let Some(effort) = request.reasoning_effort {
                    if effort != crate::contract::ReasoningEffort::None {
                        payload.insert("reasoning_effort".into(), json!(effort.as_str()));
                    }
                }
                if let Some(tools) = &request.tools {
                    if !tools.is_empty() {
                        let mapped: Vec<Value> = tools
                            .iter()
                            .map(|t| {
                                let mut fn_obj = serde_json::Map::new();
                                fn_obj.insert("name".into(), json!(t.name));
                                fn_obj.insert("description".into(), json!(t.description));
                                fn_obj.insert("parameters".into(), t.input_schema.clone());
                                if let Some(strict) = t.strict {
                                    fn_obj.insert("strict".into(), json!(strict));
                                }
                                json!({ "type": "function", "function": Value::Object(fn_obj) })
                            })
                            .collect();
                        payload.insert("tools".into(), Value::Array(mapped));
                    }
                }
                if let Some(rf) = &request.response_format {
                    match rf {
                        ResponseFormat::Text => {}
                        ResponseFormat::JsonObject => {
                            payload.insert("response_format".into(), json!({ "type": "json_object" }));
                        }
                        ResponseFormat::JsonSchema { json_schema } => {
                            payload.insert(
                                "response_format".into(),
                                json!({
                                    "type": "json_schema",
                                    "json_schema": {
                                        "name": json_schema.name,
                                        "description": json_schema.description,
                                        "schema": json_schema.schema,
                                        "strict": json_schema.strict.unwrap_or(true),
                                    }
                                }),
                            );
                        }
                    }
                }

                let url = if endpoint.base_url.ends_with("/chat/completions") {
                    endpoint.base_url.clone()
                } else {
                    format!("{}/chat/completions", endpoint.base_url)
                };
                HttpRequest {
                    url,
                    headers,
                    body: Value::Object(payload).to_string(),
                }
            }
        }
    }
}

impl Default for HttpApiAdapter {
    fn default() -> Self {
        Self::new(HttpApiAdapterOptions::default())
    }
}

async fn read_bounded_error_body(mut body: ByteStream, max_bytes: usize) -> String {
    let mut collected = Vec::new();
    while collected.len() < max_bytes {
        match body.next().await {
            Some(Ok(chunk)) => {
                let remaining = max_bytes - collected.len();
                let take = chunk.len().min(remaining);
                collected.extend_from_slice(&chunk[..take]);
                if chunk.len() > remaining {
                    break;
                }
            }
            Some(Err(_)) | None => break,
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

struct PendingTool {
    id: String,
    name: String,
    arguments_json: String,
}

impl GatewayAdapter for HttpApiAdapter {
    fn name(&self) -> &str {
        "http-api"
    }

    fn supported_providers(&self) -> &[ProviderId] {
        HTTP_SUPPORTED_PROVIDERS
    }

    fn supported_auth_modes(&self) -> &[AuthMode] {
        &[AuthMode::ApiKey, AuthMode::Local]
    }

    fn stream(&self, request: InferenceRequest) -> Result<EventStream, GatewayClientError> {
        validate_inference_request(&request)?;
        if !HTTP_SUPPORTED_PROVIDERS.contains(&request.provider) {
            return Err(GatewayClientError::new(
                GatewayErrorCode::ProviderUnavailable,
                format!(
                    "HTTP adapter does not support provider \"{}\"",
                    request.provider
                ),
            )
            .with_provider(request.provider.as_str())
            .with_model(&request.model));
        }
        let endpoint = self.resolve_endpoint(&request)?;

        // Hard P0 OAuth guard: runs synchronously BEFORE any network I/O.
        let mut auth_modes = Vec::with_capacity(1 + endpoint.override_auth_modes.len());
        auth_modes.push(request.auth_mode.map(|m| m.as_str().to_string()));
        auth_modes.extend(endpoint.override_auth_modes.clone());

        assert_direct_http_allowed(&OAuthGuardInput {
            provider: request.provider.as_str().to_string(),
            model: Some(request.model.clone()),
            auth_mode: None,
            auth_modes,
            credential_type: None,
            credential_types: endpoint.credential_types.clone(),
            api_key: endpoint.api_key.clone(),
            base_url: Some(endpoint.base_url.clone()),
            headers: endpoint.headers.clone(),
            unsafe_allow_oauth_direct_http: self.options.unsafe_allow_oauth_direct_http,
        })?;

        // Reject CR/LF in API key and headers
        if let Some(api_key) = &endpoint.api_key {
            if api_key.contains('\r') || api_key.contains('\n') {
                return Err(GatewayClientError::new(
                    GatewayErrorCode::InvalidRequest,
                    format!(
                        "Invalid API key for provider \"{}\": header values must not contain CR or LF characters",
                        request.provider
                    ),
                )
                .with_provider(request.provider.as_str())
                .with_model(&request.model));
            }
        }
        for (header_name, header_value) in &endpoint.headers {
            if header_name.contains('\r')
                || header_name.contains('\n')
                || header_value.contains('\r')
                || header_value.contains('\n')
            {
                let safe_name = header_name.replace(['\r', '\n'], "");
                return Err(GatewayClientError::new(
                    GatewayErrorCode::InvalidRequest,
                    format!(
                        "Invalid HTTP header \"{safe_name}\": must not contain CR or LF characters"
                    ),
                )
                .with_provider(request.provider.as_str())
                .with_model(&request.model));
            }
        }

        if endpoint.is_gateway {
            if let Some(meta) = &request.metadata {
                for (header_name, raw_value) in [
                    ("x-gateway-project", meta.project.as_deref()),
                    ("x-gateway-issue", meta.issue.as_deref()),
                    ("x-gateway-agent", meta.agent.as_deref()),
                    ("x-gateway-session", meta.session_id.as_deref()),
                ] {
                    if let Some(raw) = raw_value {
                        let _ = validate_attribution_header_value(
                            header_name,
                            raw,
                            request.provider,
                            &request.model,
                        )?;
                    }
                }
            }
        }

        let built_request = self.build_request(&request, &endpoint);
        let effective_auth_mode = request.auth_mode.unwrap_or_else(|| {
            if request.provider == ProviderId::Local {
                AuthMode::Local
            } else {
                AuthMode::ApiKey
            }
        });

        let mut secrets_owned: Vec<String> = Vec::new();
        if let Some(k) = &endpoint.api_key {
            push_secret_and_bare_token(&mut secrets_owned, k);
        }
        for v in endpoint.headers.values() {
            push_secret_and_bare_token(&mut secrets_owned, v);
        }

        let transport = self.transport.clone();
        let clock = self.options.clock.clone();
        let max_line_bytes = self.options.max_line_bytes;
        let max_event_bytes = self.options.max_event_bytes;
        let max_error_body_bytes = self.options.max_error_body_bytes;
        let max_tool_args_bytes = self.options.max_tool_args_bytes;
        let pricing = self.options.pricing.get(&request.model).copied();
        let dialect = endpoint.dialect;

        let (tx, rx) = mpsc::channel(64);
        let internal_cancel = CancellationToken::new();
        let cancel_for_stream = internal_cancel.clone();

        tokio::spawn(async move {
            let events = EventFactory::new(request.provider, &request.model, clock);
            let user_cancel = request.cancel.clone().unwrap_or_default();
            let secret_refs: Vec<&str> = secrets_owned.iter().map(String::as_str).collect();

            if user_cancel.is_cancelled() || internal_cancel.is_cancelled() {
                let err = GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                    .with_provider(request.provider.as_str())
                    .with_model(&request.model);
                let _ = tx.send(Ok(events.error(err))).await;
                return;
            }

            let request_id = request.metadata.as_ref().and_then(|m| m.request_id.clone());
            if tx
                .send(Ok(events.start(Some(effective_auth_mode), request_id)))
                .await
                .is_err()
            {
                return;
            }

            let deadline = request
                .timeout_ms
                .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));

            let response = tokio::select! {
                biased;
                _ = user_cancel.cancelled() => {
                    let err = GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                        .with_provider(request.provider.as_str())
                        .with_model(&request.model);
                    let _ = tx.send(Ok(events.error(err))).await;
                    return;
                }
                _ = internal_cancel.cancelled() => {
                    return;
                }
                _ = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let err = GatewayClientError::new(
                        GatewayErrorCode::Timeout,
                        format!("Request timed out after {}ms", request.timeout_ms.unwrap_or(0)),
                    )
                    .with_provider(request.provider.as_str())
                    .with_model(&request.model);
                    let _ = tx.send(Ok(events.error(err))).await;
                    return;
                }
                res = transport.send(built_request) => res,
            };

            let mut resp = match response {
                Ok(r) => r,
                Err(err_msg) => {
                    let fallback = if err_msg.starts_with(BLOCKED_METADATA_DNS_ERR_PREFIX) {
                        GatewayErrorCode::InvalidRequest
                    } else {
                        GatewayErrorCode::UpstreamError
                    };
                    let ctx = ErrorContext {
                        provider: Some(request.provider.as_str()),
                        model: Some(&request.model),
                        fallback_code: Some(fallback),
                        secrets: &secret_refs,
                    };
                    let _ = tx
                        .send(Ok(events.error(normalize_error_message(None, &err_msg, &ctx))))
                        .await;
                    return;
                }
            };

            if (300..400).contains(&resp.status) {
                let err = GatewayClientError::new(
                    GatewayErrorCode::UpstreamError,
                    format!(
                        "HTTP {} redirect from {} rejected to prevent credential forwarding",
                        resp.status, request.provider
                    ),
                )
                .with_provider(request.provider.as_str())
                .with_model(&request.model)
                .with_status_code(resp.status)
                .with_retryable(false);
                let _ = tx.send(Ok(events.error(err))).await;
                return;
            }

            if !(200..300).contains(&resp.status) {
                let raw_body = tokio::select! {
                    biased;
                    _ = user_cancel.cancelled() => {
                        let err = GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                            .with_provider(request.provider.as_str())
                            .with_model(&request.model);
                        let _ = tx.send(Ok(events.error(err))).await;
                        return;
                    }
                    _ = internal_cancel.cancelled() => {
                        return;
                    }
                    _ = async {
                        match deadline {
                            Some(d) => tokio::time::sleep_until(d).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let err = GatewayClientError::new(
                            GatewayErrorCode::Timeout,
                            format!("Request timed out after {}ms", request.timeout_ms.unwrap_or(0)),
                        )
                        .with_provider(request.provider.as_str())
                        .with_model(&request.model);
                        let _ = tx.send(Ok(events.error(err))).await;
                        return;
                    }
                    body = read_bounded_error_body(resp.body, max_error_body_bytes) => body,
                };
                // Redact BEFORE truncating so secrets straddling the 500-char boundary never leak.
                let redacted_full = redact_secrets(&raw_body, &secret_refs);
                let redacted: String = redacted_full.chars().take(500).collect();
                let detail = if redacted.is_empty() {
                    resp.status_text
                } else {
                    redacted
                };
                let code = classify_http_status(resp.status);
                let err = GatewayClientError::new(
                    code,
                    format!("HTTP {} from {}: {}", resp.status, request.provider, detail),
                )
                .with_provider(request.provider.as_str())
                .with_model(&request.model)
                .with_status_code(resp.status);
                let _ = tx.send(Ok(events.error(err))).await;
                return;
            }

            let mut parser = SseParser::new(SseParseOptions {
                max_line_bytes,
                max_event_bytes,
            });
            let mut ttft_ms: Option<u64> = None;
            let mut usage = UsageMetrics::default();
            let mut finish_reason = FinishReason::Stop;
            let mut pending_tools: BTreeMap<u64, PendingTool> = BTreeMap::new();
            let mut total_tool_args_bytes: usize = 0;

            loop {
                let next_chunk = tokio::select! {
                    biased;
                    _ = user_cancel.cancelled() => {
                        let err = GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                            .with_provider(request.provider.as_str())
                            .with_model(&request.model);
                        let _ = tx.send(Ok(events.error(err))).await;
                        return;
                    }
                    _ = internal_cancel.cancelled() => {
                        return;
                    }
                    _ = async {
                        match deadline {
                            Some(d) => tokio::time::sleep_until(d).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let err = GatewayClientError::new(
                            GatewayErrorCode::Timeout,
                            format!("Request timed out after {}ms", request.timeout_ms.unwrap_or(0)),
                        )
                        .with_provider(request.provider.as_str())
                        .with_model(&request.model);
                        let _ = tx.send(Ok(events.error(err))).await;
                        return;
                    }
                    chunk = resp.body.next() => chunk,
                };

                let is_eof = next_chunk.is_none();
                let messages = match next_chunk {
                    Some(Ok(bytes)) => match parser.push_chunk(&bytes) {
                        Ok(msgs) => msgs,
                        Err(mut err) => {
                            err.provider = Some(request.provider.as_str().to_string());
                            err.model = Some(request.model.clone());
                            let _ = tx.send(Ok(events.error(err))).await;
                            return;
                        }
                    },
                    Some(Err(err_msg)) => {
                        let ctx = ErrorContext {
                            provider: Some(request.provider.as_str()),
                            model: Some(&request.model),
                            fallback_code: Some(GatewayErrorCode::UpstreamError),
                            secrets: &secret_refs,
                        };
                        let _ = tx
                            .send(Ok(events.error(normalize_error_message(None, &err_msg, &ctx))))
                            .await;
                        return;
                    }
                    None => match parser.finish() {
                        Ok(Some(msg)) => vec![msg],
                        Ok(None) => break,
                        Err(mut err) => {
                            err.provider = Some(request.provider.as_str().to_string());
                            err.model = Some(request.model.clone());
                            let _ = tx.send(Ok(events.error(err))).await;
                            return;
                        }
                    },
                };

                for sse in messages {
                    let data = sse.data.trim();
                    if data.is_empty() || data == "[DONE]" {
                        continue;
                    }
                    let Ok(Value::Object(parsed)) = serde_json::from_str::<Value>(data) else {
                        continue;
                    };

                    match dialect {
                        HttpProtocolDialect::Anthropic => {
                            let event_type = sse
                                .event
                                .as_deref()
                                .or_else(|| parsed.get("type").and_then(Value::as_str))
                                .unwrap_or("");
                            let index = parsed.get("index").and_then(Value::as_u64).unwrap_or(0);

                            match event_type {
                                "message_start" => {
                                    if let Some(u) = parsed
                                        .get("message")
                                        .and_then(|m| m.get("usage"))
                                        .and_then(Value::as_object)
                                    {
                                        let patch = PartialUsageMetrics {
                                            input_tokens: u.get("input_tokens").and_then(Value::as_u64),
                                            cache_read_tokens: u
                                                .get("cache_read_input_tokens")
                                                .and_then(Value::as_u64),
                                            cache_write_tokens: u
                                                .get("cache_creation_input_tokens")
                                                .and_then(Value::as_u64),
                                            ..Default::default()
                                        };
                                        if !patch.is_empty() {
                                            usage = merge_usage(usage, patch);
                                            if tx.send(Ok(events.usage(patch))).await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                                "content_block_start" => {
                                    if let Some(block) =
                                        parsed.get("content_block").and_then(Value::as_object)
                                    {
                                        if block.get("type").and_then(Value::as_str)
                                            == Some("tool_use")
                                        {
                                            let id = block
                                                .get("id")
                                                .and_then(Value::as_str)
                                                .map(str::to_string)
                                                .unwrap_or_else(|| format!("tool_{index}"));
                                            let name = block
                                                .get("name")
                                                .and_then(Value::as_str)
                                                .unwrap_or("unknown")
                                                .to_string();
                                            pending_tools.insert(
                                                index,
                                                PendingTool {
                                                    id,
                                                    name,
                                                    arguments_json: String::new(),
                                                },
                                            );
                                        }
                                    }
                                }
                                "content_block_delta" => {
                                    if let Some(delta) =
                                        parsed.get("delta").and_then(Value::as_object)
                                    {
                                        match delta.get("type").and_then(Value::as_str) {
                                            Some("thinking_delta") => {
                                                if let Some(thinking) =
                                                    delta.get("thinking").and_then(Value::as_str)
                                                {
                                                    if ttft_ms.is_none() {
                                                        ttft_ms = Some(events.elapsed_ms());
                                                    }
                                                    if tx
                                                        .send(Ok(events
                                                            .thinking_delta(thinking, Some(index))))
                                                        .await
                                                        .is_err()
                                                    {
                                                        return;
                                                    }
                                                }
                                            }
                                            Some("text_delta") => {
                                                if let Some(text) =
                                                    delta.get("text").and_then(Value::as_str)
                                                {
                                                    if ttft_ms.is_none() {
                                                        ttft_ms = Some(events.elapsed_ms());
                                                    }
                                                    if tx
                                                        .send(Ok(
                                                            events.text_delta(text, Some(index))
                                                        ))
                                                        .await
                                                        .is_err()
                                                    {
                                                        return;
                                                    }
                                                }
                                            }
                                            Some("input_json_delta") => {
                                                if let Some(partial) =
                                                    delta.get("partial_json").and_then(Value::as_str)
                                                {
                                                    if ttft_ms.is_none() {
                                                        ttft_ms = Some(events.elapsed_ms());
                                                    }
                                                    if let Some(pending) =
                                                        pending_tools.get_mut(&index)
                                                    {
                                                        let next_total = total_tool_args_bytes
                                                            .saturating_add(partial.len());
                                                        if next_total > max_tool_args_bytes {
                                                            let err = GatewayClientError::new(
                                                                GatewayErrorCode::UpstreamError,
                                                                format!(
                                                                    "Accumulated tool-call arguments exceeded maximum allowed size ({max_tool_args_bytes} bytes)"
                                                                ),
                                                            )
                                                            .with_provider(request.provider.as_str())
                                                            .with_model(&request.model);
                                                            let _ = tx.send(Ok(events.error(err))).await;
                                                            return;
                                                        }
                                                        total_tool_args_bytes = next_total;
                                                        pending.arguments_json.push_str(partial);
                                                        if tx
                                                            .send(Ok(events.tool_call_delta(
                                                                index,
                                                                Some(pending.id.clone()),
                                                                Some(pending.name.clone()),
                                                                partial,
                                                            )))
                                                            .await
                                                            .is_err()
                                                        {
                                                            return;
                                                        }
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                "content_block_stop" => {
                                    if let Some(pending) = pending_tools.remove(&index) {
                                        let args_json = if pending.arguments_json.is_empty() {
                                            "{}".to_string()
                                        } else {
                                            pending.arguments_json
                                        };
                                        let parsed_args = safe_parse_json(&args_json);
                                        if tx
                                            .send(Ok(events.tool_call(
                                                ToolCall {
                                                    id: pending.id,
                                                    name: pending.name,
                                                    arguments_json: args_json,
                                                    arguments: parsed_args,
                                                },
                                                Some(index),
                                            )))
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                                "message_delta" => {
                                    if let Some(stop_reason) = parsed
                                        .get("delta")
                                        .and_then(|d| d.get("stop_reason"))
                                        .and_then(Value::as_str)
                                    {
                                        finish_reason = map_anthropic_stop_reason(stop_reason);
                                    }
                                    if let Some(output_tokens) = parsed
                                        .get("usage")
                                        .and_then(|u| u.get("output_tokens"))
                                        .and_then(Value::as_u64)
                                    {
                                        let patch = PartialUsageMetrics {
                                            output_tokens: Some(output_tokens),
                                            ..Default::default()
                                        };
                                        usage = merge_usage(usage, patch);
                                        if tx.send(Ok(events.usage(patch))).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                "error" => {
                                    let msg = parsed
                                        .get("error")
                                        .and_then(|e| e.get("message"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("Anthropic streaming error");
                                    let ctx = ErrorContext {
                                        provider: Some(request.provider.as_str()),
                                        model: Some(&request.model),
                                        fallback_code: Some(GatewayErrorCode::UpstreamError),
                                        secrets: &secret_refs,
                                    };
                                    let _ = tx
                                        .send(Ok(events
                                            .error(normalize_error_message(None, msg, &ctx))))
                                        .await;
                                    return;
                                }
                                _ => {}
                            }
                        }
                        HttpProtocolDialect::Gemini => {
                            if let Some(candidate) = parsed
                                .get("candidates")
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(Value::as_object)
                            {
                                if let Some(parts) = candidate
                                    .get("content")
                                    .and_then(|c| c.get("parts"))
                                    .and_then(Value::as_array)
                                {
                                    for (idx, part_val) in parts.iter().enumerate() {
                                        let Some(part) = part_val.as_object() else {
                                            continue;
                                        };
                                        let i = idx as u64;
                                        if part.get("thought").and_then(Value::as_bool)
                                            == Some(true)
                                        {
                                            if let Some(text) =
                                                part.get("text").and_then(Value::as_str)
                                            {
                                                if ttft_ms.is_none() {
                                                    ttft_ms = Some(events.elapsed_ms());
                                                }
                                                if tx
                                                    .send(Ok(events.thinking_delta(text, Some(i))))
                                                    .await
                                                    .is_err()
                                                {
                                                    return;
                                                }
                                            }
                                        } else if let Some(text) =
                                            part.get("text").and_then(Value::as_str)
                                        {
                                            if ttft_ms.is_none() {
                                                ttft_ms = Some(events.elapsed_ms());
                                            }
                                            if tx
                                                .send(Ok(events.text_delta(text, Some(i))))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        } else if let Some(fc) =
                                            part.get("functionCall").and_then(Value::as_object)
                                        {
                                            if ttft_ms.is_none() {
                                                ttft_ms = Some(events.elapsed_ms());
                                            }
                                            let args_val = fc
                                                .get("args")
                                                .cloned()
                                                .unwrap_or_else(|| json!({}));
                                            let (arguments_json, arguments) = match args_val {
                                                Value::String(s) => {
                                                    let parsed_args = safe_parse_json(&s);
                                                    (s, parsed_args)
                                                }
                                                other => {
                                                    let s = serde_json::to_string(&other)
                                                        .unwrap_or_else(|_| "{}".into());
                                                    (s, Some(other))
                                                }
                                            };
                                            let id = fc
                                                .get("id")
                                                .and_then(Value::as_str)
                                                .map(str::to_string)
                                                .unwrap_or_else(|| format!("gemini_tool_{i}"));
                                            let name = fc
                                                .get("name")
                                                .and_then(Value::as_str)
                                                .unwrap_or("unknown")
                                                .to_string();
                                            if tx
                                                .send(Ok(events.tool_call(
                                                    ToolCall {
                                                        id,
                                                        name,
                                                        arguments_json,
                                                        arguments,
                                                    },
                                                    Some(i),
                                                )))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                }
                                if let Some(fr) =
                                    candidate.get("finishReason").and_then(Value::as_str)
                                {
                                    finish_reason = map_gemini_finish_reason(fr);
                                }
                            }

                            if let Some(u) =
                                parsed.get("usageMetadata").and_then(Value::as_object)
                            {
                                let patch = PartialUsageMetrics {
                                    input_tokens: u.get("promptTokenCount").and_then(Value::as_u64),
                                    output_tokens: u
                                        .get("candidatesTokenCount")
                                        .and_then(Value::as_u64),
                                    reasoning_tokens: u
                                        .get("thoughtsTokenCount")
                                        .and_then(Value::as_u64),
                                    cache_read_tokens: u
                                        .get("cachedContentTokenCount")
                                        .and_then(Value::as_u64),
                                    ..Default::default()
                                };
                                if !patch.is_empty() {
                                    usage = merge_usage(usage, patch);
                                    if tx.send(Ok(events.usage(patch))).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        HttpProtocolDialect::Openai => {
                            if let Some(choice) = parsed
                                .get("choices")
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(Value::as_object)
                            {
                                if let Some(delta) = choice.get("delta").and_then(Value::as_object)
                                {
                                    if let Some(reasoning) = delta
                                        .get("reasoning_content")
                                        .or_else(|| delta.get("reasoning"))
                                        .and_then(Value::as_str)
                                    {
                                        if !reasoning.is_empty() {
                                            if ttft_ms.is_none() {
                                                ttft_ms = Some(events.elapsed_ms());
                                            }
                                            if tx
                                                .send(Ok(events.thinking_delta(reasoning, None)))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    if let Some(content) =
                                        delta.get("content").and_then(Value::as_str)
                                    {
                                        if !content.is_empty() {
                                            if ttft_ms.is_none() {
                                                ttft_ms = Some(events.elapsed_ms());
                                            }
                                            if tx
                                                .send(Ok(events.text_delta(content, None)))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    if let Some(tool_calls) =
                                        delta.get("tool_calls").and_then(Value::as_array)
                                    {
                                        for tc_val in tool_calls {
                                            let Some(tc) = tc_val.as_object() else {
                                                continue;
                                            };
                                            let idx =
                                                tc.get("index").and_then(Value::as_u64).unwrap_or(0);
                                            let entry = pending_tools.entry(idx).or_insert_with(
                                                || PendingTool {
                                                    id: tc
                                                        .get("id")
                                                        .and_then(Value::as_str)
                                                        .map(str::to_string)
                                                        .unwrap_or_else(|| format!("call_{idx}")),
                                                    name: String::new(),
                                                    arguments_json: String::new(),
                                                },
                                            );
                                            if let Some(id) = tc.get("id").and_then(Value::as_str) {
                                                entry.id = id.to_string();
                                            }
                                            let fn_obj =
                                                tc.get("function").and_then(Value::as_object);
                                            if let Some(name) =
                                                fn_obj.and_then(|f| f.get("name")).and_then(Value::as_str)
                                            {
                                                entry.name = name.to_string();
                                            }
                                            let arg_delta = fn_obj
                                                .and_then(|f| f.get("arguments"))
                                                .and_then(Value::as_str)
                                                .unwrap_or("");
                                            let next_total = total_tool_args_bytes
                                                .saturating_add(arg_delta.len());
                                            if next_total > max_tool_args_bytes {
                                                let err = GatewayClientError::new(
                                                    GatewayErrorCode::UpstreamError,
                                                    format!(
                                                        "Accumulated tool-call arguments exceeded maximum allowed size ({max_tool_args_bytes} bytes)"
                                                    ),
                                                )
                                                .with_provider(request.provider.as_str())
                                                .with_model(&request.model);
                                                let _ = tx.send(Ok(events.error(err))).await;
                                                return;
                                            }
                                            total_tool_args_bytes = next_total;
                                            entry.arguments_json.push_str(arg_delta);
                                            if ttft_ms.is_none() {
                                                ttft_ms = Some(events.elapsed_ms());
                                            }
                                            let name_opt = if entry.name.is_empty() {
                                                None
                                            } else {
                                                Some(entry.name.clone())
                                            };
                                            if tx
                                                .send(Ok(events.tool_call_delta(
                                                    idx,
                                                    Some(entry.id.clone()),
                                                    name_opt,
                                                    arg_delta,
                                                )))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                }
                                if let Some(fr) =
                                    choice.get("finish_reason").and_then(Value::as_str)
                                {
                                    finish_reason = map_openai_finish_reason(fr);
                                }
                            }

                            if let Some(u) = parsed.get("usage").and_then(Value::as_object) {
                                let prompt_details =
                                    u.get("prompt_tokens_details").and_then(Value::as_object);
                                let completion_details =
                                    u.get("completion_tokens_details").and_then(Value::as_object);
                                let patch = PartialUsageMetrics {
                                    input_tokens: u.get("prompt_tokens").and_then(Value::as_u64),
                                    output_tokens: u
                                        .get("completion_tokens")
                                        .and_then(Value::as_u64),
                                    reasoning_tokens: completion_details
                                        .and_then(|d| d.get("reasoning_tokens"))
                                        .and_then(Value::as_u64),
                                    cache_read_tokens: prompt_details
                                        .and_then(|d| d.get("cached_tokens"))
                                        .and_then(Value::as_u64),
                                    ..Default::default()
                                };
                                if !patch.is_empty() {
                                    usage = merge_usage(usage, patch);
                                    if tx.send(Ok(events.usage(patch))).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }

                if is_eof {
                    break;
                }
            }

            if user_cancel.is_cancelled() {
                let err = GatewayClientError::new(GatewayErrorCode::Cancelled, "Request cancelled")
                    .with_provider(request.provider.as_str())
                    .with_model(&request.model);
                let _ = tx.send(Ok(events.error(err))).await;
                return;
            }

            // Emit completed OpenAI-style streamed tool calls
            for (idx, pending) in pending_tools {
                let args_json = if pending.arguments_json.is_empty() {
                    "{}".to_string()
                } else {
                    pending.arguments_json
                };
                let parsed_args = safe_parse_json(&args_json);
                let name = if pending.name.is_empty() {
                    "unknown".to_string()
                } else {
                    pending.name
                };
                if tx
                    .send(Ok(events.tool_call(
                        ToolCall {
                            id: pending.id,
                            name,
                            arguments_json: args_json,
                            arguments: parsed_args,
                        },
                        Some(idx),
                    )))
                    .await
                    .is_err()
                {
                    return;
                }
            }

            let computed_cost = compute_cost_usd_micros(usage, pricing.as_ref());
            if computed_cost != usage.cost_usd_micros {
                let patch = PartialUsageMetrics {
                    cost_usd_micros: Some(computed_cost),
                    ..Default::default()
                };
                usage = merge_usage(usage, patch);
                let _ = tx.send(Ok(events.usage(patch))).await;
            }

            let timing = TimingMetrics {
                started_at_ms: events.started_at_ms(),
                ttft_ms,
                duration_ms: events.elapsed_ms(),
            };
            let _ = tx
                .send(Ok(events.done(finish_reason, Some(usage), Some(timing))))
                .await;
        });

        Ok(EventStream::from_receiver(rx, Some(cancel_for_stream)))
    }
}
