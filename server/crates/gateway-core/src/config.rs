use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use http::{HeaderName, HeaderValue};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{ConfigError, GuardError};
use crate::guard::{
    assert_direct_http_allowed, assert_oauth_track_allowed, is_retired_provider, redact_secrets,
    OAuthGuardInput,
};
use crate::net::{check_upstream_url, UpstreamUrlError};

pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";
pub const DEFAULT_ADMIN_UI_ENABLED: bool = false;
pub const DEFAULT_AUTH_SESSION_TTL_SECS: u64 = 604_800;
pub const MIN_AUTH_SESSION_TTL_SECS: u64 = 300;
pub const MAX_AUTH_SESSION_TTL_SECS: u64 = 2_592_000;
pub const DEFAULT_TAILSCALE_SOCKET: &str = "/var/run/tailscale/tailscaled.sock";
pub const DEFAULT_TAILSCALE_OAUTH_CLIENT_ID_ENV: &str = "GATEWAY_AUTH_TAILSCALE_OAUTH_CLIENT_ID";
pub const DEFAULT_TAILSCALE_OAUTH_CLIENT_SECRET_ENV: &str =
    "GATEWAY_AUTH_TAILSCALE_OAUTH_CLIENT_SECRET";
pub const DEFAULT_TAILSCALE_API_BASE_URL: &str = "https://api.tailscale.com";
pub const DEFAULT_TAILSCALE_CACHE_TTL_SECS: u64 = 300;
pub const DEFAULT_TAILSCALE_MAX_STALE_SECS: u64 = 900;
pub const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 30;
pub const DEFAULT_DRAIN_DELAY_SECS: u64 = 5;
pub const DEFAULT_DRAIN_INFLIGHT_SECS: u64 = 20;
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 5;
pub const DEFAULT_EFFICIENCY_QUALITY_WEIGHT: f64 = 0.50;
pub const DEFAULT_EFFICIENCY_COST_WEIGHT: f64 = 0.30;
pub const DEFAULT_EFFICIENCY_SPEED_WEIGHT: f64 = 0.20;
pub const DEFAULT_EFFICIENCY_REFERENCE_COST_USD_MICROS: u64 = 100_000;
pub const DEFAULT_EFFICIENCY_REFERENCE_LATENCY_MS: u64 = 10_000;
pub const DEFAULT_EFFICIENCY_REWORK_PENALTY: f64 = 0.10;
pub const DEFAULT_EFFICIENCY_WINDOW_DAYS: u32 = 7;

/// Component weights for the weighted efficiency score. Values must be finite, non-negative,
/// and sum to `1.0` (within floating-point tolerance `1e-6`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EfficiencyWeights {
    pub quality: f64,
    pub cost: f64,
    pub speed: f64,
}

impl Default for EfficiencyWeights {
    fn default() -> Self {
        Self {
            quality: DEFAULT_EFFICIENCY_QUALITY_WEIGHT,
            cost: DEFAULT_EFFICIENCY_COST_WEIGHT,
            speed: DEFAULT_EFFICIENCY_SPEED_WEIGHT,
        }
    }
}

impl EfficiencyWeights {
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (name, value) in [
            ("efficiency.weights.quality", self.quality),
            ("efficiency.weights.cost", self.cost),
            ("efficiency.weights.speed", self.speed),
        ] {
            if !value.is_finite() || value < 0.0 {
                return Err(ConfigError::InvalidValue {
                    field: name.to_string(),
                    message: "weight must be finite and >= 0.0".to_string(),
                });
            }
        }
        let sum = self.quality + self.cost + self.speed;
        if (sum - 1.0).abs() > 1e-6 {
            return Err(ConfigError::InvalidValue {
                field: "efficiency.weights".to_string(),
                message: format!("weights must sum to 1.0 (got {sum:.6})"),
            });
        }
        Ok(())
    }
}

/// Configuration for the weighted efficiency score (`[efficiency]` in TOML).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EfficiencyConfig {
    pub weights: EfficiencyWeights,
    /// Reference cost per settled turn in micro-USD used for inverse cost normalization.
    pub reference_cost_usd_micros: u64,
    /// Reference p50 latency per settled turn in milliseconds used for inverse speed normalization.
    pub reference_latency_ms: u64,
    /// Penalty subtracted per rework iteration from a verification outcome's quality score.
    pub rework_penalty: f64,
    /// Default rolling window length (in days) when `since`/`until` are omitted.
    pub default_window_days: u32,
}

impl Default for EfficiencyConfig {
    fn default() -> Self {
        Self {
            weights: EfficiencyWeights::default(),
            reference_cost_usd_micros: DEFAULT_EFFICIENCY_REFERENCE_COST_USD_MICROS,
            reference_latency_ms: DEFAULT_EFFICIENCY_REFERENCE_LATENCY_MS,
            rework_penalty: DEFAULT_EFFICIENCY_REWORK_PENALTY,
            default_window_days: DEFAULT_EFFICIENCY_WINDOW_DAYS,
        }
    }
}

impl EfficiencyConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.weights.validate()?;
        if self.reference_cost_usd_micros == 0 {
            return Err(ConfigError::InvalidValue {
                field: "efficiency.reference_cost_usd_micros".to_string(),
                message: "must be > 0".to_string(),
            });
        }
        if self.reference_latency_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "efficiency.reference_latency_ms".to_string(),
                message: "must be > 0".to_string(),
            });
        }
        if !self.rework_penalty.is_finite() || !(0.0..=1.0).contains(&self.rework_penalty) {
            return Err(ConfigError::InvalidValue {
                field: "efficiency.rework_penalty".to_string(),
                message: "must be finite and between 0.0 and 1.0".to_string(),
            });
        }
        if self.default_window_days == 0 || self.default_window_days > 365 {
            return Err(ConfigError::InvalidValue {
                field: "efficiency.default_window_days".to_string(),
                message: "must be between 1 and 365".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Track {
    DirectHttp,
    #[serde(rename = "oauth_official_sdk_cli")]
    OAuthOfficialSdkCli,
}

impl Track {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectHttp => "direct_http",
            Self::OAuthOfficialSdkCli => "oauth_official_sdk_cli",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    ApiKey,
    Local,
    AiCloudSso,
    #[serde(rename = "oauth")]
    OAuth,
    None,
}

impl CredentialKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::Local => "local",
            Self::AiCloudSso => "ai_cloud_sso",
            Self::OAuth => "oauth",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAi,
    Anthropic,
    Gemini,
    Bedrock,
    VertexAi,
    CloudflareAiGateway,
    Xai,
    Zai,
    OpenCode,
    SubQ,
    LocalLlm,
    Basalt,
    Deepgram,
    ElevenLabs,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Bedrock => "bedrock",
            Self::VertexAi => "vertex_ai",
            Self::CloudflareAiGateway => "cloudflare_ai_gateway",
            Self::Xai => "xai",
            Self::Zai => "zai",
            Self::OpenCode => "opencode",
            Self::SubQ => "subq",
            Self::LocalLlm => "local_llm",
            Self::Basalt => "basalt",
            Self::Deepgram => "deepgram",
            Self::ElevenLabs => "elevenlabs",
        }
    }
}

impl<'de> Deserialize<'de> for ProviderKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let normalized = raw.trim().to_ascii_lowercase();
        if is_retired_provider(&normalized) {
            return Err(serde::de::Error::custom(format!(
                "provider \"{raw}\" is retired and rejected by policy (Kimi/Moonshot are disabled)"
            )));
        }
        match normalized.as_str() {
            "openai" | "open_ai" => Ok(Self::OpenAi),
            "anthropic" => Ok(Self::Anthropic),
            "gemini" => Ok(Self::Gemini),
            "bedrock" => Ok(Self::Bedrock),
            "vertex_ai" | "vertexai" | "vertex" => Ok(Self::VertexAi),
            "cloudflare_ai_gateway" | "cloudflare-ai-gateway" | "cloudflare" => {
                Ok(Self::CloudflareAiGateway)
            }
            "xai" => Ok(Self::Xai),
            "zai" => Ok(Self::Zai),
            "opencode" | "open_code" => Ok(Self::OpenCode),
            "subq" | "sub_q" => Ok(Self::SubQ),
            "local_llm" | "local-llm" | "localllm" | "local" => Ok(Self::LocalLlm),
            "basalt" => Ok(Self::Basalt),
            "deepgram" => Ok(Self::Deepgram),
            "elevenlabs" | "eleven_labs" => Ok(Self::ElevenLabs),
            other => Err(serde::de::Error::custom(format!(
                "unsupported provider \"{other}\""
            ))),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub name: String,
    pub provider: ProviderKind,
    pub track: Track,
    pub credential_kind: CredentialKind,
    #[serde(default)]
    pub auth_mode: Option<String>,
    #[serde(default, skip_serializing)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        let redacted_url = self.base_url.as_deref().map(|u| redact_secrets(u, &[]));
        f.debug_struct("UpstreamConfig")
            .field("name", &self.name)
            .field("provider", &self.provider)
            .field("track", &self.track)
            .field("credential_kind", &self.credential_kind)
            .field("auth_mode", &self.auth_mode)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("base_url", &redacted_url)
            .field("headers", &redacted_headers)
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl UpstreamConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_with(false)
    }

    /// Whether the provider runs on this host or on a private network. Only such an upstream can use
    /// a loopback or private address, and plain `http://`.
    pub fn is_local(&self) -> bool {
        matches!(self.provider, ProviderKind::LocalLlm | ProviderKind::Basalt)
    }

    fn validate_with(&self, allow_local_upstreams: bool) -> Result<(), ConfigError> {
        if self.name.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "upstreams.name".to_string(),
                message: "upstream name must not be empty".to_string(),
            });
        }

        if let Some(base_url) = self.base_url.as_deref() {
            self.validate_base_url(base_url, allow_local_upstreams || self.is_local())?;
        }

        let guard_input = OAuthGuardInput {
            provider: self.provider.as_str().to_string(),
            model: None,
            auth_mode: self.auth_mode.clone(),
            auth_modes: Vec::new(),
            credential_type: Some(self.credential_kind.as_str().to_string()),
            credential_types: Vec::new(),
            api_key: self.api_key.clone(),
            base_url: self.base_url.clone(),
            headers: self.headers.clone(),
        };

        match self.track {
            Track::DirectHttp => {
                if self.credential_kind == CredentialKind::OAuth {
                    return Err(ConfigError::GuardViolation {
                        upstream: self.name.clone(),
                        source: GuardError::OAuthOnDirectHttp {
                            provider: self.provider.as_str().to_string(),
                            message: "credential_kind \"oauth\" cannot be configured on a direct_http upstream".to_string(),
                        },
                    });
                }
                assert_direct_http_allowed(&guard_input).map_err(|source| {
                    ConfigError::GuardViolation {
                        upstream: self.name.clone(),
                        source,
                    }
                })?;
            }
            Track::OAuthOfficialSdkCli => {
                if self.credential_kind == CredentialKind::ApiKey {
                    return Err(ConfigError::GuardViolation {
                        upstream: self.name.clone(),
                        source: GuardError::PaidApiKeyOnOAuthTrack {
                            provider: self.provider.as_str().to_string(),
                            message: "credential_kind \"api_key\" cannot be configured on an oauth_official_sdk_cli upstream".to_string(),
                        },
                    });
                }
                assert_oauth_track_allowed(&guard_input).map_err(|source| {
                    ConfigError::GuardViolation {
                        upstream: self.name.clone(),
                        source,
                    }
                })?;
            }
        }

        self.validate_headers()
    }

    fn validate_base_url(&self, base_url: &str, allow_local: bool) -> Result<(), ConfigError> {
        match check_upstream_url(base_url, allow_local) {
            Ok(_) => Ok(()),
            Err(error @ UpstreamUrlError::Retired { .. }) => Err(ConfigError::GuardViolation {
                upstream: self.name.clone(),
                source: GuardError::RetiredProvider {
                    provider: self.provider.as_str().to_string(),
                    message: error.to_string(),
                },
            }),
            Err(error) => Err(ConfigError::InvalidValue {
                field: "upstreams.base_url".to_string(),
                message: format!("upstream \"{}\": {error}", self.name),
            }),
        }
    }

    /// Finds a header or key that HTTP cannot carry now, and not when a request needs the upstream.
    fn validate_headers(&self) -> Result<(), ConfigError> {
        let invalid = |field: &str, message: String| ConfigError::InvalidValue {
            field: field.to_string(),
            message: format!("upstream \"{}\": {message}", self.name),
        };
        let mut names = BTreeSet::new();
        for (name, value) in &self.headers {
            let header = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| {
                invalid(
                    "upstreams.headers",
                    format!("{name:?} is not a valid HTTP header name"),
                )
            })?;
            if HeaderValue::from_str(value).is_err() {
                return Err(invalid(
                    "upstreams.headers",
                    format!(
                        "the value of header \"{header}\" has characters that HTTP does not allow"
                    ),
                ));
            }
            if !names.insert(header.as_str().to_string()) {
                return Err(invalid(
                    "upstreams.headers",
                    format!("header \"{header}\" is set twice"),
                ));
            }
        }
        if self
            .api_key
            .as_deref()
            .is_some_and(|key| HeaderValue::from_str(key).is_err())
        {
            return Err(invalid(
                "upstreams.api_key",
                "the key has characters that an HTTP header does not allow".to_string(),
            ));
        }
        Ok(())
    }
}

/// Limits against slow, large and greedy requests. Times are in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// Largest request body. Translated requests and responses have the same limit.
    pub max_body_bytes: usize,
    /// Requests that run at the same time. A request counts until its response stream ends.
    pub max_concurrent_requests: usize,
    /// How many of them one app can hold.
    pub max_concurrent_requests_per_app: usize,
    /// How long a request waits for a free slot before the client gets a 503.
    pub queue_timeout_secs: u32,
    /// Time to receive a request head. An idle keep-alive connection closes after the same time, so
    /// keep it above the idle timeout of the proxy in front of the gateway.
    pub header_read_timeout_secs: u32,
    /// Time to receive a request body.
    pub body_read_timeout_secs: u32,
    /// Longest time that a client can accept nothing of its response. Then the connection closes.
    pub response_write_timeout_secs: u32,
    pub upstream_connect_timeout_secs: u32,
    /// Longest silence of an upstream, before the response head and between two parts of the body.
    pub upstream_read_timeout_secs: u32,
    /// Time for the whole upstream request with its response stream.
    pub upstream_total_timeout_secs: u32,
    /// Conservative output-token bound reserved when a request omits its own output limit.
    pub default_max_output_tokens: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 16 * 1024 * 1024,
            max_concurrent_requests: 256,
            max_concurrent_requests_per_app: 128,
            queue_timeout_secs: 5,
            header_read_timeout_secs: 120,
            body_read_timeout_secs: 60,
            response_write_timeout_secs: 60,
            upstream_connect_timeout_secs: 10,
            upstream_read_timeout_secs: 60,
            upstream_total_timeout_secs: 3600,
            default_max_output_tokens: 4_096,
        }
    }
}

impl LimitsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |field: &str, message: &str| ConfigError::InvalidValue {
            field: format!("limits.{field}"),
            message: message.to_string(),
        };
        for (field, is_zero) in [
            ("max_body_bytes", self.max_body_bytes == 0),
            ("max_concurrent_requests", self.max_concurrent_requests == 0),
            (
                "max_concurrent_requests_per_app",
                self.max_concurrent_requests_per_app == 0,
            ),
            (
                "header_read_timeout_secs",
                self.header_read_timeout_secs == 0,
            ),
            ("body_read_timeout_secs", self.body_read_timeout_secs == 0),
            (
                "response_write_timeout_secs",
                self.response_write_timeout_secs == 0,
            ),
            (
                "upstream_connect_timeout_secs",
                self.upstream_connect_timeout_secs == 0,
            ),
            (
                "upstream_read_timeout_secs",
                self.upstream_read_timeout_secs == 0,
            ),
            (
                "upstream_total_timeout_secs",
                self.upstream_total_timeout_secs == 0,
            ),
            (
                "default_max_output_tokens",
                self.default_max_output_tokens == 0,
            ),
        ] {
            if is_zero {
                return Err(invalid(field, "must be more than 0"));
            }
        }
        if self.max_concurrent_requests_per_app > self.max_concurrent_requests {
            return Err(invalid(
                "max_concurrent_requests_per_app",
                "must not be more than max_concurrent_requests",
            ));
        }
        Ok(())
    }
}

/// Optional voice and speech configuration in `GatewayConfig`.
///
/// Mirrors `gateway_voice::VoiceConfig` so `gateway-core` does not depend on `gateway-voice`.
/// None of the limits have defaults; every limit must be explicitly configured by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceConfig {
    pub limits: VoiceLimitsConfig,
    /// First route that matches the model and supports the operation serves the request.
    pub routes: Vec<VoiceRouteConfig>,
    /// Upstream header names whose values are not secret and must not be scrubbed.
    #[serde(default)]
    pub public_headers: Vec<String>,
}

/// Maps model name patterns (optional trailing `*`) to a configured upstream name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceRouteConfig {
    pub models: Vec<String>,
    pub upstream: String,
}

/// Explicit limits for voice HTTP and WebSocket routes. None have hardcoded defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceLimitsConfig {
    pub max_request_bytes: usize,
    pub max_upload_bytes: usize,
    pub max_response_bytes: usize,
    pub max_frame_bytes: usize,
    pub max_message_bytes: usize,
    pub max_concurrent: usize,
    pub max_concurrent_per_app: usize,
    pub connect_timeout_secs: u64,
    pub response_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub max_session_secs: u64,
    pub max_messages_per_second: u64,
    pub budget_step_secs: u64,
}

impl VoiceLimitsConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (name, value) in [
            ("max_request_bytes", self.max_request_bytes as u64),
            ("max_upload_bytes", self.max_upload_bytes as u64),
            ("max_response_bytes", self.max_response_bytes as u64),
            ("max_frame_bytes", self.max_frame_bytes as u64),
            ("max_message_bytes", self.max_message_bytes as u64),
            ("max_concurrent", self.max_concurrent as u64),
            ("max_concurrent_per_app", self.max_concurrent_per_app as u64),
            ("connect_timeout_secs", self.connect_timeout_secs),
            ("response_timeout_secs", self.response_timeout_secs),
            ("idle_timeout_secs", self.idle_timeout_secs),
            ("request_timeout_secs", self.request_timeout_secs),
            ("max_session_secs", self.max_session_secs),
            ("max_messages_per_second", self.max_messages_per_second),
            ("budget_step_secs", self.budget_step_secs),
        ] {
            if value == 0 {
                return Err(ConfigError::InvalidValue {
                    field: format!("voice.limits.{name}"),
                    message: "must be more than 0".to_string(),
                });
            }
        }
        Ok(())
    }
}

impl VoiceConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        toml::from_str(input)
            .map_err(|e| ConfigError::TomlParse(format_toml_parse_error(input, &e)))
    }

    pub fn from_json_str(input: &str) -> Result<Self, ConfigError> {
        serde_json::from_str(input).map_err(|e| ConfigError::JsonParse(format_json_parse_error(&e)))
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => Self::from_json_str(&contents),
            _ => Self::from_toml_str(&contents),
        }
    }

    pub fn validate(&self, upstreams: &[UpstreamConfig]) -> Result<(), ConfigError> {
        self.limits.validate()?;
        for route in &self.routes {
            let upstream = upstreams
                .iter()
                .find(|u| u.name == route.upstream)
                .ok_or_else(|| ConfigError::InvalidValue {
                    field: "voice.routes.upstream".to_string(),
                    message: format!("upstream \"{}\" does not exist", route.upstream),
                })?;
            if upstream.track != Track::DirectHttp {
                return Err(ConfigError::InvalidValue {
                    field: "voice.routes.upstream".to_string(),
                    message: format!(
                        "upstream \"{}\" needs its official SDK or CLI",
                        route.upstream
                    ),
                });
            }
            if !matches!(
                upstream.provider,
                ProviderKind::OpenAi
                    | ProviderKind::LocalLlm
                    | ProviderKind::Basalt
                    | ProviderKind::Deepgram
                    | ProviderKind::ElevenLabs
                    | ProviderKind::Gemini
            ) {
                return Err(ConfigError::InvalidValue {
                    field: "voice.routes.upstream".to_string(),
                    message: format!("upstream \"{}\" has no voice API", route.upstream),
                });
            }
        }
        Ok(())
    }
}

/// Trust zone classification for an authenticated MCP caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTrustZone {
    InClusterPod,
    InternalService,
    ExternalAgent,
}

impl McpTrustZone {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InClusterPod => "in_cluster_pod",
            Self::InternalService => "internal_service",
            Self::ExternalAgent => "external_agent",
        }
    }
}

/// Authenticated principal identity attached to an MCP bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPrincipal {
    pub token_id: String,
    pub trust_zone: McpTrustZone,
    pub org: String,
    pub workspace: String,
    #[serde(default)]
    pub pod: Option<String>,
    pub agent: String,
}

/// Per-principal rate limit configuration. Neither field has a hardcoded default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRateLimitConfig {
    pub requests_per_minute: u64,
    pub burst: u64,
}

impl McpRateLimitConfig {
    pub fn validate(&self, field_prefix: &str) -> Result<(), ConfigError> {
        if self.requests_per_minute == 0 {
            return Err(ConfigError::InvalidValue {
                field: format!("{field_prefix}.requests_per_minute"),
                message: "must be more than 0".to_string(),
            });
        }
        if self.burst == 0 {
            return Err(ConfigError::InvalidValue {
                field: format!("{field_prefix}.burst"),
                message: "must be more than 0".to_string(),
            });
        }
        Ok(())
    }
}

/// Configured MCP bearer token record. Stores only the SHA-256 hex digest, never plaintext.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpTokenRecord {
    pub token_id: String,
    pub token_sha256_hex: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub principal: McpPrincipal,
    #[serde(default)]
    pub rate_limit: Option<McpRateLimitConfig>,
}

impl fmt::Debug for McpTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpTokenRecord")
            .field("token_id", &self.token_id)
            .field("token_sha256_hex", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .field("principal", &self.principal)
            .field("rate_limit", &self.rate_limit)
            .finish()
    }
}

/// Effect of an ACL rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAclEffect {
    Allow,
    Deny,
}

/// One 7-layer ACL rule. Empty matcher lists are rejected at validation time so rules cannot
/// accidentally broaden permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAclRule {
    pub id: String,
    pub effect: McpAclEffect,
    pub trust_zones: Vec<String>,
    pub orgs: Vec<String>,
    pub workspaces: Vec<String>,
    pub pods: Vec<String>,
    pub agents: Vec<String>,
    pub tools: Vec<String>,
    pub targets: Vec<String>,
}

/// Optional stateless Streamable HTTP MCP server configuration in `GatewayConfig`.
///
/// Mirrors `gateway-mcp`'s config types so `gateway-core` does not depend on `gateway-mcp`.
/// When `enabled == true`, all host, body size, rate limit, token, and ACL fields are strictly
/// validated with no hardcoded caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub rate_limit: McpRateLimitConfig,
    #[serde(default)]
    pub tokens: Vec<McpTokenRecord>,
    #[serde(default)]
    pub acl_rules: Vec<McpAclRule>,
}

impl McpConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        toml::from_str(input)
            .map_err(|e| ConfigError::TomlParse(format_toml_parse_error(input, &e)))
    }

    pub fn from_json_str(input: &str) -> Result<Self, ConfigError> {
        serde_json::from_str(input).map_err(|e| ConfigError::JsonParse(format_json_parse_error(&e)))
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => Self::from_json_str(&contents),
            _ => Self::from_toml_str(&contents),
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        if self.allowed_hosts.is_empty()
            || self
                .allowed_hosts
                .iter()
                .any(|h| h.trim().is_empty() || h != h.trim())
        {
            return Err(ConfigError::InvalidValue {
                field: "mcp.allowed_hosts".to_string(),
                message: "must contain at least one non-empty host without surrounding whitespace when mcp.enabled is true"
                    .to_string(),
            });
        }
        if self
            .allowed_origins
            .iter()
            .any(|o| o.trim().is_empty() || o != o.trim())
        {
            return Err(ConfigError::InvalidValue {
                field: "mcp.allowed_origins".to_string(),
                message: "entries must not be empty or have surrounding whitespace".to_string(),
            });
        }
        if self.max_body_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "mcp.max_body_bytes".to_string(),
                message: "must be more than 0".to_string(),
            });
        }
        self.rate_limit.validate("mcp.rate_limit")?;

        let mut token_ids = BTreeSet::new();
        let mut token_digests = BTreeSet::new();
        for token in &self.tokens {
            if token.token_id.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "mcp.tokens.token_id".to_string(),
                    message: "token_id must not be empty".to_string(),
                });
            }
            if !token_ids.insert(token.token_id.clone()) {
                return Err(ConfigError::InvalidValue {
                    field: "mcp.tokens.token_id".to_string(),
                    message: format!("duplicate token_id \"{}\"", token.token_id),
                });
            }
            if token.principal.token_id != token.token_id {
                return Err(ConfigError::InvalidValue {
                    field: "mcp.tokens.principal.token_id".to_string(),
                    message: format!(
                        "principal.token_id \"{}\" must match token_id \"{}\"",
                        token.principal.token_id, token.token_id
                    ),
                });
            }
            if token.token_sha256_hex.len() != 64
                || !token
                    .token_sha256_hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
            {
                return Err(ConfigError::InvalidValue {
                    field: "mcp.tokens.token_sha256_hex".to_string(),
                    message: format!(
                        "token \"{}\" must provide a 64-character SHA-256 hex digest",
                        token.token_id
                    ),
                });
            }
            if !token_digests.insert(token.token_sha256_hex.to_ascii_lowercase()) {
                return Err(ConfigError::InvalidValue {
                    field: "mcp.tokens.token_sha256_hex".to_string(),
                    message: format!(
                        "token \"{}\" duplicates another token's SHA-256 digest",
                        token.token_id
                    ),
                });
            }
            for (field, val) in [
                ("mcp.tokens.principal.org", token.principal.org.as_str()),
                (
                    "mcp.tokens.principal.workspace",
                    token.principal.workspace.as_str(),
                ),
                ("mcp.tokens.principal.agent", token.principal.agent.as_str()),
            ] {
                if val.trim().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        field: field.to_string(),
                        message: format!(
                            "token \"{}\" must not have an empty value",
                            token.token_id
                        ),
                    });
                }
            }
            if let Some(pod) = token.principal.pod.as_deref() {
                if pod.trim().is_empty() || pod == "none" {
                    return Err(ConfigError::InvalidValue {
                        field: "mcp.tokens.principal.pod".to_string(),
                        message: format!(
                            "token \"{}\" pod must not be empty or the reserved value \"none\"",
                            token.token_id
                        ),
                    });
                }
            }
            if let Some(rl) = &token.rate_limit {
                rl.validate("mcp.tokens.rate_limit")?;
            }
        }

        const KNOWN_TRUST_ZONES: &[&str] =
            &["in_cluster_pod", "internal_service", "external_agent"];
        const KNOWN_TOOLS: &[&str] = &[
            "gateway_status",
            "gateway_list_providers",
            "gateway_list_pools",
            "gateway_get_app_policy",
            "gateway_get_usage",
            "gateway_dry_run",
        ];
        const KNOWN_TARGET_PREFIXES: &[&str] = &["gateway:", "provider:", "pool:", "app:"];

        let mut rule_ids = BTreeSet::new();
        for rule in &self.acl_rules {
            if rule.id.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "mcp.acl_rules.id".to_string(),
                    message: "rule id must not be empty".to_string(),
                });
            }
            if !rule_ids.insert(rule.id.clone()) {
                return Err(ConfigError::InvalidValue {
                    field: "mcp.acl_rules.id".to_string(),
                    message: format!("duplicate ACL rule id \"{}\"", rule.id),
                });
            }
            for (layer, patterns) in [
                ("trust_zones", &rule.trust_zones),
                ("orgs", &rule.orgs),
                ("workspaces", &rule.workspaces),
                ("pods", &rule.pods),
                ("agents", &rule.agents),
                ("tools", &rule.tools),
                ("targets", &rule.targets),
            ] {
                if patterns.is_empty() {
                    return Err(ConfigError::InvalidValue {
                        field: format!("mcp.acl_rules.{layer}"),
                        message: format!(
                            "rule \"{}\" must have at least one non-empty matcher in {layer}",
                            rule.id
                        ),
                    });
                }
                for pattern in patterns {
                    if pattern.trim().is_empty() || pattern != pattern.trim() {
                        return Err(ConfigError::InvalidValue {
                            field: format!("mcp.acl_rules.{layer}"),
                            message: format!(
                                "rule \"{}\" has empty or whitespace-padded matcher \"{pattern}\" in {layer}",
                                rule.id
                            ),
                        });
                    }
                    if pattern
                        .find('*')
                        .is_some_and(|idx| idx != pattern.len() - 1)
                    {
                        return Err(ConfigError::InvalidValue {
                            field: format!("mcp.acl_rules.{layer}"),
                            message: format!(
                                "rule \"{}\" has invalid wildcard \"{pattern}\" in {layer} ('*' is only allowed as the final character)",
                                rule.id
                            ),
                        });
                    }
                }
            }
            for tz in &rule.trust_zones {
                if tz != "*" && !KNOWN_TRUST_ZONES.contains(&tz.as_str()) {
                    return Err(ConfigError::InvalidValue {
                        field: "mcp.acl_rules.trust_zones".to_string(),
                        message: format!(
                            "rule \"{}\" references unknown trust_zone \"{tz}\"",
                            rule.id
                        ),
                    });
                }
            }
            for tool in &rule.tools {
                let valid = if tool == "*" {
                    true
                } else if let Some(prefix) = tool.strip_suffix('*') {
                    KNOWN_TOOLS.iter().any(|known| known.starts_with(prefix))
                } else {
                    KNOWN_TOOLS.contains(&tool.as_str())
                };
                if !valid {
                    return Err(ConfigError::InvalidValue {
                        field: "mcp.acl_rules.tools".to_string(),
                        message: format!("rule \"{}\" references unknown tool \"{tool}\"", rule.id),
                    });
                }
            }
            for target in &rule.targets {
                if target != "*"
                    && !KNOWN_TARGET_PREFIXES
                        .iter()
                        .any(|prefix| target.starts_with(prefix))
                {
                    return Err(ConfigError::InvalidValue {
                        field: "mcp.acl_rules.targets".to_string(),
                        message: format!(
                            "rule \"{}\" target \"{target}\" must be \"*\" or start with one of gateway:, provider:, pool:, app:",
                            rule.id
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}

fn default_bind_addr() -> String {
    DEFAULT_BIND_ADDR.to_string()
}

fn default_admin_ui_enabled() -> bool {
    DEFAULT_ADMIN_UI_ENABLED
}

fn default_shutdown_grace_secs() -> u64 {
    DEFAULT_SHUTDOWN_GRACE_SECS
}

fn default_drain_delay_secs() -> u64 {
    DEFAULT_DRAIN_DELAY_SECS
}

fn default_drain_inflight_secs() -> u64 {
    DEFAULT_DRAIN_INFLIGHT_SECS
}

fn default_retry_after_secs() -> u64 {
    DEFAULT_RETRY_AFTER_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    /// Identifier reported by this replica in Admin API overview and event metadata.
    #[serde(default)]
    pub replica_id: Option<String>,
    #[serde(default = "default_admin_ui_enabled")]
    pub admin_ui_enabled: bool,
    #[serde(default = "default_shutdown_grace_secs")]
    pub shutdown_grace_secs: u64,
    #[serde(default = "default_drain_delay_secs")]
    pub drain_delay_secs: u64,
    #[serde(default = "default_drain_inflight_secs")]
    pub drain_inflight_secs: u64,
    #[serde(default = "default_retry_after_secs")]
    pub retry_after_secs: u64,
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Optional voice and speech configuration (TTS, STT, voice design, realtime WebSocket relay).
    /// When omitted, voice routes are not mounted. No limits have hardcoded defaults.
    #[serde(default)]
    pub voice: Option<VoiceConfig>,
    /// Optional stateless Streamable HTTP MCP server and multi-layer ACL configuration.
    /// When omitted or `enabled = false`, `/mcp` is not mounted. No limits have hardcoded defaults.
    #[serde(default)]
    pub mcp: Option<McpConfig>,
    /// Lets each app select an upstream by name with the `x-gateway-upstream` header.
    #[serde(default)]
    pub allow_upstream_pinning: bool,
    /// Optional gateway-wide provider allowlist (L2). Empty allows all configured providers.
    #[serde(default)]
    pub allowed_providers: Vec<ProviderKind>,
    /// Deprecated and superseded by per-app `model_policy_mode`.
    /// When true, apps with an empty model allowlist are denied by default (L3).
    #[serde(default)]
    pub deny_by_default_models: bool,
    /// Lets every provider use a loopback or private address, so tests can run mock upstreams.
    /// Only code can set it. A configuration file with this field is not valid.
    #[serde(skip)]
    pub allow_local_upstreams_for_tests: bool,
    /// Optional Class B custody, lease, and official CLI runner configuration.
    #[serde(default)]
    pub class_b: ClassBConfig,
    /// Optional allowlisted HTTP `CONNECT` proxy configuration. Off by default.
    #[serde(default)]
    pub connect_proxy: ConnectProxySettings,
    /// Optional admin console authentication and RBAC configuration.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Weighted efficiency score configuration (quality/cost/speed weights and normalization budgets).
    #[serde(default)]
    pub efficiency: EfficiencyConfig,
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
}

/// Configuration for Class B encrypted OAuth custody, leases, and the official CLI runner.
///
/// Limits with `Option` types have NO hardcoded defaults: when omitted (`None`), no limit is
/// applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClassBConfig {
    /// Enables Class B custody routes and the official CLI runner.
    pub enabled: bool,
    /// Private scratch directory for CLI turn home directories. Should be memory-backed.
    pub scratch_dir: Option<String>,
    /// Absolute path to the installed `agy` CLI binary.
    pub agy_bin: Option<String>,
    /// Absolute path to the installed `claude` CLI binary.
    pub claude_bin: Option<String>,
    /// Absolute path to the installed `codex` CLI binary.
    pub codex_bin: Option<String>,
    /// Absolute path to the installed `grok` CLI binary.
    pub grok_bin: Option<String>,
    /// Optional gateway endpoint passed to `agy` (`--cloud_code_endpoint`). Must be HTTPS or loopback.
    pub cloud_code_endpoint: Option<String>,
    /// Longest time renewals can keep one lease alive from issue. `None` means no limit.
    pub max_lease_lifetime_secs: Option<u64>,
}

/// One allowlisted destination for the HTTP `CONNECT` proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectTargetSetting {
    pub host: String,
    pub port: u16,
    /// Either `"paid_api"` or `"local_model"`.
    pub kind: String,
}

/// Configuration for the optional HTTP `CONNECT` proxy.
///
/// Limits with `Option` types have NO hardcoded defaults: when omitted (`None`), no limit is
/// applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectProxySettings {
    pub enabled: bool,
    /// The only hosts and ports that a tunnel may reach.
    pub targets: Vec<ConnectTargetSetting>,
    /// Limit for DNS resolution + TCP connect + TLS ClientHello. `None` uses the runner crate default.
    pub connect_timeout_secs: Option<u64>,
    /// Closes a tunnel when no bytes move in either direction for this long. `None` uses the runner crate default.
    pub idle_timeout_secs: Option<u64>,
    /// How often an open tunnel rechecks its app token. Required when `enabled` is true.
    pub token_recheck_secs: Option<u64>,
    /// Maximum open tunnels across all apps. `None` means no limit.
    pub max_tunnels: Option<usize>,
    /// Maximum open tunnels per app. `None` means no limit.
    pub max_tunnels_per_app: Option<usize>,
    /// Closes a tunnel at this age even while active. `None` means no limit.
    pub max_tunnel_age_secs: Option<u64>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            replica_id: None,
            admin_ui_enabled: default_admin_ui_enabled(),
            shutdown_grace_secs: default_shutdown_grace_secs(),
            drain_delay_secs: default_drain_delay_secs(),
            drain_inflight_secs: default_drain_inflight_secs(),
            retry_after_secs: default_retry_after_secs(),
            limits: LimitsConfig::default(),
            voice: None,
            mcp: None,
            allow_upstream_pinning: false,
            allowed_providers: Vec::new(),
            deny_by_default_models: false,
            allow_local_upstreams_for_tests: false,
            class_b: ClassBConfig::default(),
            connect_proxy: ConnectProxySettings::default(),
            auth: AuthConfig::default(),
            efficiency: EfficiencyConfig::default(),
            upstreams: Vec::new(),
        }
    }
}

impl GatewayConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)
            .map_err(|e| ConfigError::TomlParse(format_toml_parse_error(input, &e)))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_json_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(input)
            .map_err(|e| ConfigError::JsonParse(format_json_parse_error(&e)))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => Self::from_json_str(&contents),
            _ => Self::from_toml_str(&contents),
        }
    }

    pub fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        self.apply_env_lookup(|key| std::env::var(key).ok())
    }

    pub fn apply_env_lookup<F>(&mut self, get: F) -> Result<(), ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(addr) = get("GATEWAY_BIND_ADDR") {
            let trimmed = addr.trim();
            if !trimmed.is_empty() {
                self.bind_addr = trimmed.to_string();
            }
        }
        if let Some(id) = get("GATEWAY_REPLICA_ID") {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                self.replica_id = Some(trimmed.to_string());
            }
        }
        if let Some(raw) = get("ADMIN_UI_ENABLED") {
            self.admin_ui_enabled = parse_bool_env("ADMIN_UI_ENABLED", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_SHUTDOWN_GRACE_SECS") {
            self.shutdown_grace_secs = parse_u64_env("GATEWAY_SHUTDOWN_GRACE_SECS", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_DRAIN_DELAY_SECS") {
            self.drain_delay_secs = parse_u64_env("GATEWAY_DRAIN_DELAY_SECS", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_DRAIN_INFLIGHT_SECS") {
            self.drain_inflight_secs = parse_u64_env("GATEWAY_DRAIN_INFLIGHT_SECS", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_RETRY_AFTER_SECS") {
            self.retry_after_secs = parse_u64_env("GATEWAY_RETRY_AFTER_SECS", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_DEFAULT_MAX_OUTPUT_TOKENS") {
            self.limits.default_max_output_tokens =
                parse_u64_env("GATEWAY_DEFAULT_MAX_OUTPUT_TOKENS", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_ALLOWED_PROVIDERS") {
            self.allowed_providers = parse_provider_list_env("GATEWAY_ALLOWED_PROVIDERS", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_DENY_BY_DEFAULT_MODELS") {
            self.deny_by_default_models = parse_bool_env("GATEWAY_DENY_BY_DEFAULT_MODELS", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_CLASS_B_ENABLED") {
            self.class_b.enabled = parse_bool_env("GATEWAY_CLASS_B_ENABLED", &raw)?;
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_CLASS_B_SCRATCH_DIR") {
            self.class_b.scratch_dir = Some(val);
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_CLASS_B_AGY_BIN") {
            self.class_b.agy_bin = Some(val);
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_CLASS_B_CLAUDE_BIN") {
            self.class_b.claude_bin = Some(val);
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_CLASS_B_CODEX_BIN") {
            self.class_b.codex_bin = Some(val);
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_CLASS_B_GROK_BIN") {
            self.class_b.grok_bin = Some(val);
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_CLASS_B_CLOUD_CODE_ENDPOINT") {
            self.class_b.cloud_code_endpoint = Some(val);
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_CLASS_B_MAX_LEASE_LIFETIME_SECS") {
            self.class_b.max_lease_lifetime_secs = Some(parse_u64_env(
                "GATEWAY_CLASS_B_MAX_LEASE_LIFETIME_SECS",
                &raw,
            )?);
        }
        if let Some(raw) = get("GATEWAY_CONNECT_PROXY_ENABLED") {
            self.connect_proxy.enabled = parse_bool_env("GATEWAY_CONNECT_PROXY_ENABLED", &raw)?;
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_CONNECT_PROXY_TOKEN_RECHECK_SECS") {
            self.connect_proxy.token_recheck_secs = Some(parse_u64_env(
                "GATEWAY_CONNECT_PROXY_TOKEN_RECHECK_SECS",
                &raw,
            )?);
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_CONNECT_PROXY_MAX_TUNNELS") {
            self.connect_proxy.max_tunnels =
                Some(parse_usize_env("GATEWAY_CONNECT_PROXY_MAX_TUNNELS", &raw)?);
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_CONNECT_PROXY_MAX_TUNNELS_PER_APP") {
            self.connect_proxy.max_tunnels_per_app = Some(parse_usize_env(
                "GATEWAY_CONNECT_PROXY_MAX_TUNNELS_PER_APP",
                &raw,
            )?);
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_CONNECT_PROXY_MAX_TUNNEL_AGE_SECS") {
            self.connect_proxy.max_tunnel_age_secs = Some(parse_u64_env(
                "GATEWAY_CONNECT_PROXY_MAX_TUNNEL_AGE_SECS",
                &raw,
            )?);
        }
        if let Some(path) = get("GATEWAY_VOICE_CONFIG_PATH") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                self.voice = Some(VoiceConfig::from_file(trimmed)?);
            }
        }
        if let Some(path) = get("GATEWAY_MCP_CONFIG_PATH") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                self.mcp = Some(McpConfig::from_file(trimmed)?);
            }
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_AUTH_EXTERNAL_URLS") {
            self.auth.external_urls = raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(raw) = get("GATEWAY_AUTH_COOKIE_SECURE") {
            self.auth.cookie_secure = parse_bool_env("GATEWAY_AUTH_COOKIE_SECURE", &raw)?;
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_AUTH_SESSION_TTL_SECS") {
            self.auth.session_ttl_secs = parse_u64_env("GATEWAY_AUTH_SESSION_TTL_SECS", &raw)?;
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_AUTH_TRUSTED_PROXIES") {
            self.auth.trusted_proxies = raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(raw) = get("GATEWAY_AUTH_LOCAL_ENABLED") {
            self.auth.local_enabled = parse_bool_env("GATEWAY_AUTH_LOCAL_ENABLED", &raw)?;
        }
        if let Some(raw) = get("GATEWAY_AUTH_ADMIN_TOKEN_UI_ENABLED") {
            self.auth.admin_token_ui_enabled =
                parse_bool_env("GATEWAY_AUTH_ADMIN_TOKEN_UI_ENABLED", &raw)?;
        }
        if let Some(raw) = get_non_empty(&get, "GATEWAY_AUTH_TAILSCALE_SOURCE") {
            let source: TailscaleSource =
                serde_json::from_value(serde_json::Value::String(raw.to_ascii_lowercase()))
                    .map_err(|_| ConfigError::InvalidValue {
                        field: "GATEWAY_AUTH_TAILSCALE_SOURCE".to_string(),
                        message: format!(
                    "invalid tailscale source \"{raw}\" (expected local_api, api, or header)"
                ),
                    })?;
            let ts = self
                .auth
                .tailscale
                .get_or_insert_with(|| TailscaleAuthConfig {
                    source,
                    tailnet: String::new(),
                    socket: None,
                    forwarded_hops: None,
                    oauth_client_id_env: None,
                    oauth_client_secret_env: None,
                    automatic_entry: false,
                    api_base_url: None,
                    cache_ttl_secs: None,
                    max_stale_secs: None,
                });
            ts.source = source;
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_AUTH_TAILSCALE_TAILNET") {
            if let Some(ts) = self.auth.tailscale.as_mut() {
                ts.tailnet = val;
            }
        }
        if let Some(val) = get_non_empty(&get, "GATEWAY_AUTH_TAILSCALE_SOCKET") {
            if let Some(ts) = self.auth.tailscale.as_mut() {
                ts.socket = Some(val);
            }
        }
        if let Some(raw) = get("GATEWAY_AUTH_TAILSCALE_AUTOMATIC_ENTRY") {
            let enabled = parse_bool_env("GATEWAY_AUTH_TAILSCALE_AUTOMATIC_ENTRY", &raw)?;
            if let Some(ts) = self.auth.tailscale.as_mut() {
                ts.automatic_entry = enabled;
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.bind_addr.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "bind_addr".to_string(),
                message: "bind_addr must not be empty".to_string(),
            });
        }
        if self.bind_addr.parse::<SocketAddr>().is_err() {
            return Err(ConfigError::InvalidValue {
                field: "bind_addr".to_string(),
                message: format!("invalid socket address \"{}\"", self.bind_addr),
            });
        }

        let total_drain = self.drain_delay_secs.checked_add(self.drain_inflight_secs);
        match total_drain {
            Some(total) if total <= self.shutdown_grace_secs => {}
            _ => {
                return Err(ConfigError::InvalidValue {
                    field: "shutdown_grace_secs".to_string(),
                    message: format!(
                        "drain_delay_secs ({}) + drain_inflight_secs ({}) must be <= shutdown_grace_secs ({})",
                        self.drain_delay_secs, self.drain_inflight_secs, self.shutdown_grace_secs
                    ),
                });
            }
        }

        self.limits.validate()?;
        self.validate_upstreams()?;
        if let Some(voice) = &self.voice {
            voice.validate(&self.upstreams)?;
        }
        if let Some(mcp) = &self.mcp {
            mcp.validate()?;
        }
        self.auth.validate()?;
        self.efficiency.validate()?;
        if self.deny_by_default_models {
            eprintln!(
                "warning: deny_by_default_models / GATEWAY_DENY_BY_DEFAULT_MODELS is deprecated \
                 and ignored at runtime; per-app model_policy_mode now governs model access \
                 (new apps default to allowlist; keep deny_by_default_models enabled during \
                 migration 0005 / --migrate-only to preserve legacy empty-list apps in allowlist \
                 mode instead of migrating them to denylist)"
            );
        }
        Ok(())
    }

    pub fn validate_upstreams(&self) -> Result<(), ConfigError> {
        let mut names = BTreeSet::new();
        for upstream in &self.upstreams {
            upstream.validate_with(self.allow_local_upstreams_for_tests)?;
            if !names.insert(upstream.name.clone()) {
                return Err(ConfigError::InvalidValue {
                    field: "upstreams.name".to_string(),
                    message: format!("duplicate upstream name \"{}\"", upstream.name),
                });
            }
        }

        Ok(())
    }

    pub fn enabled_upstream_count(&self) -> usize {
        self.upstreams.iter().filter(|u| u.enabled).count()
    }
}

/// Whether an address that carries credentials or keys uses loopback (`localhost`, `127.0.0.1`, `::1`).
fn is_loopback_auth_url(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// Whether an address that carries credentials or keys may be used: `https`, or plain `http`
/// to loopback (`localhost`, `127.0.0.1`, `::1`) for development and tests.
/// Rejects userinfo (`@`) to prevent host-disguising URLs such as `http://127.0.0.1@evil.example`.
pub fn is_secure_auth_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    is_loopback_auth_url(url)
}

fn default_session_ttl_secs() -> u64 {
    DEFAULT_AUTH_SESSION_TTL_SECS
}

fn default_oidc_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ]
}

fn default_role_viewer() -> String {
    "viewer".to_string()
}

/// Admin console authentication and RBAC configuration under `[auth]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Allowed external origins for redirects and `Origin` checks. HTTPS required except loopback.
    pub external_urls: Vec<String>,
    /// Set the `Secure` attribute on session and OIDC binder cookies.
    #[serde(default = "default_true")]
    pub cookie_secure: bool,
    /// Lifetime of a session cookie in seconds (bounded to `[300, 2592000]`).
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: u64,
    /// Trusted proxy IPs or CIDR ranges for `X-Forwarded-For` and Tailscale `header` mode.
    pub trusted_proxies: Vec<String>,
    /// Number of trusted reverse-proxy hops appending to `X-Forwarded-For` (defaults to `1`
    /// when `trusted_proxies` is non-empty, or falls back to `tailscale.forwarded_hops`).
    #[serde(default)]
    pub forwarded_hops: Option<u32>,
    /// Enable local username/password sign-in (Argon2id).
    pub local_enabled: bool,
    /// Keep `GATEWAY_ADMIN_TOKEN` sign-in available in the web console.
    #[serde(default = "default_true")]
    pub admin_token_ui_enabled: bool,
    /// OpenID Connect SSO providers.
    pub oidc: OidcAuthConfig,
    /// Optional Tailscale identity configuration.
    pub tailscale: Option<TailscaleAuthConfig>,
    /// Idempotently reconciled bootstrap admin/viewer users on startup.
    pub bootstrap_users: Vec<BootstrapUserConfig>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            external_urls: Vec::new(),
            cookie_secure: true,
            session_ttl_secs: DEFAULT_AUTH_SESSION_TTL_SECS,
            trusted_proxies: Vec::new(),
            forwarded_hops: None,
            local_enabled: false,
            admin_token_ui_enabled: true,
            oidc: OidcAuthConfig::default(),
            tailscale: None,
            bootstrap_users: Vec::new(),
        }
    }
}

/// OIDC configuration wrapper under `[auth.oidc]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcAuthConfig {
    pub providers: Vec<OidcProviderConfig>,
}

/// Single OpenID Connect provider entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderConfig {
    pub id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub issuer: String,
    pub client_id: String,
    /// Environment variable holding the client secret.
    /// Defaults to `GATEWAY_AUTH_OIDC_<UPPER_ID>_CLIENT_SECRET`.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// Callback URL. Defaults to `<external_urls[0]>/v1/admin/auth/oidc/<id>/callback`.
    #[serde(default)]
    pub redirect_url: Option<String>,
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub auto_provision: bool,
}

impl OidcProviderConfig {
    pub fn effective_client_secret_env(&self) -> String {
        if let Some(env) = self
            .client_secret_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return env.to_string();
        }
        let upper = self
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect::<String>();
        format!("GATEWAY_AUTH_OIDC_{upper}_CLIENT_SECRET")
    }

    pub fn effective_display_name(&self) -> &str {
        self.display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.id)
    }

    pub fn effective_redirect_url(&self, external_urls: &[String]) -> Option<String> {
        if let Some(url) = self
            .redirect_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(url.to_string());
        }
        external_urls.first().map(|base| {
            format!(
                "{}/v1/admin/auth/oidc/{}/callback",
                base.trim_end_matches('/'),
                self.id
            )
        })
    }
}

/// Source mode for Tailscale identity resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TailscaleSource {
    LocalApi,
    Api,
    Header,
}

impl TailscaleSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalApi => "local_api",
            Self::Api => "api",
            Self::Header => "header",
        }
    }
}

/// Tailscale identity configuration under `[auth.tailscale]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailscaleAuthConfig {
    pub source: TailscaleSource,
    pub tailnet: String,
    #[serde(default)]
    pub socket: Option<String>,
    #[serde(default)]
    pub forwarded_hops: Option<u32>,
    #[serde(default)]
    pub oauth_client_id_env: Option<String>,
    #[serde(default)]
    pub oauth_client_secret_env: Option<String>,
    #[serde(default)]
    pub automatic_entry: bool,
    /// Optional API base URL override (defaults to `https://api.tailscale.com`).
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub cache_ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_stale_secs: Option<u64>,
}

impl TailscaleAuthConfig {
    pub fn effective_socket(&self) -> &str {
        self.socket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TAILSCALE_SOCKET)
    }

    pub fn effective_oauth_client_id_env(&self) -> &str {
        self.oauth_client_id_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TAILSCALE_OAUTH_CLIENT_ID_ENV)
    }

    pub fn effective_oauth_client_secret_env(&self) -> &str {
        self.oauth_client_secret_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TAILSCALE_OAUTH_CLIENT_SECRET_ENV)
    }

    pub fn effective_api_base_url(&self) -> &str {
        self.api_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TAILSCALE_API_BASE_URL)
    }

    pub fn effective_cache_ttl_secs(&self) -> u64 {
        self.cache_ttl_secs
            .unwrap_or(DEFAULT_TAILSCALE_CACHE_TTL_SECS)
            .max(1)
    }

    pub fn effective_max_stale_secs(&self) -> u64 {
        self.max_stale_secs
            .unwrap_or(DEFAULT_TAILSCALE_MAX_STALE_SECS)
            .max(self.effective_cache_ttl_secs())
    }
}

/// Bootstrap identity linked to a bootstrap user on startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapIdentityConfig {
    pub method: String,
    #[serde(default)]
    pub issuer: Option<String>,
    pub subject: String,
}

/// Bootstrap user idempotently reconciled on startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapUserConfig {
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "default_role_viewer")]
    pub role: String,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub identities: Vec<BootstrapIdentityConfig>,
}

impl AuthConfig {
    /// Effective `X-Forwarded-For` hop count for resolving client IPs behind `trusted_proxies`.
    pub fn effective_forwarded_hops(&self) -> u32 {
        if self.trusted_proxies.is_empty() {
            return 0;
        }
        self.forwarded_hops
            .or_else(|| self.tailscale.as_ref().and_then(|ts| ts.forwarded_hops))
            .unwrap_or(1)
    }

    pub fn parsed_trusted_proxies(&self) -> Result<Vec<IpNet>, ConfigError> {
        self.trusted_proxies
            .iter()
            .map(|entry| {
                let trimmed = entry.trim();
                if let Ok(net) = trimmed.parse::<IpNet>() {
                    Ok(net)
                } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    Ok(IpNet::from(ip))
                } else {
                    Err(ConfigError::InvalidValue {
                        field: "auth.trusted_proxies".to_string(),
                        message: format!("invalid IP or CIDR entry \"{trimmed}\""),
                    })
                }
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_AUTH_SESSION_TTL_SECS..=MAX_AUTH_SESSION_TTL_SECS).contains(&self.session_ttl_secs)
        {
            return Err(ConfigError::InvalidValue {
                field: "auth.session_ttl_secs".to_string(),
                message: format!(
                    "must be between {MIN_AUTH_SESSION_TTL_SECS} and {MAX_AUTH_SESSION_TTL_SECS} seconds"
                ),
            });
        }

        for url in &self.external_urls {
            if !is_secure_auth_url(url) {
                return Err(ConfigError::InvalidValue {
                    field: "auth.external_urls".to_string(),
                    message: format!(
                        "url \"{url}\" must use https:// (or loopback http://localhost / 127.0.0.1 / [::1]) without userinfo"
                    ),
                });
            }
            if !self.cookie_secure && !is_loopback_auth_url(url) {
                return Err(ConfigError::InvalidValue {
                    field: "auth.cookie_secure".to_string(),
                    message: format!(
                        "cookie_secure = false is only permitted when all auth.external_urls are loopback (found \"{url}\")"
                    ),
                });
            }
        }

        let trusted = self.parsed_trusted_proxies()?;
        if !trusted.is_empty() && self.forwarded_hops == Some(0) {
            return Err(ConfigError::InvalidValue {
                field: "auth.forwarded_hops".to_string(),
                message: "forwarded_hops must be >= 1 when auth.trusted_proxies is set".to_string(),
            });
        }

        let mut provider_ids = BTreeSet::new();
        for provider in &self.oidc.providers {
            let id = provider.id.trim();
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ConfigError::InvalidValue {
                    field: "auth.oidc.providers.id".to_string(),
                    message: format!(
                        "provider id \"{}\" must be non-empty and use only ASCII letters, digits, '-' or '_'",
                        provider.id
                    ),
                });
            }
            if !provider_ids.insert(id.to_ascii_lowercase()) {
                return Err(ConfigError::InvalidValue {
                    field: "auth.oidc.providers.id".to_string(),
                    message: format!("duplicate OIDC provider id \"{id}\""),
                });
            }
            if !is_secure_auth_url(&provider.issuer) {
                return Err(ConfigError::InvalidValue {
                    field: "auth.oidc.providers.issuer".to_string(),
                    message: format!(
                        "provider \"{id}\" issuer \"{}\" must use https:// (or loopback http://) without userinfo",
                        provider.issuer
                    ),
                });
            }
            if provider.client_id.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "auth.oidc.providers.client_id".to_string(),
                    message: format!("provider \"{id}\" client_id must not be empty"),
                });
            }
            match provider.effective_redirect_url(&self.external_urls) {
                Some(url) if is_secure_auth_url(&url) => {}
                Some(url) => {
                    return Err(ConfigError::InvalidValue {
                        field: "auth.oidc.providers.redirect_url".to_string(),
                        message: format!(
                            "provider \"{id}\" redirect_url \"{url}\" must use https:// (or loopback http://) without userinfo"
                        ),
                    });
                }
                None => {
                    return Err(ConfigError::InvalidValue {
                        field: "auth.oidc.providers.redirect_url".to_string(),
                        message: format!(
                            "provider \"{id}\" needs redirect_url or at least one auth.external_urls entry"
                        ),
                    });
                }
            }
        }

        if let Some(ts) = &self.tailscale {
            if ts.tailnet.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "auth.tailscale.tailnet".to_string(),
                    message: "tailnet must not be empty".to_string(),
                });
            }
            if self.external_urls.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "auth.external_urls".to_string(),
                    message: "tailscale auth requires at least one auth.external_urls entry"
                        .to_string(),
                });
            }
            if ts.source == TailscaleSource::Header && trusted.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "auth.trusted_proxies".to_string(),
                    message: "tailscale source \"header\" requires non-empty auth.trusted_proxies"
                        .to_string(),
                });
            }
            if matches!(ts.source, TailscaleSource::LocalApi | TailscaleSource::Api)
                && !trusted.is_empty()
                && ts.forwarded_hops.unwrap_or(0) == 0
            {
                return Err(ConfigError::InvalidValue {
                    field: "auth.tailscale.forwarded_hops".to_string(),
                    message:
                        "forwarded_hops must be >= 1 when auth.trusted_proxies is set with local_api or api"
                            .to_string(),
                });
            }
            if !is_secure_auth_url(ts.effective_api_base_url()) {
                return Err(ConfigError::InvalidValue {
                    field: "auth.tailscale.api_base_url".to_string(),
                    message:
                        "api_base_url must use https:// (or loopback http://) without userinfo"
                            .to_string(),
                });
            }
        }

        let mut usernames = BTreeSet::new();
        for user in &self.bootstrap_users {
            let username = user.username.trim();
            if username.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "auth.bootstrap_users.username".to_string(),
                    message: "username must not be empty".to_string(),
                });
            }
            if username.eq_ignore_ascii_case("admin-token") {
                return Err(ConfigError::InvalidValue {
                    field: "auth.bootstrap_users.username".to_string(),
                    message: "username \"admin-token\" is reserved".to_string(),
                });
            }
            if !usernames.insert(username.to_ascii_lowercase()) {
                return Err(ConfigError::InvalidValue {
                    field: "auth.bootstrap_users.username".to_string(),
                    message: format!("duplicate bootstrap username \"{username}\""),
                });
            }
            match user.role.trim().to_ascii_lowercase().as_str() {
                "admin" | "viewer" => {}
                other => {
                    return Err(ConfigError::InvalidValue {
                        field: "auth.bootstrap_users.role".to_string(),
                        message: format!(
                            "bootstrap user \"{username}\" has invalid role \"{other}\" (expected admin or viewer)"
                        ),
                    });
                }
            }
            for ident in &user.identities {
                let method = ident.method.trim().to_ascii_lowercase();
                if method != "oidc" && method != "tailscale" {
                    return Err(ConfigError::InvalidValue {
                        field: "auth.bootstrap_users.identities.method".to_string(),
                        message: format!(
                            "bootstrap user \"{username}\" has invalid identity method \"{}\"",
                            ident.method
                        ),
                    });
                }
                if ident.subject.trim().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        field: "auth.bootstrap_users.identities.subject".to_string(),
                        message: format!(
                            "bootstrap user \"{username}\" identity subject must not be empty"
                        ),
                    });
                }
                if method == "oidc"
                    && ident
                        .issuer
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                {
                    return Err(ConfigError::InvalidValue {
                        field: "auth.bootstrap_users.identities.issuer".to_string(),
                        message: format!(
                            "bootstrap user \"{username}\" oidc identity requires issuer"
                        ),
                    });
                }
                if method == "tailscale"
                    && ident
                        .issuer
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_none()
                    && self
                        .tailscale
                        .as_ref()
                        .map(|t| t.tailnet.trim())
                        .filter(|s| !s.is_empty())
                        .is_none()
                {
                    return Err(ConfigError::InvalidValue {
                        field: "auth.bootstrap_users.identities.issuer".to_string(),
                        message: format!(
                            "bootstrap user \"{username}\" tailscale identity requires issuer or auth.tailscale.tailnet"
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}

fn format_toml_parse_error(input: &str, err: &toml::de::Error) -> String {
    let location = if let Some(span) = err.span() {
        let prefix = &input[..span.start.min(input.len())];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = prefix.rsplit('\n').next().map(|s| s.len() + 1).unwrap_or(1);
        format!("invalid TOML configuration at line {line}, column {col}")
    } else {
        "invalid TOML configuration".to_string()
    };
    if err.message().contains("is retired and rejected by policy") {
        format!("{location}: retired provider is disabled by policy")
    } else {
        location
    }
}

fn format_json_parse_error(err: &serde_json::Error) -> String {
    let location = format!(
        "invalid JSON configuration at line {}, column {}",
        err.line(),
        err.column()
    );
    if err
        .to_string()
        .contains("is retired and rejected by policy")
    {
        format!("{location}: retired provider is disabled by policy")
    } else {
        location
    }
}

fn parse_bool_env(name: &str, raw: &str) -> Result<bool, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(ConfigError::InvalidValue {
            field: name.to_string(),
            message: format!("expected boolean value, got \"{other}\""),
        }),
    }
}

fn get_non_empty<F: Fn(&str) -> Option<String>>(get: &F, name: &str) -> Option<String> {
    get(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_u64_env(name: &str, raw: &str) -> Result<u64, ConfigError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| ConfigError::InvalidValue {
            field: name.to_string(),
            message: format!("expected non-negative integer, got \"{raw}\""),
        })
}

fn parse_usize_env(name: &str, raw: &str) -> Result<usize, ConfigError> {
    raw.trim()
        .parse::<usize>()
        .map_err(|_| ConfigError::InvalidValue {
            field: name.to_string(),
            message: format!("expected non-negative integer, got \"{raw}\""),
        })
}

fn parse_provider_list_env(name: &str, raw: &str) -> Result<Vec<ProviderKind>, ConfigError> {
    let mut providers = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let provider: ProviderKind = serde_json::from_value(serde_json::Value::String(
            trimmed.to_string(),
        ))
        .map_err(|err| ConfigError::InvalidValue {
            field: name.to_string(),
            message: err.to_string(),
        })?;
        if !providers.contains(&provider) {
            providers.push(provider);
        }
    }
    if providers.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: name.to_string(),
            message:
                "expected at least one provider name; omit the variable to allow all providers"
                    .to_string(),
        });
    }
    Ok(providers)
}
