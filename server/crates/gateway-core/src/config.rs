use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{ConfigError, GuardError};
use crate::guard::{
    assert_direct_http_allowed, assert_oauth_track_allowed, is_retired_provider, redact_secrets,
    OAuthGuardInput,
};

pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";
pub const DEFAULT_ADMIN_UI_ENABLED: bool = false;
pub const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 30;
pub const DEFAULT_DRAIN_DELAY_SECS: u64 = 5;
pub const DEFAULT_DRAIN_INFLIGHT_SECS: u64 = 20;
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Track {
    DirectHttp,
    #[serde(rename = "oauth_official_sdk_cli")]
    OAuthOfficialSdkCli,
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
        if self.name.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "upstreams.name".to_string(),
                message: "upstream name must not be empty".to_string(),
            });
        }

        if let Some(base_url) = self.base_url.as_deref() {
            validate_base_url(self.provider, base_url)?;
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
    pub upstreams: Vec<UpstreamConfig>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            admin_ui_enabled: default_admin_ui_enabled(),
            shutdown_grace_secs: default_shutdown_grace_secs(),
            drain_delay_secs: default_drain_delay_secs(),
            drain_inflight_secs: default_drain_inflight_secs(),
            retry_after_secs: default_retry_after_secs(),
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

        let mut names = BTreeSet::new();
        for upstream in &self.upstreams {
            upstream.validate()?;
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

fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let unbracketed = lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&lower);
    unbracketed == "localhost" || unbracketed == "127.0.0.1" || unbracketed == "::1"
}

fn validate_base_url(provider: ProviderKind, raw_url: &str) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(raw_url).map_err(|_| ConfigError::InvalidValue {
        field: "upstreams.base_url".to_string(),
        message: "invalid URL".to_string(),
    })?;
    let host = parsed.host_str().unwrap_or("");
    if is_retired_provider(host) {
        return Err(ConfigError::GuardViolation {
            upstream: provider.as_str().to_string(),
            source: GuardError::RetiredProvider {
                provider: provider.as_str().to_string(),
                message: "Kimi and Moonshot hosts are retired and rejected by policy.".to_string(),
            },
        });
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            if matches!(provider, ProviderKind::LocalLlm | ProviderKind::Basalt)
                || is_loopback_host(host)
            {
                Ok(())
            } else {
                Err(ConfigError::InvalidValue {
                    field: "upstreams.base_url".to_string(),
                    message: "remote base_url must use https://".to_string(),
                })
            }
        }
        _ => Err(ConfigError::InvalidValue {
            field: "upstreams.base_url".to_string(),
            message: "base_url scheme must be https (or http for local/loopback upstreams)"
                .to_string(),
        }),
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

fn parse_u64_env(name: &str, raw: &str) -> Result<u64, ConfigError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| ConfigError::InvalidValue {
            field: name.to_string(),
            message: format!("expected non-negative integer, got \"{raw}\""),
        })
}
