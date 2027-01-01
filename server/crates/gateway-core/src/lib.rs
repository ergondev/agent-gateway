#![forbid(unsafe_code)]

pub mod attribution;
pub mod auth;
pub mod config;
pub mod drain;
pub mod error;
pub mod guard;
pub mod metrics;
pub mod model_policy;
pub mod net;
pub mod route_class;

pub use attribution::{
    sanitize_attribution_value, validate_app_name, validate_default_project, AttributionError,
    ProjectAttributionSource, RequestAttribution, HEADER_GATEWAY_AGENT, HEADER_GATEWAY_ISSUE,
    HEADER_GATEWAY_PROJECT, HEADER_GATEWAY_SESSION, MAX_APP_NAME_LEN, MAX_ATTRIBUTION_LEN,
};
pub use auth::{
    has_valid_app_token_shape, hash_token, parse_bearer_token, verify_admin_token,
    verify_app_token_hashes, verify_token_hash, AdminAuthResult, AdminToken, AppToken, TokenHash,
    TokenVerification, APP_TOKEN_PREFIX, APP_TOKEN_RANDOM_BYTES, DEFAULT_ROTATION_OVERLAP_SECS,
    ENV_GATEWAY_ADMIN_TOKEN,
};

pub use config::{
    is_secure_auth_url, AuthConfig, BootstrapIdentityConfig, BootstrapUserConfig, ClassBConfig,
    ConnectProxySettings, ConnectTargetSetting, CredentialKind, EfficiencyConfig,
    EfficiencyWeights, GatewayConfig, LimitsConfig, McpAclEffect, McpAclRule, McpConfig,
    McpPrincipal, McpRateLimitConfig, McpTokenRecord, McpTrustZone, OidcAuthConfig,
    OidcProviderConfig, ProviderKind, TailscaleAuthConfig, TailscaleSource, Track, UpstreamConfig,
    VoiceConfig, VoiceLimitsConfig, VoiceRouteConfig, DEFAULT_ADMIN_UI_ENABLED,
    DEFAULT_AUTH_SESSION_TTL_SECS, DEFAULT_BIND_ADDR, DEFAULT_DRAIN_DELAY_SECS,
    DEFAULT_DRAIN_INFLIGHT_SECS, DEFAULT_EFFICIENCY_COST_WEIGHT, DEFAULT_EFFICIENCY_QUALITY_WEIGHT,
    DEFAULT_EFFICIENCY_REFERENCE_COST_USD_MICROS, DEFAULT_EFFICIENCY_REFERENCE_LATENCY_MS,
    DEFAULT_EFFICIENCY_REWORK_PENALTY, DEFAULT_EFFICIENCY_SPEED_WEIGHT,
    DEFAULT_EFFICIENCY_WINDOW_DAYS, DEFAULT_RETRY_AFTER_SECS, DEFAULT_SHUTDOWN_GRACE_SECS,
    DEFAULT_TAILSCALE_API_BASE_URL, DEFAULT_TAILSCALE_CACHE_TTL_SECS,
    DEFAULT_TAILSCALE_MAX_STALE_SECS, DEFAULT_TAILSCALE_OAUTH_CLIENT_ID_ENV,
    DEFAULT_TAILSCALE_OAUTH_CLIENT_SECRET_ENV, DEFAULT_TAILSCALE_SOCKET, MAX_AUTH_SESSION_TTL_SECS,
    MIN_AUTH_SESSION_TTL_SECS,
};
pub use drain::{DrainController, DrainPhase, InflightGuard};
pub use error::{ConfigError, GuardError};
pub use guard::{
    assert_direct_http_allowed, assert_oauth_track_allowed, contains_foreign_oauth_credential,
    contains_oauth_credential, is_oauth_host, is_oauth_token_value, is_retired_provider,
    looks_like_oauth_credential, looks_like_paid_api_key, percent_decode_fully,
    percent_decode_once, redact_secrets, OAuthGuardInput, OAUTH_TOKEN_PREFIXES,
    PAID_API_KEY_PREFIXES, RETIRED_PROVIDERS,
};
pub use metrics::{
    normalize_http_method, MetricsRegistry, METRIC_DRAIN_PHASE, METRIC_EFFICIENCY_OUTCOMES_TOTAL,
    METRIC_GUARD_REJECTIONS_TOTAL, METRIC_INFLIGHT_REQUESTS, METRIC_NAMES,
    METRIC_PROJECT_ATTRIBUTION_TOTAL, METRIC_READY, METRIC_REQUESTS_TOTAL,
    METRIC_REQUEST_DURATION_SECONDS, METRIC_STREAM_ERRORS_TOTAL, METRIC_UPSTREAMS_CONFIGURED,
    PROMETHEUS_CONTENT_TYPE,
};
pub use model_policy::{validate_model_patterns, ModelPolicyMode, ParseModelPolicyModeError};
pub use net::{
    address_scope, check_upstream_url, is_localhost_name, is_metadata_hostname, AddressScope,
    UpstreamUrlError,
};
pub use route_class::{RouteClass, UnsafePath};
