#![forbid(unsafe_code)]

pub mod config;
pub mod drain;
pub mod error;
pub mod guard;
pub mod metrics;

pub use config::{
    CredentialKind, GatewayConfig, ProviderKind, Track, UpstreamConfig, DEFAULT_ADMIN_UI_ENABLED,
    DEFAULT_BIND_ADDR, DEFAULT_DRAIN_DELAY_SECS, DEFAULT_DRAIN_INFLIGHT_SECS,
    DEFAULT_RETRY_AFTER_SECS, DEFAULT_SHUTDOWN_GRACE_SECS,
};
pub use drain::{DrainController, DrainPhase, InflightGuard};
pub use error::{ConfigError, GuardError};
pub use guard::{
    assert_direct_http_allowed, assert_oauth_track_allowed, is_retired_provider,
    looks_like_oauth_credential, looks_like_paid_api_key, redact_secrets, OAuthGuardInput,
    OAUTH_TOKEN_PREFIXES, PAID_API_KEY_PREFIXES, RETIRED_PROVIDERS,
};
pub use metrics::{
    normalize_http_method, MetricsRegistry, METRIC_DRAIN_PHASE, METRIC_GUARD_REJECTIONS_TOTAL,
    METRIC_INFLIGHT_REQUESTS, METRIC_NAMES, METRIC_READY, METRIC_REQUESTS_TOTAL,
    METRIC_REQUEST_DURATION_SECONDS, METRIC_STREAM_ERRORS_TOTAL, METRIC_UPSTREAMS_CONFIGURED,
    PROMETHEUS_CONTENT_TYPE,
};
