#![forbid(unsafe_code)]

mod admission;
pub mod cloud_auth;
pub mod error;
pub mod failover;
mod inspect;
pub mod passthrough;
mod payload;
mod pump;
mod redact;
pub mod sse;
pub mod ssrf;
pub mod translate;

pub use admission::{Caller, ProxyPermit};
pub use cloud_auth::{
    format_amz_datetime, sign_bedrock_request, BedrockCredentials, CloudAuthHook,
    CloudflareAiGatewayAuth, CloudflareProviderAuthHeader, StaticVertexTokenProvider,
    VertexTokenProvider,
};
pub use error::ProxyError;
pub use failover::{
    should_failover_status, AppCooldowns, CooldownPolicy, CooldownTracker, DEFAULT_COOLDOWN_5XX,
    DEFAULT_COOLDOWN_RATE_LIMIT, DEFAULT_MAX_RETRY_AFTER, DEFAULT_MIN_RETRY_AFTER,
    MAX_COOLDOWN_ENTRIES,
};
pub use inspect::{inspect_request_body_json, RequestBodyInspection};
pub use passthrough::{
    build_upstream_headers, build_upstream_url, check_caller_auth_headers,
    validate_gemini_model_id, validate_gemini_model_path, DirectHttpProxy, ProxyRequest,
    ProxyResponse, ProxyResponseBody, HEADER_ALLOWLIST, HEADER_GATEWAY_TRANSLATE,
    HEADER_GATEWAY_UPSTREAM,
};
pub use payload::extract_usage;
pub use pump::ByteStream;
pub use sse::{SseInspectionStats, SseInspector, SseStreamMetrics, TokenUsage};
pub use ssrf::{is_blocked_ip, validate_upstream_url, SsrfDnsResolver};
pub use translate::{check_translation_allowed, translate_request, translate_response, ApiDialect};
