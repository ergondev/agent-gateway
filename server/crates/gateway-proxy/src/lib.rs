#![forbid(unsafe_code)]

pub mod cloud_auth;
pub mod error;
pub mod failover;
pub mod passthrough;
pub mod sse;
pub mod ssrf;
pub mod translate;

pub use cloud_auth::{
    format_amz_datetime, sign_bedrock_request, BedrockCredentials, CloudAuthHook,
    CloudflareAiGatewayAuth, CloudflareProviderAuthHeader, StaticVertexTokenProvider,
    VertexTokenProvider,
};
pub use error::ProxyError;
pub use failover::{
    should_failover_status, CooldownPolicy, CooldownTracker, DEFAULT_COOLDOWN_5XX,
    DEFAULT_COOLDOWN_RATE_LIMIT, DEFAULT_MAX_RETRY_AFTER, DEFAULT_MIN_RETRY_AFTER,
};
pub use passthrough::{
    build_upstream_headers, build_upstream_url, check_caller_auth_headers,
    inspect_request_body_json, validate_gemini_model_id, validate_gemini_model_path,
    DirectHttpProxy, ProxyRequest, ProxyResponse, ProxyResponseBody, DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_READ_TIMEOUT, HEADER_ALLOWLIST,
    HEADER_GATEWAY_TRANSLATE, HEADER_GATEWAY_UPSTREAM,
};
pub use sse::{
    SseInspectingStream, SseInspectionStats, SseInspector, SseStreamMetrics, TokenUsage,
};
pub use ssrf::{
    is_blocked_ip, is_local_or_private_host, is_loopback_host, validate_upstream_url,
    SsrfDnsResolver,
};
pub use translate::{
    check_translation_allowed, translate_request, translate_response, validate_translation_request,
    ApiDialect,
};
