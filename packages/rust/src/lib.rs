#![forbid(unsafe_code)]

pub mod adapters;
pub mod cli_process;
pub mod client;
pub mod contract;
pub mod errors;
pub mod events;
pub mod messages;
pub mod oauth_guard;
pub mod sse;
pub mod usage;

pub use adapters::{
    AgyCliAdapter, AgyCliAdapterOptions, ByteStream, ClaudeCliAdapter, ClaudeCliAdapterOptions,
    CodexCliAdapter, CodexCliAdapterOptions, GrokCliAdapter, GrokCliAdapterOptions, HttpApiAdapter,
    HttpApiAdapterOptions, HttpProtocolDialect, HttpProviderEndpointConfig, HttpRequest,
    HttpResponse, HttpTransport, ReqwestTransport, DEFAULT_MAX_ERROR_BODY_BYTES,
    DEFAULT_MAX_TOOL_ARGS_BYTES,
};
pub use cli_process::{
    build_child_env, validate_cli_model_name, CliAdapterCommonOptions, DEFAULT_KILL_GRACE_MS,
    DEFAULT_MAX_CLI_LINE_BYTES, DEFAULT_MAX_CLI_STDERR_BYTES,
};
pub use client::{collect_inference_response, AgentGatewayClient, AgentGatewayClientConfig};
pub use contract::{
    system_clock, AuthMode, BoxFuture, Clock, FinishReason, GatewayAdapter, InferenceMessage,
    InferenceRequest, InferenceResponse, JsonSchemaFormat, MessageContent, MessageContentPart,
    MessageRole, PartialUsageMetrics, ProviderId, ReasoningEffort, RequestMetadata, ResponseFormat,
    TimingMetrics, ToolCall, ToolDefinition, UsageMetrics,
};
pub use errors::{
    classify_http_status, normalize_error_message, redact_gateway_error, redact_secrets,
    ErrorContext, GatewayClientError, GatewayErrorCode,
};
pub use events::{
    DoneEvent, ErrorEvent, EventFactory, EventStream, StartEvent, StreamEvent, TextDeltaEvent,
    ThinkingDeltaEvent, ToolCallDeltaEvent, ToolCallEvent, UsageEvent,
};
pub use messages::{
    build_single_prompt, content_to_plain_text, is_retired_provider, normalize_messages,
    safe_parse_json, validate_inference_request, NormalizedMessages,
};
pub use oauth_guard::{
    assert_direct_http_allowed, looks_like_oauth_credential, OAuthGuardInput, OAUTH_TOKEN_PREFIXES,
};
pub use sse::{
    SseMessage, SseParseOptions, SseParser, DEFAULT_MAX_SSE_EVENT_BYTES, DEFAULT_MAX_SSE_LINE_BYTES,
};
pub use usage::{compute_cost_usd_micros, merge_usage, usd_to_micros, ModelPricing};
