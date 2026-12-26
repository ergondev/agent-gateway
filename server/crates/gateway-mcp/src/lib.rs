#![forbid(unsafe_code)]

pub mod acl;
pub mod audit;
pub mod auth;
pub mod rate_limit;
pub mod tools;
pub mod transport;

pub use acl::{matches_pattern, matches_pod, AclDecision, AclEvaluator};
pub use audit::{emit_audit_event, AuditDecision, AuditEvent};
pub use auth::{AuthenticatedPrincipal, TokenAuthenticator};
pub use gateway_core::{
    McpAclEffect as AclEffect, McpAclRule as AclRule, McpConfig, McpPrincipal, McpRateLimitConfig,
    McpTokenRecord, McpTrustZone as TrustZone,
};
pub use rate_limit::RateLimiter;
pub use tools::{
    all_tool_definitions, validate_identifier, AppIdParams, AppPolicyView, AppUsageView,
    DryRunParams, DryRunView, EmptyParams, GatewayMcpBackend, GatewayStatusView, PoolSummaryView,
    ProviderMetaView, ToolDefinition,
};
pub use transport::{
    McpServer, HEADER_MCP_PROTOCOL_VERSION, HEADER_MCP_SESSION_ID, JSONRPC_ACL_DENIED,
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_RATE_LIMITED, JSONRPC_UNAUTHENTICATED,
    SUPPORTED_PROTOCOL_VERSIONS,
};
