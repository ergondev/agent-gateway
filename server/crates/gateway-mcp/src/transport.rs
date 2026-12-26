use std::sync::Arc;
use std::time::Instant;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::header::{ALLOW, AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use gateway_core::{DrainController, McpConfig, McpPrincipal};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::acl::AclEvaluator;
use crate::audit::{emit_audit_event, AuditDecision, AuditEvent};
use crate::auth::TokenAuthenticator;
use crate::rate_limit::RateLimiter;
use crate::tools::{
    all_tool_definitions, validate_identifier, validate_model_name, AppIdParams, DryRunParams,
    EmptyParams, GatewayMcpBackend,
};

pub const HEADER_MCP_SESSION_ID: &str = "mcp-session-id";
pub const HEADER_MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26"];

pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;
pub const JSONRPC_UNAUTHENTICATED: i64 = -32001;
pub const JSONRPC_ACL_DENIED: i64 = -32003;
pub const JSONRPC_RATE_LIMITED: i64 = -32029;

struct McpServerInner {
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    max_body_bytes: usize,
    auth: TokenAuthenticator,
    acl: AclEvaluator,
    rate_limiter: RateLimiter,
    backend: Arc<dyn GatewayMcpBackend>,
    drain: DrainController,
}

/// Stateless Streamable HTTP MCP server enforcing host/origin/protocol validation, bearer auth,
/// per-principal rate limiting, 7-layer default-deny ACLs, and secret-safe audit logging.
#[derive(Clone)]
pub struct McpServer {
    inner: Arc<McpServerInner>,
}

impl McpServer {
    pub fn new(
        config: &McpConfig,
        backend: Arc<dyn GatewayMcpBackend>,
        drain: DrainController,
    ) -> Result<Self, String> {
        config.validate().map_err(|e| e.to_string())?;
        let auth = TokenAuthenticator::new(&config.tokens, config.rate_limit)?;
        let allowed_hosts = config
            .allowed_hosts
            .iter()
            .map(|h| normalize_host(h))
            .collect();
        let allowed_origins = config
            .allowed_origins
            .iter()
            .map(|o| normalize_origin(o))
            .collect();
        let acl = AclEvaluator::new(config.acl_rules.clone());

        Ok(Self {
            inner: Arc::new(McpServerInner {
                allowed_hosts,
                allowed_origins,
                max_body_bytes: config.max_body_bytes,
                auth,
                acl,
                rate_limiter: RateLimiter::new(),
                backend,
                drain,
            }),
        })
    }

    /// Builds an Axum router mounting `/mcp` with `POST` handled and `GET`/`DELETE` returning
    /// `405 Method Not Allowed` with `Allow: POST`.
    pub fn router(&self) -> Router {
        Router::new()
            .route(
                "/mcp",
                post(handle_post)
                    .get(handle_method_not_allowed)
                    .delete(handle_method_not_allowed),
            )
            .with_state(self.clone())
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    method: String,
    #[serde(default)]
    params: Option<Value>,
    #[serde(default)]
    id: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeParams {
    protocol_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

async fn handle_method_not_allowed() -> Response {
    let mut resp = jsonrpc_error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        Value::Null,
        JSONRPC_INVALID_REQUEST,
        "method not allowed; stateless Streamable HTTP MCP accepts POST only",
    );
    resp.headers_mut()
        .insert(ALLOW, HeaderValue::from_static("POST"));
    resp
}

async fn handle_post(State(server): State<McpServer>, headers: HeaderMap, body: Body) -> Response {
    let start = Instant::now();
    let inner = &server.inner;

    if !inner.drain.is_ready() {
        let mut resp = jsonrpc_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            Value::Null,
            JSONRPC_INTERNAL_ERROR,
            "server is draining",
        );
        if let Ok(val) = HeaderValue::from_str(&inner.drain.retry_after_secs().to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        return resp;
    }

    // Reject any stateful session header outright.
    if headers.contains_key(HEADER_MCP_SESSION_ID) {
        return jsonrpc_error_response(
            StatusCode::BAD_REQUEST,
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Mcp-Session-Id is not supported by stateless MCP server",
        );
    }

    // Strict Host header validation.
    let host_ok = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(normalize_host)
        .is_some_and(|h| !h.is_empty() && inner.allowed_hosts.contains(&h));
    if !host_ok {
        emit_audit_event(AuditEvent {
            principal: None,
            method: "http_preflight",
            tool: None,
            target: Some("host"),
            decision: AuditDecision::Deny,
            matched_rule: Some("allowed_hosts"),
            status_code: StatusCode::FORBIDDEN.as_u16(),
            duration_ms: start.elapsed().as_millis() as u64,
        });
        return jsonrpc_error_response(
            StatusCode::FORBIDDEN,
            Value::Null,
            JSONRPC_ACL_DENIED,
            "forbidden host",
        );
    }

    // Strict Origin header validation when present.
    if let Some(origin_val) = headers.get(ORIGIN) {
        let origin_ok = origin_val
            .to_str()
            .ok()
            .map(normalize_origin)
            .is_some_and(|o| !o.is_empty() && inner.allowed_origins.contains(&o));
        if !origin_ok {
            emit_audit_event(AuditEvent {
                principal: None,
                method: "http_preflight",
                tool: None,
                target: Some("origin"),
                decision: AuditDecision::Deny,
                matched_rule: Some("allowed_origins"),
                status_code: StatusCode::FORBIDDEN.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            return jsonrpc_error_response(
                StatusCode::FORBIDDEN,
                Value::Null,
                JSONRPC_ACL_DENIED,
                "forbidden origin",
            );
        }
    }

    // Strict MCP-Protocol-Version header validation when present.
    if let Some(proto_val) = headers.get(HEADER_MCP_PROTOCOL_VERSION) {
        let valid = proto_val
            .to_str()
            .ok()
            .is_some_and(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(&v.trim()));
        if !valid {
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "unsupported MCP-Protocol-Version",
            );
        }
    }

    // Bearer authentication (constant-time SHA-256 verification).
    let auth_header = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    let Some(authenticated) = inner.auth.authenticate(auth_header) else {
        emit_audit_event(AuditEvent {
            principal: None,
            method: "auth",
            tool: None,
            target: None,
            decision: AuditDecision::Unauthenticated,
            matched_rule: None,
            status_code: StatusCode::UNAUTHORIZED.as_u16(),
            duration_ms: start.elapsed().as_millis() as u64,
        });
        return jsonrpc_error_response(
            StatusCode::UNAUTHORIZED,
            Value::Null,
            JSONRPC_UNAUTHENTICATED,
            "unauthenticated",
        );
    };
    let principal = &authenticated.principal;

    // Per-principal rate limiting.
    if let Err(retry_after) = inner
        .rate_limiter
        .check(&principal.token_id, &authenticated.rate_limit)
    {
        emit_audit_event(AuditEvent {
            principal: Some(principal),
            method: "rate_limit",
            tool: None,
            target: None,
            decision: AuditDecision::RateLimited,
            matched_rule: None,
            status_code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
            duration_ms: start.elapsed().as_millis() as u64,
        });
        let mut resp = jsonrpc_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            Value::Null,
            JSONRPC_RATE_LIMITED,
            "rate limit exceeded",
        );
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        return resp;
    }

    // Reject non-JSON Content-Type.
    if !is_json_content_type(&headers) {
        return jsonrpc_error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Content-Type must be application/json",
        );
    }

    // Enforce operator-configured max_body_bytes.
    let bytes = match to_bytes(body, inner.max_body_bytes).await {
        Ok(b) => b,
        Err(_) => {
            return jsonrpc_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "request body exceeds configured max_body_bytes",
            );
        }
    };

    let rpc: JsonRpcRequest = match serde_json::from_slice(&bytes) {
        Ok(req) => req,
        Err(_) => {
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                JSONRPC_PARSE_ERROR,
                "invalid JSON",
            );
        }
    };

    let id = rpc.id.clone().unwrap_or(Value::Null);
    if rpc.jsonrpc != "2.0" || rpc.method.trim().is_empty() {
        return jsonrpc_error_response(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON-RPC 2.0 request",
        );
    }

    match rpc.method.as_str() {
        "initialize" => handle_initialize(principal, id, rpc.params, start),
        "notifications/initialized" => {
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "notifications/initialized",
                tool: None,
                target: None,
                decision: AuditDecision::Allow,
                matched_rule: None,
                status_code: StatusCode::ACCEPTED.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            StatusCode::ACCEPTED.into_response()
        }
        "ping" => {
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "ping",
                tool: None,
                target: None,
                decision: AuditDecision::Allow,
                matched_rule: None,
                status_code: StatusCode::OK.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            jsonrpc_ok_response(id, json!({}))
        }
        "tools/list" => {
            let tools: Vec<_> = all_tool_definitions()
                .into_iter()
                .filter(|t| inner.acl.can_see_tool(principal, t.name))
                .collect();
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "tools/list",
                tool: None,
                target: None,
                decision: AuditDecision::Allow,
                matched_rule: None,
                status_code: StatusCode::OK.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            jsonrpc_ok_response(id, json!({ "tools": tools }))
        }
        "tools/call" => handle_tool_call(inner, principal, id, rpc.params, start).await,
        _ => {
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: &rpc.method,
                tool: None,
                target: None,
                decision: AuditDecision::Deny,
                matched_rule: Some("method_not_found"),
                status_code: StatusCode::OK.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            jsonrpc_error_response(
                StatusCode::OK,
                id,
                JSONRPC_METHOD_NOT_FOUND,
                "method not found",
            )
        }
    }
}

fn handle_initialize(
    principal: &McpPrincipal,
    id: Value,
    params: Option<Value>,
    start: Instant,
) -> Response {
    let parsed: InitializeParams = match params
        .ok_or(())
        .and_then(|v| serde_json::from_value(v).map_err(|_| ()))
    {
        Ok(p) => p,
        Err(()) => {
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                id,
                JSONRPC_INVALID_PARAMS,
                "invalid initialize params",
            );
        }
    };

    if !SUPPORTED_PROTOCOL_VERSIONS.contains(&parsed.protocol_version.as_str()) {
        return jsonrpc_error_response(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_PARAMS,
            "unsupported protocolVersion",
        );
    }

    emit_audit_event(AuditEvent {
        principal: Some(principal),
        method: "initialize",
        tool: None,
        target: None,
        decision: AuditDecision::Allow,
        matched_rule: None,
        status_code: StatusCode::OK.as_u16(),
        duration_ms: start.elapsed().as_millis() as u64,
    });

    jsonrpc_ok_response(
        id,
        json!({
            "protocolVersion": parsed.protocol_version,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "agent-gateway",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
    )
}

async fn handle_tool_call(
    inner: &McpServerInner,
    principal: &McpPrincipal,
    id: Value,
    params: Option<Value>,
    start: Instant,
) -> Response {
    let call: ToolCallParams = match params
        .ok_or(())
        .and_then(|v| serde_json::from_value(v).map_err(|_| ()))
    {
        Ok(p) => p,
        Err(()) => {
            return jsonrpc_error_response(
                StatusCode::OK,
                id,
                JSONRPC_INVALID_PARAMS,
                "invalid tools/call params",
            );
        }
    };
    let args = call.arguments.unwrap_or_else(|| json!({}));

    match call.name.as_str() {
        "gateway_status" => {
            if serde_json::from_value::<EmptyParams>(args).is_err() {
                return jsonrpc_error_response(
                    StatusCode::OK,
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "invalid arguments for gateway_status",
                );
            }
            let target = "gateway:global";
            if let Some(resp) = check_acl(inner, principal, &id, "gateway_status", target, start) {
                return resp;
            }
            match inner.backend.status().await {
                Ok(view) => {
                    emit_allow(principal, "gateway_status", target, inner, start);
                    tool_result_ok(id, &view)
                }
                Err(msg) => tool_internal_error(id, &msg),
            }
        }
        "gateway_list_providers" => {
            if serde_json::from_value::<EmptyParams>(args).is_err() {
                return jsonrpc_error_response(
                    StatusCode::OK,
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "invalid arguments for gateway_list_providers",
                );
            }
            if !inner.acl.can_see_tool(principal, "gateway_list_providers") {
                emit_audit_event(AuditEvent {
                    principal: Some(principal),
                    method: "tools/call",
                    tool: Some("gateway_list_providers"),
                    target: Some("provider:*"),
                    decision: AuditDecision::Deny,
                    matched_rule: Some("default_deny"),
                    status_code: StatusCode::FORBIDDEN.as_u16(),
                    duration_ms: start.elapsed().as_millis() as u64,
                });
                return jsonrpc_error_response(
                    StatusCode::FORBIDDEN,
                    id,
                    JSONRPC_ACL_DENIED,
                    "acl denied",
                );
            }
            match inner.backend.list_providers().await {
                Ok(items) => {
                    let filtered: Vec<_> = items
                        .into_iter()
                        .filter(|p| {
                            let target = format!("provider:{}", p.name);
                            inner
                                .acl
                                .evaluate(principal, "gateway_list_providers", &target)
                                .allowed
                        })
                        .collect();
                    emit_allow(
                        principal,
                        "gateway_list_providers",
                        "provider:*",
                        inner,
                        start,
                    );
                    tool_result_ok(id, &json!({ "providers": filtered }))
                }
                Err(msg) => tool_internal_error(id, &msg),
            }
        }
        "gateway_list_pools" => {
            if serde_json::from_value::<EmptyParams>(args).is_err() {
                return jsonrpc_error_response(
                    StatusCode::OK,
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "invalid arguments for gateway_list_pools",
                );
            }
            if !inner.acl.can_see_tool(principal, "gateway_list_pools") {
                emit_audit_event(AuditEvent {
                    principal: Some(principal),
                    method: "tools/call",
                    tool: Some("gateway_list_pools"),
                    target: Some("pool:*"),
                    decision: AuditDecision::Deny,
                    matched_rule: Some("default_deny"),
                    status_code: StatusCode::FORBIDDEN.as_u16(),
                    duration_ms: start.elapsed().as_millis() as u64,
                });
                return jsonrpc_error_response(
                    StatusCode::FORBIDDEN,
                    id,
                    JSONRPC_ACL_DENIED,
                    "acl denied",
                );
            }
            match inner.backend.list_pools().await {
                Ok(items) => {
                    let filtered: Vec<_> = items
                        .into_iter()
                        .filter(|p| {
                            let target = format!("pool:{}", p.name);
                            inner
                                .acl
                                .evaluate(principal, "gateway_list_pools", &target)
                                .allowed
                        })
                        .collect();
                    emit_allow(principal, "gateway_list_pools", "pool:*", inner, start);
                    tool_result_ok(id, &json!({ "pools": filtered }))
                }
                Err(msg) => tool_internal_error(id, &msg),
            }
        }
        "gateway_get_app_policy" => {
            let params: AppIdParams = match serde_json::from_value(args) {
                Ok(p) => p,
                Err(_) => {
                    return jsonrpc_error_response(
                        StatusCode::OK,
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "invalid arguments for gateway_get_app_policy",
                    );
                }
            };
            if let Err(err) = validate_identifier(&params.app_id) {
                return jsonrpc_error_response(StatusCode::OK, id, JSONRPC_INVALID_PARAMS, &err);
            }
            let target = format!("app:{}", params.app_id);
            if let Some(resp) = check_acl(
                inner,
                principal,
                &id,
                "gateway_get_app_policy",
                &target,
                start,
            ) {
                return resp;
            }
            match inner.backend.get_app_policy(&params.app_id).await {
                Ok(view) => {
                    emit_allow(principal, "gateway_get_app_policy", &target, inner, start);
                    tool_result_ok(id, &json!({ "policy": view }))
                }
                Err(msg) => tool_internal_error(id, &msg),
            }
        }
        "gateway_get_usage" => {
            let params: AppIdParams = match serde_json::from_value(args) {
                Ok(p) => p,
                Err(_) => {
                    return jsonrpc_error_response(
                        StatusCode::OK,
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "invalid arguments for gateway_get_usage",
                    );
                }
            };
            if let Err(err) = validate_identifier(&params.app_id) {
                return jsonrpc_error_response(StatusCode::OK, id, JSONRPC_INVALID_PARAMS, &err);
            }
            let target = format!("app:{}", params.app_id);
            if let Some(resp) =
                check_acl(inner, principal, &id, "gateway_get_usage", &target, start)
            {
                return resp;
            }
            match inner.backend.get_usage(&params.app_id).await {
                Ok(view) => {
                    emit_allow(principal, "gateway_get_usage", &target, inner, start);
                    tool_result_ok(id, &view)
                }
                Err(msg) => tool_internal_error(id, &msg),
            }
        }
        "gateway_dry_run" => {
            let params: DryRunParams = match serde_json::from_value(args) {
                Ok(p) => p,
                Err(_) => {
                    return jsonrpc_error_response(
                        StatusCode::OK,
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "invalid arguments for gateway_dry_run",
                    );
                }
            };
            if let Err(err) = validate_identifier(&params.app_id)
                .and_then(|_| validate_identifier(&params.provider))
                .and_then(|_| validate_model_name(&params.model))
            {
                return jsonrpc_error_response(StatusCode::OK, id, JSONRPC_INVALID_PARAMS, &err);
            }
            let target = format!("app:{}", params.app_id);
            if let Some(resp) = check_acl(inner, principal, &id, "gateway_dry_run", &target, start)
            {
                return resp;
            }
            match inner.backend.dry_run(params).await {
                Ok(view) => {
                    emit_allow(principal, "gateway_dry_run", &target, inner, start);
                    tool_result_ok(id, &view)
                }
                Err(msg) => tool_internal_error(id, &msg),
            }
        }
        _ => jsonrpc_error_response(StatusCode::OK, id, JSONRPC_METHOD_NOT_FOUND, "unknown tool"),
    }
}

fn check_acl(
    inner: &McpServerInner,
    principal: &McpPrincipal,
    id: &Value,
    tool: &str,
    target: &str,
    start: Instant,
) -> Option<Response> {
    let decision = inner.acl.evaluate(principal, tool, target);
    if decision.allowed {
        return None;
    }
    emit_audit_event(AuditEvent {
        principal: Some(principal),
        method: "tools/call",
        tool: Some(tool),
        target: Some(target),
        decision: AuditDecision::Deny,
        matched_rule: decision.matched_rule.as_deref(),
        status_code: StatusCode::FORBIDDEN.as_u16(),
        duration_ms: start.elapsed().as_millis() as u64,
    });
    Some(jsonrpc_error_response(
        StatusCode::FORBIDDEN,
        id.clone(),
        JSONRPC_ACL_DENIED,
        "acl denied",
    ))
}

fn emit_allow(
    principal: &McpPrincipal,
    tool: &str,
    target: &str,
    inner: &McpServerInner,
    start: Instant,
) {
    let decision = inner.acl.evaluate(principal, tool, target);
    emit_audit_event(AuditEvent {
        principal: Some(principal),
        method: "tools/call",
        tool: Some(tool),
        target: Some(target),
        decision: AuditDecision::Allow,
        matched_rule: decision.matched_rule.as_deref(),
        status_code: StatusCode::OK.as_u16(),
        duration_ms: start.elapsed().as_millis() as u64,
    });
}

fn tool_result_ok<T: serde::Serialize>(id: Value, value: &T) -> Response {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    let structured = serde_json::to_value(value).unwrap_or(Value::Null);
    jsonrpc_ok_response(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false
        }),
    )
}

fn tool_internal_error(id: Value, message: &str) -> Response {
    jsonrpc_error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        id,
        JSONRPC_INTERNAL_ERROR,
        message,
    )
}

fn jsonrpc_ok_response(id: Value, result: Value) -> Response {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
    .unwrap_or_default();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn jsonrpc_error_response(status: StatusCode, id: Value, code: i64, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    }))
    .unwrap_or_default();
    let mut resp = (status, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// Normalizes a Host header value by lowercasing and stripping an optional port.
/// Handles bracketed IPv6 literals such as `[::1]:8080`.
fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((addr, _)) = rest.split_once(']') {
            return format!("[{addr}]");
        }
        return trimmed;
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            host.to_string()
        }
        _ => trimmed,
    }
}

fn normalize_origin(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}
