use std::sync::Arc;
use std::time::Instant;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::header::{
    ALLOW, AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use gateway_core::{DrainController, DrainPhase, McpConfig, McpPrincipal};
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
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[DEFAULT_PROTOCOL_VERSION];

pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;
pub const JSONRPC_UNAUTHENTICATED: i64 = -32001;
pub const JSONRPC_ACL_DENIED: i64 = -32003;
pub const JSONRPC_RATE_LIMITED: i64 = -32029;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHost {
    host: String,
    port: Option<u16>,
}

struct McpServerInner {
    allowed_hosts: Vec<ParsedHost>,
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
        let mut allowed_hosts = Vec::with_capacity(config.allowed_hosts.len());
        for h in &config.allowed_hosts {
            let parsed = parse_host_authority(h)
                .ok_or_else(|| format!("invalid allowed_hosts entry \"{h}\""))?;
            allowed_hosts.push(parsed);
        }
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

    /// Builds an Axum router mounting `/mcp` with `POST` handled and all other methods returning
    /// `405 Method Not Allowed` with `Allow: POST`.
    pub fn router(&self) -> Router {
        Router::new()
            .route(
                "/mcp",
                post(handle_post).fallback(handle_method_not_allowed),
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
    #[serde(default, rename = "_meta")]
    _meta: Option<Value>,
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

async fn handle_post(
    State(server): State<McpServer>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let start = Instant::now();
    let inner = &server.inner;

    if matches!(
        inner.drain.phase(),
        DrainPhase::DrainingInflight | DrainPhase::Stopped
    ) {
        emit_audit_event(AuditEvent {
            principal: None,
            method: "http_preflight",
            tool: None,
            target: Some("draining"),
            decision: AuditDecision::Error,
            matched_rule: Some("draining"),
            status_code: StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            duration_ms: start.elapsed().as_millis() as u64,
        });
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
        emit_audit_event(AuditEvent {
            principal: None,
            method: "http_preflight",
            tool: None,
            target: Some("mcp_session_id"),
            decision: AuditDecision::Deny,
            matched_rule: Some("stateless_only"),
            status_code: StatusCode::BAD_REQUEST.as_u16(),
            duration_ms: start.elapsed().as_millis() as u64,
        });
        return jsonrpc_error_response(
            StatusCode::BAD_REQUEST,
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Mcp-Session-Id is not supported by stateless MCP server",
        );
    }

    // Strict Host / HTTP/2 :authority validation.
    let host_ok = validate_request_host(&headers, &uri, &inner.allowed_hosts);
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
            emit_audit_event(AuditEvent {
                principal: None,
                method: "http_preflight",
                tool: None,
                target: Some("mcp_protocol_version"),
                decision: AuditDecision::Deny,
                matched_rule: Some("unsupported_protocol_version"),
                status_code: StatusCode::BAD_REQUEST.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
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
        let mut resp = jsonrpc_error_response(
            StatusCode::UNAUTHORIZED,
            Value::Null,
            JSONRPC_UNAUTHENTICATED,
            "unauthenticated",
        );
        resp.headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return resp;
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
        emit_audit_event(AuditEvent {
            principal: Some(principal),
            method: "http_preflight",
            tool: None,
            target: Some("content_type"),
            decision: AuditDecision::Deny,
            matched_rule: Some("unsupported_media_type"),
            status_code: StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16(),
            duration_ms: start.elapsed().as_millis() as u64,
        });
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
        Err(err) => {
            let is_too_large = is_body_length_limit_error(&err);
            let (status, rule, msg) = if is_too_large {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "max_body_bytes",
                    "request body exceeds configured max_body_bytes",
                )
            } else {
                (
                    StatusCode::REQUEST_TIMEOUT,
                    "body_read_error",
                    "failed to read request body",
                )
            };
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "http_preflight",
                tool: None,
                target: Some("body"),
                decision: AuditDecision::Deny,
                matched_rule: Some(rule),
                status_code: status.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            return jsonrpc_error_response(status, Value::Null, JSONRPC_INVALID_REQUEST, msg);
        }
    };

    let rpc: JsonRpcRequest = match serde_json::from_slice(&bytes) {
        Ok(req) => req,
        Err(_) => {
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "jsonrpc",
                tool: None,
                target: None,
                decision: AuditDecision::Deny,
                matched_rule: Some("parse_error"),
                status_code: StatusCode::BAD_REQUEST.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                JSONRPC_PARSE_ERROR,
                "invalid JSON",
            );
        }
    };

    let is_notification = rpc.id.is_none();
    let id = rpc.id.clone().unwrap_or(Value::Null);
    if rpc.jsonrpc != "2.0" || rpc.method.trim().is_empty() {
        emit_audit_event(AuditEvent {
            principal: Some(principal),
            method: "jsonrpc",
            tool: None,
            target: None,
            decision: AuditDecision::Deny,
            matched_rule: Some("invalid_request"),
            status_code: StatusCode::BAD_REQUEST.as_u16(),
            duration_ms: start.elapsed().as_millis() as u64,
        });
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
        _ if is_notification => {
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "notification",
                tool: None,
                target: None,
                decision: AuditDecision::Allow,
                matched_rule: None,
                status_code: StatusCode::ACCEPTED.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            StatusCode::ACCEPTED.into_response()
        }
        _ => {
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "unknown",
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
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "initialize",
                tool: None,
                target: None,
                decision: AuditDecision::Deny,
                matched_rule: Some("invalid_params"),
                status_code: StatusCode::BAD_REQUEST.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                id,
                JSONRPC_INVALID_PARAMS,
                "invalid initialize params",
            );
        }
    };

    // Per MCP spec, negotiate by returning the requested version if supported, otherwise our
    // latest supported version so newer clients can decide whether to proceed.
    let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&parsed.protocol_version.as_str()) {
        parsed.protocol_version.as_str()
    } else {
        DEFAULT_PROTOCOL_VERSION
    };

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
            "protocolVersion": negotiated,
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
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "tools/call",
                tool: None,
                target: None,
                decision: AuditDecision::Deny,
                matched_rule: Some("invalid_params"),
                status_code: StatusCode::OK.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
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
                return invalid_tool_params(
                    principal,
                    "gateway_status",
                    id,
                    "invalid arguments for gateway_status",
                    start,
                );
            }
            let target = "gateway:global";
            let matched_rule =
                match check_acl(inner, principal, &id, "gateway_status", target, start) {
                    Ok(rule) => rule,
                    Err(resp) => return resp,
                };
            match inner.backend.status().await {
                Ok(view) => {
                    emit_allow(
                        principal,
                        "gateway_status",
                        target,
                        matched_rule.as_deref(),
                        start,
                    );
                    tool_result_ok(id, &view)
                }
                Err(detail) => {
                    tool_internal_error(principal, "gateway_status", target, id, &detail, start)
                }
            }
        }
        "gateway_list_providers" => {
            if serde_json::from_value::<EmptyParams>(args).is_err() {
                return invalid_tool_params(
                    principal,
                    "gateway_list_providers",
                    id,
                    "invalid arguments for gateway_list_providers",
                    start,
                );
            }
            let vis = inner
                .acl
                .check_tool_visibility(principal, "gateway_list_providers");
            if !vis.allowed {
                emit_audit_event(AuditEvent {
                    principal: Some(principal),
                    method: "tools/call",
                    tool: Some("gateway_list_providers"),
                    target: Some("provider:*"),
                    decision: AuditDecision::Deny,
                    matched_rule: vis.matched_rule.as_deref().or(Some(vis.reason)),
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
                        vis.matched_rule.as_deref(),
                        start,
                    );
                    tool_result_ok(id, &json!({ "providers": filtered }))
                }
                Err(detail) => tool_internal_error(
                    principal,
                    "gateway_list_providers",
                    "provider:*",
                    id,
                    &detail,
                    start,
                ),
            }
        }
        "gateway_list_pools" => {
            if serde_json::from_value::<EmptyParams>(args).is_err() {
                return invalid_tool_params(
                    principal,
                    "gateway_list_pools",
                    id,
                    "invalid arguments for gateway_list_pools",
                    start,
                );
            }
            let vis = inner
                .acl
                .check_tool_visibility(principal, "gateway_list_pools");
            if !vis.allowed {
                emit_audit_event(AuditEvent {
                    principal: Some(principal),
                    method: "tools/call",
                    tool: Some("gateway_list_pools"),
                    target: Some("pool:*"),
                    decision: AuditDecision::Deny,
                    matched_rule: vis.matched_rule.as_deref().or(Some(vis.reason)),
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
                    emit_allow(
                        principal,
                        "gateway_list_pools",
                        "pool:*",
                        vis.matched_rule.as_deref(),
                        start,
                    );
                    tool_result_ok(id, &json!({ "pools": filtered }))
                }
                Err(detail) => tool_internal_error(
                    principal,
                    "gateway_list_pools",
                    "pool:*",
                    id,
                    &detail,
                    start,
                ),
            }
        }
        "gateway_get_app_policy" => {
            let params: AppIdParams = match serde_json::from_value(args) {
                Ok(p) => p,
                Err(_) => {
                    return invalid_tool_params(
                        principal,
                        "gateway_get_app_policy",
                        id,
                        "invalid arguments for gateway_get_app_policy",
                        start,
                    );
                }
            };
            if let Err(err) = validate_identifier(&params.app_id) {
                return invalid_tool_params(principal, "gateway_get_app_policy", id, &err, start);
            }
            let target = format!("app:{}", params.app_id);
            let matched_rule = match check_acl(
                inner,
                principal,
                &id,
                "gateway_get_app_policy",
                &target,
                start,
            ) {
                Ok(rule) => rule,
                Err(resp) => return resp,
            };
            match inner.backend.get_app_policy(&params.app_id).await {
                Ok(view) => {
                    emit_allow(
                        principal,
                        "gateway_get_app_policy",
                        &target,
                        matched_rule.as_deref(),
                        start,
                    );
                    tool_result_ok(id, &json!({ "policy": view }))
                }
                Err(detail) => tool_internal_error(
                    principal,
                    "gateway_get_app_policy",
                    &target,
                    id,
                    &detail,
                    start,
                ),
            }
        }
        "gateway_get_usage" => {
            let params: AppIdParams = match serde_json::from_value(args) {
                Ok(p) => p,
                Err(_) => {
                    return invalid_tool_params(
                        principal,
                        "gateway_get_usage",
                        id,
                        "invalid arguments for gateway_get_usage",
                        start,
                    );
                }
            };
            if let Err(err) = validate_identifier(&params.app_id) {
                return invalid_tool_params(principal, "gateway_get_usage", id, &err, start);
            }
            let target = format!("app:{}", params.app_id);
            let matched_rule =
                match check_acl(inner, principal, &id, "gateway_get_usage", &target, start) {
                    Ok(rule) => rule,
                    Err(resp) => return resp,
                };
            match inner.backend.get_usage(&params.app_id).await {
                Ok(view) => {
                    emit_allow(
                        principal,
                        "gateway_get_usage",
                        &target,
                        matched_rule.as_deref(),
                        start,
                    );
                    tool_result_ok(id, &view)
                }
                Err(detail) => {
                    tool_internal_error(principal, "gateway_get_usage", &target, id, &detail, start)
                }
            }
        }
        "gateway_dry_run" => {
            let params: DryRunParams = match serde_json::from_value(args) {
                Ok(p) => p,
                Err(_) => {
                    return invalid_tool_params(
                        principal,
                        "gateway_dry_run",
                        id,
                        "invalid arguments for gateway_dry_run",
                        start,
                    );
                }
            };
            if let Err(err) = validate_identifier(&params.app_id)
                .and_then(|_| validate_identifier(&params.provider))
                .and_then(|_| validate_model_name(&params.model))
            {
                return invalid_tool_params(principal, "gateway_dry_run", id, &err, start);
            }
            let target = format!("app:{}", params.app_id);
            let matched_rule =
                match check_acl(inner, principal, &id, "gateway_dry_run", &target, start) {
                    Ok(rule) => rule,
                    Err(resp) => return resp,
                };
            match inner.backend.dry_run(params).await {
                Ok(view) => {
                    emit_allow(
                        principal,
                        "gateway_dry_run",
                        &target,
                        matched_rule.as_deref(),
                        start,
                    );
                    tool_result_ok(id, &view)
                }
                Err(detail) => {
                    tool_internal_error(principal, "gateway_dry_run", &target, id, &detail, start)
                }
            }
        }
        _ => {
            emit_audit_event(AuditEvent {
                principal: Some(principal),
                method: "tools/call",
                tool: Some("unknown"),
                target: None,
                decision: AuditDecision::Deny,
                matched_rule: Some("unknown_tool"),
                status_code: StatusCode::OK.as_u16(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
            jsonrpc_error_response(StatusCode::OK, id, JSONRPC_METHOD_NOT_FOUND, "unknown tool")
        }
    }
}

fn invalid_tool_params(
    principal: &McpPrincipal,
    tool: &str,
    id: Value,
    message: &str,
    start: Instant,
) -> Response {
    emit_audit_event(AuditEvent {
        principal: Some(principal),
        method: "tools/call",
        tool: Some(tool),
        target: None,
        decision: AuditDecision::Deny,
        matched_rule: Some("invalid_params"),
        status_code: StatusCode::OK.as_u16(),
        duration_ms: start.elapsed().as_millis() as u64,
    });
    jsonrpc_error_response(StatusCode::OK, id, JSONRPC_INVALID_PARAMS, message)
}

fn check_acl(
    inner: &McpServerInner,
    principal: &McpPrincipal,
    id: &Value,
    tool: &str,
    target: &str,
    start: Instant,
) -> Result<Option<String>, Response> {
    let decision = inner.acl.evaluate(principal, tool, target);
    if decision.allowed {
        return Ok(decision.matched_rule);
    }
    emit_audit_event(AuditEvent {
        principal: Some(principal),
        method: "tools/call",
        tool: Some(tool),
        target: Some(target),
        decision: AuditDecision::Deny,
        matched_rule: decision.matched_rule.as_deref().or(Some(decision.reason)),
        status_code: StatusCode::FORBIDDEN.as_u16(),
        duration_ms: start.elapsed().as_millis() as u64,
    });
    Err(jsonrpc_error_response(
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
    matched_rule: Option<&str>,
    start: Instant,
) {
    emit_audit_event(AuditEvent {
        principal: Some(principal),
        method: "tools/call",
        tool: Some(tool),
        target: Some(target),
        decision: AuditDecision::Allow,
        matched_rule,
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

fn tool_internal_error(
    principal: &McpPrincipal,
    tool: &str,
    target: &str,
    id: Value,
    detail: &str,
    start: Instant,
) -> Response {
    tracing::error!(
        target: "gateway_mcp::backend",
        token_id = principal.token_id.as_str(),
        tool,
        target,
        error = detail,
        "mcp backend call failed"
    );
    emit_audit_event(AuditEvent {
        principal: Some(principal),
        method: "tools/call",
        tool: Some(tool),
        target: Some(target),
        decision: AuditDecision::Error,
        matched_rule: Some("backend_error"),
        status_code: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
        duration_ms: start.elapsed().as_millis() as u64,
    });
    jsonrpc_error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        id,
        JSONRPC_INTERNAL_ERROR,
        "internal server error",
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

fn is_body_length_limit_error(err: &axum::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.to_string().contains("length limit exceeded") {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Validates the request `Host` header and/or HTTP/2 `:authority` against `allowed_hosts`.
///
/// If both `Host` and URI authority are present, they must agree after parsing.
fn validate_request_host(headers: &HeaderMap, uri: &Uri, allowed: &[ParsedHost]) -> bool {
    let header_host = match headers.get(HOST) {
        Some(v) => match v.to_str().ok().and_then(parse_host_authority) {
            Some(parsed) => Some(parsed),
            None => return false,
        },
        None => None,
    };
    let uri_host = match uri.authority() {
        Some(auth) => match parse_host_authority(auth.as_str()) {
            Some(parsed) => Some(parsed),
            None => return false,
        },
        None => None,
    };

    let candidate = match (header_host, uri_host) {
        (Some(h), Some(u)) => {
            if h != u {
                return false;
            }
            h
        }
        (Some(h), None) => h,
        (None, Some(u)) => u,
        (None, None) => return false,
    };

    allowed.iter().any(|rule| {
        rule.host == candidate.host && (rule.port.is_none() || rule.port == candidate.port)
    })
}

/// Strictly parses a Host / authority value (`hostname[:port]` or `[ipv6][:port]`).
/// Rejects trailing junk after `]`, empty hosts, whitespace, userinfo, and invalid ports.
fn parse_host_authority(raw: &str) -> Option<ParsedHost> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'@' || b == b'/')
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        if addr.is_empty() || addr.contains('[') || addr.contains(']') {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(port_str.parse::<u16>().ok()?)
        };
        return Some(ParsedHost {
            host: format!("[{addr}]"),
            port,
        });
    }

    if lower.contains('[') || lower.contains(']') {
        return None;
    }

    match lower.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty()
                || host.contains(':')
                || port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some(ParsedHost {
                host: host.to_string(),
                port: Some(port),
            })
        }
        None => Some(ParsedHost {
            host: lower,
            port: None,
        }),
    }
}

fn normalize_origin(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}
