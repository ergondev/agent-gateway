use gateway_core::McpPrincipal;

/// Audit outcome for an MCP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDecision {
    Allow,
    Deny,
    Unauthenticated,
    RateLimited,
    Error,
}

impl AuditDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Unauthenticated => "unauthenticated",
            Self::RateLimited => "rate_limited",
            Self::Error => "error",
        }
    }
}

/// Structured secret-safe audit event emitted for every MCP request and denial.
#[derive(Debug, Clone, Copy)]
pub struct AuditEvent<'a> {
    pub principal: Option<&'a McpPrincipal>,
    pub method: &'a str,
    pub tool: Option<&'a str>,
    pub target: Option<&'a str>,
    pub decision: AuditDecision,
    pub matched_rule: Option<&'a str>,
    pub status_code: u16,
    pub duration_ms: u64,
}

/// Emits a structured tracing audit log without ever logging bearer tokens, headers, or params.
pub fn emit_audit_event(event: AuditEvent<'_>) {
    let token_id = event
        .principal
        .map(|p| p.token_id.as_str())
        .unwrap_or("none");
    let trust_zone = event
        .principal
        .map(|p| p.trust_zone.as_str())
        .unwrap_or("none");
    let org = event.principal.map(|p| p.org.as_str()).unwrap_or("none");
    let workspace = event
        .principal
        .map(|p| p.workspace.as_str())
        .unwrap_or("none");
    let pod = event
        .principal
        .and_then(|p| p.pod.as_deref())
        .unwrap_or("none");
    let agent = event.principal.map(|p| p.agent.as_str()).unwrap_or("none");
    let tool = event.tool.unwrap_or("none");
    let target = event.target.unwrap_or("none");
    let matched_rule = event.matched_rule.unwrap_or("none");

    match event.decision {
        AuditDecision::Allow => {
            tracing::info!(
                target: "gateway_mcp::audit",
                token_id,
                trust_zone,
                org,
                workspace,
                pod,
                agent,
                method = event.method,
                tool,
                target,
                decision = event.decision.as_str(),
                matched_rule,
                status_code = event.status_code,
                duration_ms = event.duration_ms,
                "mcp_audit"
            );
        }
        AuditDecision::Deny
        | AuditDecision::Unauthenticated
        | AuditDecision::RateLimited
        | AuditDecision::Error => {
            tracing::warn!(
                target: "gateway_mcp::audit",
                token_id,
                trust_zone,
                org,
                workspace,
                pod,
                agent,
                method = event.method,
                tool,
                target,
                decision = event.decision.as_str(),
                matched_rule,
                status_code = event.status_code,
                duration_ms = event.duration_ms,
                "mcp_audit"
            );
        }
    }
}
