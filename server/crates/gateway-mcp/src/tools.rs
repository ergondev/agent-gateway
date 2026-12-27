use async_trait::async_trait;
use gateway_core::ModelPolicyMode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// MCP tool descriptor exposed by `tools/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Non-secret gateway status view for `gateway_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayStatusView {
    pub ready: bool,
    pub drain_phase: String,
    pub replica_id: String,
    pub upstreams_configured: usize,
}

/// Non-secret provider/upstream metadata view for `gateway_list_providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderMetaView {
    pub name: String,
    pub kind: String,
    pub track: String,
    pub enabled: bool,
}

/// Non-secret pool summary view for `gateway_list_pools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSummaryView {
    pub name: String,
    pub provider: String,
    pub strategy: String,
    pub enabled: bool,
    pub reserve_threshold_pct: Option<i32>,
}

/// Non-secret app policy view for `gateway_get_app_policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPolicyView {
    pub app_id: String,
    pub enabled: bool,
    #[serde(default)]
    pub model_policy_mode: ModelPolicyMode,
    pub allowed_models: Vec<String>,
    pub daily_token_cap: Option<i64>,
    pub daily_usd_micros_cap: Option<i64>,
}

/// Non-secret ICT daily usage summary for `gateway_get_usage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUsageView {
    pub app_id: String,
    pub day_ict: String,
    pub settled_tokens: i64,
    pub settled_usd_micros: i64,
    pub reserved_tokens: i64,
    pub reserved_usd_micros: i64,
}

/// Non-secret dry-run policy + cap evaluation for `gateway_dry_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunView {
    pub app_id: String,
    pub provider: String,
    pub model: String,
    pub allowed: bool,
    pub reasons: Vec<String>,
    pub daily_token_cap: Option<i64>,
    pub daily_usd_micros_cap: Option<i64>,
    pub used_tokens: i64,
    pub used_usd_micros: i64,
}

/// Empty parameter object validating no unexpected keys are provided.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyParams {}

/// Parameters for `gateway_get_app_policy` and `gateway_get_usage`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppIdParams {
    pub app_id: String,
}

/// Parameters for `gateway_dry_run`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DryRunParams {
    pub app_id: String,
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub estimated_tokens: Option<u64>,
}

/// Read-only backend trait implemented by `gateway-server` to serve scoped MCP tools.
#[async_trait]
pub trait GatewayMcpBackend: Send + Sync {
    async fn status(&self) -> Result<GatewayStatusView, String>;
    async fn list_providers(&self) -> Result<Vec<ProviderMetaView>, String>;
    async fn list_pools(&self) -> Result<Vec<PoolSummaryView>, String>;
    async fn get_app_policy(&self, app_id: &str) -> Result<Option<AppPolicyView>, String>;
    async fn get_usage(&self, app_id: &str) -> Result<AppUsageView, String>;
    async fn dry_run(&self, params: DryRunParams) -> Result<DryRunView, String>;
}

/// Validates a tool identifier parameter (app_id, provider, etc.).
pub fn validate_identifier(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > 128 {
        return Err("identifier must be 1..=128 characters".to_string());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err("identifier contains disallowed characters".to_string());
    }
    Ok(raw)
}

/// Validates a model name parameter in `gateway_dry_run`.
pub fn validate_model_name(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > 256 {
        return Err("model must be 1..=256 characters".to_string());
    }
    if !raw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@' | b'[' | b']')
    }) {
        return Err("model contains disallowed characters".to_string());
    }
    Ok(raw)
}

/// Returns all built-in read-only `agent-gateway` MCP tool definitions.
pub fn all_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "gateway_status",
            description:
                "Read gateway readiness, drain phase, replica ID, and configured upstream count.",
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "gateway_list_providers",
            description:
                "List non-secret configured providers/upstreams metadata allowed by caller ACL.",
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "gateway_list_pools",
            description: "List account pool summaries allowed by caller ACL.",
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "gateway_get_app_policy",
            description: "Get non-secret routing policy and daily caps for a specific app.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "app_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                },
                "required": ["app_id"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "gateway_get_usage",
            description: "Get ICT daily settled and reserved usage summary for a specific app.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "app_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                },
                "required": ["app_id"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "gateway_dry_run",
            description: "Evaluate policy and daily cap dry-run for an app, provider, and model.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "app_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "provider": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "model": { "type": "string", "minLength": 1, "maxLength": 256 },
                    "estimated_tokens": { "type": "integer", "minimum": 0 }
                },
                "required": ["app_id", "provider", "model"],
                "additionalProperties": false
            }),
        },
    ]
}
