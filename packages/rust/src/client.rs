use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use futures_core::Stream;
use futures_util::StreamExt;
use serde_json::Value;

use crate::adapters::{
    AgyCliAdapter, AgyCliAdapterOptions, ClaudeCliAdapter, ClaudeCliAdapterOptions,
    CodexCliAdapter, CodexCliAdapterOptions, GrokCliAdapter, GrokCliAdapterOptions, HttpApiAdapter,
    HttpApiAdapterOptions,
};
use crate::contract::{
    system_clock, Clock, FinishReason, GatewayAdapter, InferenceRequest, InferenceResponse,
    RequestMetadata, TimingMetrics, ToolCall, UsageMetrics,
};
use crate::errors::{GatewayClientError, GatewayErrorCode};
use crate::events::{EventStream, StreamEvent};
use crate::messages::{safe_parse_json, validate_inference_request};
use crate::oauth_guard::{assert_direct_http_allowed, OAuthGuardInput};
use crate::usage::merge_usage;

#[derive(Clone)]
pub struct AgentGatewayClientConfig {
    /// Custom adapters evaluated before built-in adapters.
    pub adapters: Vec<Arc<dyn GatewayAdapter>>,
    pub claude: ClaudeCliAdapterOptions,
    pub codex: CodexCliAdapterOptions,
    pub agy: AgyCliAdapterOptions,
    pub grok: GrokCliAdapterOptions,
    pub http: HttpApiAdapterOptions,
    pub default_metadata: Option<RequestMetadata>,
    pub clock: Clock,
}

impl Default for AgentGatewayClientConfig {
    fn default() -> Self {
        let clock = system_clock();
        Self {
            adapters: Vec::new(),
            claude: ClaudeCliAdapterOptions {
                clock: clock.clone(),
                ..Default::default()
            },
            codex: CodexCliAdapterOptions {
                clock: clock.clone(),
                ..Default::default()
            },
            agy: AgyCliAdapterOptions {
                clock: clock.clone(),
                ..Default::default()
            },
            grok: GrokCliAdapterOptions {
                clock: clock.clone(),
                ..Default::default()
            },
            http: HttpApiAdapterOptions {
                clock: clock.clone(),
                ..Default::default()
            },
            default_metadata: None,
            clock,
        }
    }
}

fn merge_metadata(
    defaults: Option<&RequestMetadata>,
    override_meta: Option<&RequestMetadata>,
) -> Option<RequestMetadata> {
    if defaults.is_none() && override_meta.is_none() {
        return None;
    }
    let merged_tags = match (
        defaults.and_then(|d| d.tags.as_ref()),
        override_meta.and_then(|o| o.tags.as_ref()),
    ) {
        (None, None) => None,
        (Some(d), None) => Some(d.clone()),
        (None, Some(o)) => Some(o.clone()),
        (Some(d), Some(o)) => {
            let mut m = d.clone();
            for (k, v) in o {
                m.insert(k.clone(), v.clone());
            }
            Some(m)
        }
    };

    Some(RequestMetadata {
        project: override_meta
            .and_then(|o| o.project.clone())
            .or_else(|| defaults.and_then(|d| d.project.clone())),
        issue: override_meta
            .and_then(|o| o.issue.clone())
            .or_else(|| defaults.and_then(|d| d.issue.clone())),
        agent: override_meta
            .and_then(|o| o.agent.clone())
            .or_else(|| defaults.and_then(|d| d.agent.clone())),
        session_id: override_meta
            .and_then(|o| o.session_id.clone())
            .or_else(|| defaults.and_then(|d| d.session_id.clone())),
        request_id: override_meta
            .and_then(|o| o.request_id.clone())
            .or_else(|| defaults.and_then(|d| d.request_id.clone())),
        tags: merged_tags,
    })
}

struct PendingDeltaTool {
    id: String,
    name: String,
    arguments_json: String,
}

pub async fn collect_inference_response<S>(
    request: &InferenceRequest,
    stream: S,
    clock: &Clock,
) -> Result<InferenceResponse, GatewayClientError>
where
    S: Stream<Item = Result<StreamEvent, GatewayClientError>>,
{
    let mut pinned = Box::pin(stream);
    let mut started_at_ms: Option<u64> = None;
    let mut ttft_ms: Option<u64> = None;
    let mut duration_ms: Option<u64> = None;
    let mut text = String::new();
    let mut thinking = String::new();
    let mut finish_reason = FinishReason::Stop;
    let mut usage = UsageMetrics::default();
    let mut tool_calls: Vec<ToolCall> = Vec::new();
    let mut emitted_tool_indices: BTreeSet<u64> = BTreeSet::new();
    let mut pending_tool_deltas: BTreeMap<u64, PendingDeltaTool> = BTreeMap::new();
    let mut saw_done = false;

    while let Some(item) = pinned.next().await {
        let event = item?;
        match event {
            StreamEvent::Start(ev) => {
                started_at_ms = Some(ev.timestamp_ms);
            }
            StreamEvent::ThinkingDelta(ev) => {
                if ttft_ms.is_none() {
                    ttft_ms = Some(ev.elapsed_ms);
                }
                thinking.push_str(&ev.delta);
            }
            StreamEvent::TextDelta(ev) => {
                if ttft_ms.is_none() {
                    ttft_ms = Some(ev.elapsed_ms);
                }
                text.push_str(&ev.delta);
            }
            StreamEvent::ToolCallDelta(ev) => {
                if ttft_ms.is_none() {
                    ttft_ms = Some(ev.elapsed_ms);
                }
                let entry =
                    pending_tool_deltas
                        .entry(ev.index)
                        .or_insert_with(|| PendingDeltaTool {
                            id: ev
                                .id
                                .clone()
                                .unwrap_or_else(|| format!("tool_{}", ev.index)),
                            name: ev.name.clone().unwrap_or_else(|| "unknown".to_string()),
                            arguments_json: String::new(),
                        });
                if let Some(id) = ev.id {
                    entry.id = id;
                }
                if let Some(name) = ev.name {
                    entry.name = name;
                }
                entry.arguments_json.push_str(&ev.arguments_delta);
            }
            StreamEvent::ToolCall(ev) => {
                if ttft_ms.is_none() {
                    ttft_ms = Some(ev.elapsed_ms);
                }
                if let Some(idx) = ev.index {
                    emitted_tool_indices.insert(idx);
                }
                tool_calls.push(ev.tool_call);
            }
            StreamEvent::Usage(ev) => {
                usage = merge_usage(usage, ev.usage);
            }
            StreamEvent::Done(ev) => {
                saw_done = true;
                finish_reason = ev.finish_reason;
                if let Some(done_usage) = ev.usage {
                    usage = merge_usage(usage, done_usage.into());
                }
                if let Some(timing) = ev.timing {
                    started_at_ms = Some(timing.started_at_ms);
                    ttft_ms = timing.ttft_ms.or(ttft_ms);
                    duration_ms = Some(timing.duration_ms);
                } else {
                    duration_ms = Some(ev.elapsed_ms);
                }
            }
            StreamEvent::Error(ev) => {
                return Err(ev.error);
            }
        }
    }

    if !saw_done {
        return Err(GatewayClientError::new(
            GatewayErrorCode::UpstreamError,
            "Inference stream terminated without a terminal done or error event",
        )
        .with_provider(request.provider.as_str())
        .with_model(&request.model));
    }

    for (idx, pending) in pending_tool_deltas {
        if !emitted_tool_indices.contains(&idx) {
            let args_json = if pending.arguments_json.is_empty() {
                "{}".to_string()
            } else {
                pending.arguments_json
            };
            let parsed_args = safe_parse_json(&args_json);
            tool_calls.push(ToolCall {
                id: pending.id,
                name: pending.name,
                arguments_json: args_json,
                arguments: parsed_args,
            });
        }
    }

    let resolved_started_at_ms = started_at_ms.unwrap_or_else(|| (clock)());
    let timing = TimingMetrics {
        started_at_ms: resolved_started_at_ms,
        ttft_ms,
        duration_ms: duration_ms.unwrap_or_else(|| (clock)().saturating_sub(resolved_started_at_ms)),
    };

    Ok(InferenceResponse {
        text,
        thinking,
        tool_calls,
        finish_reason,
        usage,
        timing,
        provider: request.provider,
        model: request.model.clone(),
    })
}

pub struct AgentGatewayClient {
    adapters: Vec<Arc<dyn GatewayAdapter>>,
    default_metadata: Option<RequestMetadata>,
    clock: Clock,
    unsafe_allow_oauth_direct_http: bool,
}

impl AgentGatewayClient {
    pub fn new(config: AgentGatewayClientConfig) -> Self {
        let mut adapters = config.adapters;
        adapters.push(Arc::new(ClaudeCliAdapter::new(config.claude)));
        adapters.push(Arc::new(CodexCliAdapter::new(config.codex)));
        adapters.push(Arc::new(AgyCliAdapter::new(config.agy)));
        adapters.push(Arc::new(GrokCliAdapter::new(config.grok)));
        let unsafe_allow_oauth = config.http.unsafe_allow_oauth_direct_http;
        adapters.push(Arc::new(HttpApiAdapter::new(config.http)));

        Self {
            adapters,
            default_metadata: config.default_metadata,
            clock: config.clock,
            unsafe_allow_oauth_direct_http: unsafe_allow_oauth,
        }
    }

    pub fn adapters(&self) -> &[Arc<dyn GatewayAdapter>] {
        &self.adapters
    }

    pub fn resolve_adapter(
        &self,
        request: &InferenceRequest,
    ) -> Result<Arc<dyn GatewayAdapter>, GatewayClientError> {
        validate_inference_request(request)?;

        if let Some(opts) = request.adapter_options.as_ref() {
            let mut raw_auth_modes: Vec<Option<String>> = Vec::new();
            for key in ["authMode", "auth_mode"] {
                if let Some(val) = opts.get(key) {
                    match val {
                        Value::Null => {}
                        Value::String(s) => raw_auth_modes.push(Some(s.clone())),
                        _ => {
                            return Err(GatewayClientError::new(
                                GatewayErrorCode::OauthDirectHttpForbidden,
                                format!("adapterOptions.{key} must be a string"),
                            )
                            .with_provider(request.provider.as_str())
                            .with_model(&request.model));
                        }
                    }
                }
            }
            let normalized_modes: BTreeSet<String> = raw_auth_modes
                .iter()
                .flatten()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            let has_oauth = normalized_modes
                .iter()
                .any(|m| m == "oauth" || m == "oauth2");
            let has_conflict = normalized_modes.len() > 1;
            if has_oauth || has_conflict {
                assert_direct_http_allowed(&OAuthGuardInput {
                    provider: request.provider.as_str().to_string(),
                    model: Some(request.model.clone()),
                    auth_modes: raw_auth_modes,
                    unsafe_allow_oauth_direct_http: self.unsafe_allow_oauth_direct_http,
                    ..Default::default()
                })?;
            }
        }

        for adapter in &self.adapters {
            if !adapter.supported_providers().contains(&request.provider) {
                continue;
            }
            if let Some(auth_mode) = request.auth_mode {
                if !adapter.supported_auth_modes().contains(&auth_mode) {
                    continue;
                }
            }
            return Ok(adapter.clone());
        }

        let mode_suffix = request
            .auth_mode
            .map(|m| format!(" with authMode \"{m}\""))
            .unwrap_or_default();
        Err(GatewayClientError::new(
            GatewayErrorCode::ProviderUnavailable,
            format!(
                "No adapter registered for provider \"{}\"{mode_suffix}",
                request.provider
            ),
        )
        .with_provider(request.provider.as_str())
        .with_model(&request.model))
    }

    fn enrich_request(&self, mut request: InferenceRequest) -> InferenceRequest {
        request.metadata = merge_metadata(self.default_metadata.as_ref(), request.metadata.as_ref());
        request
    }

    pub fn stream(&self, request: InferenceRequest) -> Result<EventStream, GatewayClientError> {
        let enriched = self.enrich_request(request);
        let adapter = self.resolve_adapter(&enriched)?;
        adapter.stream(enriched)
    }

    pub async fn generate(
        &self,
        request: InferenceRequest,
    ) -> Result<InferenceResponse, GatewayClientError> {
        let enriched = self.enrich_request(request);
        let stream = self.stream(enriched.clone())?;
        collect_inference_response(&enriched, stream, &self.clock).await
    }
}

impl Default for AgentGatewayClient {
    fn default() -> Self {
        Self::new(AgentGatewayClientConfig::default())
    }
}
