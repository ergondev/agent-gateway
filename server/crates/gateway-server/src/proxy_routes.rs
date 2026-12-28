//! The routes that forward requests to an upstream.

use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Request, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use gateway_core::{is_retired_provider, ModelPolicyMode, ProviderKind, RequestAttribution, Track};
use gateway_metering::{
    AppPolicy, Attribution, Caps, Fingerprint, MeteringError, Modality, Refusal, Turn, TurnReport,
    TurnRequest, Usage,
};
use gateway_pools::AccountRef;
use gateway_proxy::{
    check_caller_auth_headers, extract_usage, inspect_request_body_json,
    validate_gemini_model_path, ApiDialect, ByteStream, Caller, ProxyError, ProxyRequest,
    ProxyResponseBody, TokenUsage, HEADER_GATEWAY_TRANSLATE, HEADER_GATEWAY_UPSTREAM,
};
use gateway_transcripts::{
    redact_header_map, RawCapture, TranscriptDialect, TranscriptModality, TranscriptRecorder,
    TranscriptUsage,
};
use http_body_util::LengthLimitError;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::serve::BodyTimeout;
use crate::{AppState, AuthenticatedApp};

const GEMINI_MODELS_PATH: &str = "/v1beta/models/";
/// Assigned when neither session nor agent attribution is supplied (PR #14 L1),
/// so the runaway circuit breaker always tracks the scope.
const DEFAULT_SESSION_NAME: &str = "default";
/// Minimum time between intermediate `Turn::cover` writes during streaming (M6).
const COVER_MIN_INTERVAL: Duration = Duration::from_secs(2);
/// Token delta that triggers an early `Turn::cover` write before `COVER_MIN_INTERVAL` (M6).
const COVER_TOKEN_DELTA: u64 = 4_096;
/// Maximum time spent pre-resolving candidate account references (ID + UID) before forwarding.
const ACCOUNT_PRE_RESOLVE_TIMEOUT: Duration = Duration::from_millis(50);

/// Maximum time allowed for an asynchronous background quota write.
const ASYNC_QUOTA_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounds concurrent background quota reporting tasks so a slow store cannot accumulate unbounded
/// tasks.
const MAX_CONCURRENT_QUOTA_WRITES: usize = 64;

fn quota_write_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_QUOTA_WRITES)))
}

const OPENAI_CHAT_PROVIDERS: &[ProviderKind] = &[
    ProviderKind::OpenAi,
    ProviderKind::Xai,
    ProviderKind::Zai,
    ProviderKind::OpenCode,
    ProviderKind::SubQ,
    ProviderKind::LocalLlm,
    ProviderKind::Basalt,
];

const OPENAI_RESPONSES_PROVIDERS: &[ProviderKind] = &[
    ProviderKind::OpenAi,
    ProviderKind::LocalLlm,
    ProviderKind::Basalt,
];

pub fn proxy_router() -> Router<AppState> {
    Router::new()
        .route("/v1/messages", post(handle_messages))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/v1/responses", post(handle_responses))
        .route("/v1beta/models/{*path}", post(handle_gemini_models))
}

async fn handle_messages(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    Extension(attribution): Extension<RequestAttribution>,
    req: Request,
) -> Response {
    let route = Route {
        path: "/v1/messages".to_string(),
        dialect: Some(ApiDialect::AnthropicMessages),
        providers: &[ProviderKind::Anthropic],
    };
    route.proxy(&state, &app, attribution, req).await
}

async fn handle_chat_completions(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    Extension(attribution): Extension<RequestAttribution>,
    req: Request,
) -> Response {
    let route = Route {
        path: "/v1/chat/completions".to_string(),
        dialect: Some(ApiDialect::OpenAiChat),
        providers: OPENAI_CHAT_PROVIDERS,
    };
    route.proxy(&state, &app, attribution, req).await
}

async fn handle_responses(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    Extension(attribution): Extension<RequestAttribution>,
    req: Request,
) -> Response {
    let route = Route {
        path: "/v1/responses".to_string(),
        dialect: None,
        providers: OPENAI_RESPONSES_PROVIDERS,
    };
    route.proxy(&state, &app, attribution, req).await
}

async fn handle_gemini_models(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    Extension(attribution): Extension<RequestAttribution>,
    Path(model_path): Path<String>,
    req: Request,
) -> Response {
    let route = Route {
        path: format!("/v1beta/models/{model_path}"),
        dialect: Some(ApiDialect::GeminiGenerateContent),
        providers: &[ProviderKind::Gemini],
    };
    route.proxy(&state, &app, attribution, req).await
}

struct Route {
    path: String,
    dialect: Option<ApiDialect>,
    providers: &'static [ProviderKind],
}

impl Route {
    async fn proxy(
        self,
        state: &AppState,
        app: &AuthenticatedApp,
        mut request_attribution: RequestAttribution,
        req: Request,
    ) -> Response {
        // The permit comes before the body, so that requests in the queue use almost no memory.
        let caller = Caller {
            app: &app.app_name,
            model_policy_mode: app.model_policy_mode,
            allowed_models: &app.allowed_models,
        };
        let permit = match state.proxy.admit(caller).await {
            Ok(permit) => permit,
            Err(error) => return proxy_error_response(state, &error),
        };
        let (parts, body) = req.into_parts();
        let body = match read_body(body, state.config.limits.max_body_bytes).await {
            Ok(body) => body,
            Err(response) => return *response,
        };

        let requested_model = extract_requested_model(self.dialect, &self.path, &body);
        let translate_opt_in = wants_translation(&parts.headers);
        let mut candidate_accounts =
            resolve_candidate_accounts(state, self.providers, translate_opt_in, &parts.headers)
                .await;

        let request = ProxyRequest {
            method: parts.method,
            path: self.path,
            query: parts.uri.query().map(str::to_string),
            translate_opt_in,
            headers: parts.headers,
            body,
            source_dialect: self.dialect,
            preferred_providers: self.providers.to_vec(),
        };

        // Guard checks run before metering so blocked OAuth/retired traffic never reserves budget.
        // Run JSON body inspection off the async worker thread so large bodies do not stall other tasks.
        if let Err(error) = preflight_header_and_path_check(&request) {
            return proxy_error_response(state, &error);
        }
        let body_for_check = request.body.clone();
        let body_check = match tokio::task::spawn_blocking(move || {
            preflight_body_check(&body_for_check)
        })
        .await
        {
            Ok(result) => result,
            Err(err) => {
                tracing::error!(%err, "preflight body inspection task failed");
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "request body inspection failed",
                );
            }
        };
        if let Err(error) = body_check {
            return proxy_error_response(state, &error);
        }

        // Resolve the target provider before admission so allowed_providers is enforced (PR #14 L2).
        let target_provider = match state.proxy.resolve_target_provider(&request) {
            Ok(provider) => provider,
            Err(error) => return proxy_error_response(state, &error),
        };

        let is_count_tokens = is_gemini_count_tokens(&request.path);
        let parsed = inspect_for_metering(&request, state.config.limits.default_max_output_tokens);
        let is_allow_all =
            app.model_policy_mode == ModelPolicyMode::Denylist && app.allowed_models.is_empty();
        if parsed.model.is_none() && !is_allow_all {
            return error_response(
                StatusCode::FORBIDDEN,
                "model_not_allowed",
                "a request without a model is not permitted under this app's model policy",
            );
        }
        let model = parsed.model.unwrap_or_else(|| "unknown".to_string());

        // PR #14 L1: always supply a session name when neither session nor agent is present.
        if request_attribution.session.is_none() && request_attribution.agent.is_none() {
            request_attribution.session = Some(DEFAULT_SESSION_NAME.to_string());
        }

        let policy = AppPolicy {
            model_policy_mode: app.model_policy_mode,
            allowed_models: app.allowed_models.clone(),
            allowed_providers: state.allowed_providers.clone(),
            deny_by_default: state.deny_by_default_models,
            daily: Caps {
                usd_micros: app.daily_usd_micros_cap,
                tokens: app.daily_token_cap,
            },
            request: Caps::default(),
        };

        let started_at = Utc::now();
        let started_instant = Instant::now();
        let transcript_http_method = request.method.as_str().to_string();
        let transcript_path = request.path.clone();
        let transcript_query = request.query.clone();
        let transcript_req_headers = redact_header_map(&request.headers);
        let transcript_req_ct = request
            .headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let transcript_req_body = request.body.clone();
        let transcript_dialect = match (self.dialect, transcript_path.as_str()) {
            (Some(ApiDialect::AnthropicMessages), _) => TranscriptDialect::AnthropicMessages,
            (Some(ApiDialect::OpenAiChat), _) => TranscriptDialect::OpenAiChat,
            (Some(ApiDialect::GeminiGenerateContent), _) => {
                TranscriptDialect::GeminiGenerateContent
            }
            (None, "/v1/responses") => TranscriptDialect::OpenAiResponses,
            (None, _) => TranscriptDialect::Unknown,
        };
        let transcript_attr = request_attribution.clone();
        let transcript_requested_model = requested_model.clone();

        let attribution = Attribution::new(
            request_attribution,
            target_provider,
            model.clone(),
            Modality::Text,
            Track::DirectHttp,
        );
        let turn_req = TurnRequest {
            attribution,
            estimate: parsed.estimate,
            fingerprint: parsed.fingerprint,
        };

        let mut turn = match state.meter.admit(turn_req, &policy, Utc::now()).await {
            Ok(turn) => turn,
            Err(MeteringError::Refused(refusal)) => {
                return refusal_response(state, &refusal);
            }
            Err(MeteringError::Store(err)) => {
                tracing::error!(
                    app = %app.app_name,
                    %err,
                    "metering store error during turn admission"
                );
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "metering_unavailable",
                    "metering service is temporarily unavailable",
                );
            }
        };

        let turn_id = turn.id();
        let abort = turn.abort_token();
        let shutdown = state.stream_cancel.clone();
        // M6 (R2 #6): Record a transcript even if the client disconnects while waiting for the
        // upstream response headers (which drops this Axum handler future).
        let mut pre_answer_guard = PreAnswerDisconnectGuard::new(
            state.transcripts.clone(),
            turn_id,
            started_at,
            started_instant,
            app.app_name.clone(),
            transcript_attr.clone(),
            target_provider,
            model.clone(),
            transcript_requested_model.clone(),
            transcript_dialect,
            transcript_http_method.clone(),
            transcript_path.clone(),
            transcript_query.clone(),
            transcript_req_headers.clone(),
            transcript_req_body.clone(),
            transcript_req_ct.clone(),
        );
        let answer = tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                abort.cancel();
                let completed_at = Utc::now();
                if let Err(err) = turn.settle(TurnReport::interrupted(), completed_at).await {
                    tracing::warn!(%err, "failed to settle turn cancelled by shutdown");
                }
                pre_answer_guard.disarm();
                let mut raw_response_headers = std::collections::BTreeMap::new();
                raw_response_headers.insert(
                    "x-gateway-transcript-outcome".to_string(),
                    vec!["server_shutting_down".to_string()],
                );
                state.transcripts.record_background(RawCapture {
                    source_record_id: Some(format!("proxy:{turn_id}:{}", random_proxy_capture_suffix())),
                    usage_ledger_v2_id: Some(turn_id),
                    recorded_at: started_at,
                    completed_at: Some(completed_at),
                    app_id: app.app_name.clone(),
                    project: transcript_attr.project,
                    issue_id: transcript_attr.issue,
                    agent_id: transcript_attr.agent,
                    session_id: transcript_attr.session,
                    provider: target_provider.as_str().to_string(),
                    account_id: None,
                    model: model.clone(),
                    requested_model: transcript_requested_model,
                    modality: TranscriptModality::Text,
                    track: Track::DirectHttp.as_str().to_string(),
                    dialect: transcript_dialect,
                    http_method: Some(transcript_http_method),
                    request_path: Some(transcript_path),
                    request_query: transcript_query,
                    status_code: Some(i32::from(StatusCode::SERVICE_UNAVAILABLE.as_u16())),
                    latency_ms: Some(started_instant.elapsed().as_millis() as i64),
                    streaming: false,
                    usage: TranscriptUsage::default(),
                    raw_request_headers: transcript_req_headers,
                    raw_response_headers,
                    raw_request_body: Some(transcript_req_body.to_vec()),
                    raw_request_content_type: transcript_req_ct,
                    raw_response_body: None,
                    raw_response_content_type: None,
                });
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "server_shutting_down",
                    "server is shutting down",
                );
            }
            res = state
                .proxy
                .forward_admitted_with_abort(permit, request, Some(abort.clone())) => res,
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(ProxyError::Aborted) => {
                let refusal = turn.aborted().await;
                let completed_at = Utc::now();
                if let Err(err) = turn.settle(TurnReport::interrupted(), completed_at).await {
                    tracing::warn!(%err, "failed to settle aborted turn");
                }
                pre_answer_guard.disarm();
                let mut raw_response_headers = std::collections::BTreeMap::new();
                raw_response_headers.insert(
                    "x-gateway-transcript-outcome".to_string(),
                    vec!["aborted".to_string()],
                );
                state.transcripts.record_background(RawCapture {
                    source_record_id: Some(format!(
                        "proxy:{turn_id}:{}",
                        random_proxy_capture_suffix()
                    )),
                    usage_ledger_v2_id: Some(turn_id),
                    recorded_at: started_at,
                    completed_at: Some(completed_at),
                    app_id: app.app_name.clone(),
                    project: transcript_attr.project,
                    issue_id: transcript_attr.issue,
                    agent_id: transcript_attr.agent,
                    session_id: transcript_attr.session,
                    provider: target_provider.as_str().to_string(),
                    account_id: None,
                    model: model.clone(),
                    requested_model: transcript_requested_model,
                    modality: TranscriptModality::Text,
                    track: Track::DirectHttp.as_str().to_string(),
                    dialect: transcript_dialect,
                    http_method: Some(transcript_http_method),
                    request_path: Some(transcript_path),
                    request_query: transcript_query,
                    status_code: Some(i32::from(refusal.http_status())),
                    latency_ms: Some(started_instant.elapsed().as_millis() as i64),
                    streaming: false,
                    usage: TranscriptUsage::default(),
                    raw_request_headers: transcript_req_headers,
                    raw_response_headers,
                    raw_request_body: Some(transcript_req_body.to_vec()),
                    raw_request_content_type: transcript_req_ct,
                    raw_response_body: None,
                    raw_response_content_type: None,
                });
                return refusal_response(state, &refusal);
            }
            Err(error) => {
                let report = report_for_proxy_error(&error);
                let completed_at = Utc::now();
                if let Err(err) = turn.settle(report, completed_at).await {
                    tracing::warn!(%err, "failed to settle failed turn");
                }
                pre_answer_guard.disarm();
                let resp = proxy_error_response(state, &error);
                let mut raw_response_headers = std::collections::BTreeMap::new();
                raw_response_headers.insert(
                    "x-gateway-transcript-outcome".to_string(),
                    vec!["upstream_error".to_string()],
                );
                state.transcripts.record_background(RawCapture {
                    source_record_id: Some(format!(
                        "proxy:{turn_id}:{}",
                        random_proxy_capture_suffix()
                    )),
                    usage_ledger_v2_id: Some(turn_id),
                    recorded_at: started_at,
                    completed_at: Some(completed_at),
                    app_id: app.app_name.clone(),
                    project: transcript_attr.project,
                    issue_id: transcript_attr.issue,
                    agent_id: transcript_attr.agent,
                    session_id: transcript_attr.session,
                    provider: target_provider.as_str().to_string(),
                    account_id: None,
                    model: model.clone(),
                    requested_model: transcript_requested_model,
                    modality: TranscriptModality::Text,
                    track: Track::DirectHttp.as_str().to_string(),
                    dialect: transcript_dialect,
                    http_method: Some(transcript_http_method),
                    request_path: Some(transcript_path),
                    request_query: transcript_query,
                    status_code: Some(i32::from(resp.status().as_u16())),
                    latency_ms: Some(started_instant.elapsed().as_millis() as i64),
                    streaming: false,
                    usage: TranscriptUsage::default(),
                    raw_request_headers: transcript_req_headers,
                    raw_response_headers,
                    raw_request_body: Some(transcript_req_body.to_vec()),
                    raw_request_content_type: transcript_req_ct,
                    raw_response_body: Some(error.redacted_message(&[]).into_bytes()),
                    raw_response_content_type: Some("text/plain; charset=utf-8".to_string()),
                });
                return resp;
            }
        };

        let served_model = answer.model.clone().unwrap_or(model);
        if let Some(account_ref) = candidate_accounts.remove(&answer.upstream_name) {
            spawn_proxy_quota_report(state, account_ref, &answer.quota_headers, requested_model);
        }
        if let Err(refusal) = turn.served_by(
            answer.provider,
            Some(answer.upstream_name.clone()),
            served_model.clone(),
        ) {
            let completed_at = Utc::now();
            if let Err(err) = turn.settle(TurnReport::interrupted(), completed_at).await {
                tracing::warn!(%err, "failed to settle refused failover turn");
            }
            pre_answer_guard.disarm();
            let mut raw_response_headers = std::collections::BTreeMap::new();
            raw_response_headers.insert(
                "x-gateway-transcript-outcome".to_string(),
                vec!["failover_refused".to_string()],
            );
            state.transcripts.record_background(RawCapture {
                source_record_id: Some(format!(
                    "proxy:{turn_id}:{}",
                    random_proxy_capture_suffix()
                )),
                usage_ledger_v2_id: Some(turn_id),
                recorded_at: started_at,
                completed_at: Some(completed_at),
                app_id: app.app_name.clone(),
                project: transcript_attr.project,
                issue_id: transcript_attr.issue,
                agent_id: transcript_attr.agent,
                session_id: transcript_attr.session,
                provider: answer.provider.as_str().to_string(),
                account_id: Some(answer.upstream_name.clone()),
                model: served_model,
                requested_model: transcript_requested_model,
                modality: TranscriptModality::Text,
                track: Track::DirectHttp.as_str().to_string(),
                dialect: transcript_dialect,
                http_method: Some(transcript_http_method),
                request_path: Some(transcript_path),
                request_query: transcript_query,
                status_code: Some(i32::from(refusal.http_status())),
                latency_ms: Some(started_instant.elapsed().as_millis() as i64),
                streaming: false,
                usage: TranscriptUsage::default(),
                raw_request_headers: transcript_req_headers,
                raw_response_headers,
                raw_request_body: Some(transcript_req_body.to_vec()),
                raw_request_content_type: transcript_req_ct,
                raw_response_body: None,
                raw_response_content_type: None,
            });
            return refusal_response(state, &refusal);
        }

        let transcript_resp_headers = redact_header_map(&answer.headers);
        let transcript_resp_ct = answer
            .headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let body = match answer.body {
            ProxyResponseBody::Buffered(bytes) => {
                let mut captured_usage = TranscriptUsage::default();
                let report = if answer.status.is_success() {
                    let bill = if is_count_tokens {
                        gateway_metering::Bill::Nothing
                    } else {
                        serde_json::from_slice::<Value>(&bytes)
                            .ok()
                            .and_then(|json| extract_usage(&json))
                            .map(|u| {
                                let m = token_usage_to_metering(u, answer.provider);
                                captured_usage = metering_usage_to_transcript(&m);
                                m
                            })
                            .map_or(
                                gateway_metering::Bill::Unknown,
                                gateway_metering::Bill::Usage,
                            )
                    };
                    TurnReport {
                        bill,
                        status_code: Some(answer.status.as_u16()),
                        outcome: gateway_metering::Outcome::Answered,
                    }
                } else {
                    TurnReport::refused(answer.status.as_u16())
                };
                let completed_at = Utc::now();
                if let Err(err) = turn.settle(report, completed_at).await {
                    tracing::warn!(%err, "failed to settle buffered turn");
                }
                pre_answer_guard.disarm();
                state.transcripts.record_background(RawCapture {
                    source_record_id: Some(format!(
                        "proxy:{turn_id}:{}",
                        random_proxy_capture_suffix()
                    )),
                    usage_ledger_v2_id: Some(turn_id),
                    recorded_at: started_at,
                    completed_at: Some(completed_at),
                    app_id: app.app_name.clone(),
                    project: transcript_attr.project,
                    issue_id: transcript_attr.issue,
                    agent_id: transcript_attr.agent,
                    session_id: transcript_attr.session,
                    provider: answer.provider.as_str().to_string(),
                    account_id: Some(answer.upstream_name.clone()),
                    model: served_model,
                    requested_model: transcript_requested_model,
                    modality: TranscriptModality::Text,
                    track: Track::DirectHttp.as_str().to_string(),
                    dialect: transcript_dialect,
                    http_method: Some(transcript_http_method),
                    request_path: Some(transcript_path),
                    request_query: transcript_query,
                    status_code: Some(i32::from(answer.status.as_u16())),
                    latency_ms: Some(started_instant.elapsed().as_millis() as i64),
                    streaming: false,
                    usage: captured_usage,
                    raw_request_headers: transcript_req_headers,
                    raw_response_headers: transcript_resp_headers,
                    raw_request_body: Some(transcript_req_body.to_vec()),
                    raw_request_content_type: transcript_req_ct,
                    raw_response_body: Some(bytes.to_vec()),
                    raw_response_content_type: transcript_resp_ct,
                });
                Body::from(bytes)
            }
            ProxyResponseBody::Streaming(stream) => {
                pre_answer_guard.disarm();
                metered_stream_body(
                    stream,
                    turn,
                    answer.stream_usage,
                    abort,
                    shutdown,
                    answer.status,
                    answer.provider,
                    is_count_tokens,
                    StreamTranscriptCapture {
                        recorder: state.transcripts.clone(),
                        source_record_id: format!(
                            "proxy:{turn_id}:{}",
                            random_proxy_capture_suffix()
                        ),
                        usage_ledger_v2_id: Some(turn_id),
                        recorded_at: started_at,
                        started_instant,
                        app_id: app.app_name.clone(),
                        attribution: transcript_attr,
                        provider: answer.provider,
                        account_id: answer.upstream_name.clone(),
                        model: served_model,
                        requested_model: transcript_requested_model,
                        dialect: transcript_dialect,
                        http_method: transcript_http_method,
                        request_path: transcript_path,
                        request_query: transcript_query,
                        status_code: i32::from(answer.status.as_u16()),
                        raw_request_headers: transcript_req_headers,
                        raw_response_headers: transcript_resp_headers,
                        raw_request_body: transcript_req_body,
                        raw_request_content_type: transcript_req_ct,
                        raw_response_content_type: transcript_resp_ct,
                        response_chunks: Vec::new(),
                        response_truncated: false,
                        reserved_live_bytes: 0,
                        latest_usage: TokenUsage::default(),
                        flushed: false,
                    },
                )
            }
        };

        let mut response = Response::new(body);
        *response.status_mut() = answer.status;
        *response.headers_mut() = answer.headers;
        if let Ok(name) = HeaderValue::from_str(&answer.upstream_name) {
            response.headers_mut().insert(HEADER_GATEWAY_UPSTREAM, name);
        }
        response
    }
}

struct MeteringInspection {
    model: Option<String>,
    estimate: Usage,
    fingerprint: Option<Fingerprint>,
}

fn preflight_header_and_path_check(request: &ProxyRequest) -> Result<(), ProxyError> {
    if is_retired_provider(&request.path) {
        return Err(ProxyError::Guard(
            gateway_core::GuardError::RetiredProvider {
                provider: request.path.clone(),
                message: "Kimi and Moonshot models/paths are retired and rejected by policy."
                    .to_string(),
            },
        ));
    }
    check_caller_auth_headers(&request.headers, "direct_http")?;
    Ok(())
}

fn preflight_body_check(body: &[u8]) -> Result<(), ProxyError> {
    if let Ok(inspection) = inspect_request_body_json(body) {
        for model in inspection
            .model
            .iter()
            .chain(inspection.models.iter())
            .chain(inspection.tool_models.iter())
        {
            if is_retired_provider(model) {
                return Err(ProxyError::Guard(
                    gateway_core::GuardError::RetiredProvider {
                        provider: model.clone(),
                        message: "Kimi and Moonshot models are retired and rejected by policy."
                            .to_string(),
                    },
                ));
            }
        }
    }
    Ok(())
}

/// Upstream timeouts, transport failures, and unreadable upstream responses may occur after the
/// provider has already performed billable work, so they settle as `interrupted()` (charging the
/// reservation). Errors that happen strictly before upstream execution (including pre-connect
/// `AllUpstreamsFailed`) settle as `refused()`.
fn report_for_proxy_error(error: &ProxyError) -> TurnReport {
    match error {
        ProxyError::UpstreamTimeout
        | ProxyError::UpstreamTransport(_)
        | ProxyError::UpstreamResponse(_) => TurnReport::interrupted(),
        _ => TurnReport::refused(error.status_code().as_u16()),
    }
}

fn is_gemini_count_tokens(path: &str) -> bool {
    path.strip_prefix(GEMINI_MODELS_PATH)
        .and_then(|tail| validate_gemini_model_path(tail).ok())
        .is_some_and(|(_, action)| action == "countTokens")
}

fn inspect_for_metering(
    request: &ProxyRequest,
    default_max_output_tokens: u64,
) -> MeteringInspection {
    let path_model = request
        .path
        .strip_prefix(GEMINI_MODELS_PATH)
        .and_then(|tail| validate_gemini_model_path(tail).ok())
        .map(|(model, _)| model.to_string());

    let body_json = serde_json::from_slice::<Value>(&request.body).ok();
    let body_model = body_json
        .as_ref()
        .and_then(|v| v.get("model"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let estimate = if is_gemini_count_tokens(&request.path) {
        Usage::default()
    } else {
        let default_floor = default_max_output_tokens.max(1);
        let output_limit = body_json
            .as_ref()
            .map(|json| extract_output_limit(json, request.source_dialect, default_floor))
            .unwrap_or(default_floor);
        // Honest prompt estimate (~4 bytes per token, minimum 1) + requested output limit.
        let input_estimate = (request.body.len() as u64).div_ceil(4).max(1);
        Usage {
            input_tokens: input_estimate,
            output_tokens: output_limit,
            ..Usage::default()
        }
    };

    let fingerprint = body_json
        .as_ref()
        .and_then(extract_fingerprint_slice)
        .map(Fingerprint::of);

    MeteringInspection {
        model: path_model.or(body_model),
        estimate,
        fingerprint,
    }
}

/// Parses an output-limit or multiplier JSON value conservatively so coerced floats/strings or
/// malformed non-null values cannot be skipped in favour of a low decoy field.
fn parse_positive_limit_value(val: &Value, floor_on_non_integer: u64) -> Option<u64> {
    if val.is_null() {
        return None;
    }
    if let Some(n) = val.as_u64() {
        return (n > 0).then_some(n);
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f >= 1.0 {
            let rounded = if f >= u64::MAX as f64 {
                u64::MAX
            } else {
                f.ceil() as u64
            };
            return Some(rounded.max(floor_on_non_integer));
        }
        return Some(floor_on_non_integer);
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if let Ok(n) = trimmed.parse::<u64>() {
            return Some(n.max(floor_on_non_integer));
        }
        if let Ok(f) = trimmed.parse::<f64>() {
            if f.is_finite() && f >= 1.0 {
                let rounded = if f >= u64::MAX as f64 {
                    u64::MAX
                } else {
                    f.ceil() as u64
                };
                return Some(rounded.max(floor_on_non_integer));
            }
        }
        return Some(floor_on_non_integer);
    }
    Some(floor_on_non_integer)
}

/// Extracts the honest output-token upper bound for the request's dialect.
///
/// Only keys valid for the dialect are inspected. When multiple valid keys are present, the
/// maximum positive value wins so a decoy `"max_output_tokens": 0` cannot understate
/// `"max_tokens": 100000`. Non-null non-integer values are floored at `default_max_output_tokens`
/// so a coerced float/string cannot be skipped in favour of a small decoy. Multi-choice
/// multipliers (`n`, `candidateCount`, `candidate_count`) always apply, including to the fallback
/// default when no output limit key is present.
pub(crate) fn extract_output_limit(
    json: &Value,
    dialect: Option<ApiDialect>,
    default_max_output_tokens: u64,
) -> u64 {
    let default_floor = default_max_output_tokens.max(1);
    let max_positive =
        |vals: &[Option<u64>]| vals.iter().copied().flatten().filter(|&v| v > 0).max();
    let parse_limit =
        |v: Option<&Value>| v.and_then(|v| parse_positive_limit_value(v, default_floor));
    let parse_mult = |v: Option<&Value>| v.and_then(|v| parse_positive_limit_value(v, 1));

    match dialect {
        Some(ApiDialect::AnthropicMessages) => {
            max_positive(&[parse_limit(json.get("max_tokens"))]).unwrap_or(default_floor)
        }
        Some(ApiDialect::GeminiGenerateContent) => {
            let cfg_limit = |cfg_key: &str| {
                json.get(cfg_key).and_then(|cfg| {
                    max_positive(&[
                        parse_limit(cfg.get("maxOutputTokens")),
                        parse_limit(cfg.get("max_output_tokens")),
                    ])
                })
            };
            let base = max_positive(&[
                cfg_limit("generationConfig"),
                cfg_limit("generation_config"),
            ])
            .unwrap_or(default_floor);
            let cfg_candidates = |cfg_key: &str| {
                json.get(cfg_key).and_then(|cfg| {
                    max_positive(&[
                        parse_mult(cfg.get("candidateCount")),
                        parse_mult(cfg.get("candidate_count")),
                    ])
                })
            };
            let multiplier = max_positive(&[
                cfg_candidates("generationConfig"),
                cfg_candidates("generation_config"),
            ])
            .unwrap_or(1);
            base.saturating_mul(multiplier)
        }
        Some(ApiDialect::OpenAiChat) | None => {
            let base = max_positive(&[
                parse_limit(json.get("max_completion_tokens")),
                parse_limit(json.get("max_tokens")),
                parse_limit(json.get("max_output_tokens")),
            ])
            .unwrap_or(default_floor);
            let multiplier = parse_mult(json.get("n")).filter(|&n| n > 0).unwrap_or(1);
            base.saturating_mul(multiplier)
        }
    }
}

fn extract_fingerprint_slice(json: &Value) -> Option<Vec<u8>> {
    if let Some(last) = json
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
    {
        return serde_json::to_vec(last).ok();
    }
    if let Some(last) = json
        .get("contents")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
    {
        return serde_json::to_vec(last).ok();
    }
    if let Some(input) = json.get("input") {
        return serde_json::to_vec(input).ok();
    }
    None
}

pub(crate) fn token_usage_to_metering(usage: TokenUsage, provider: ProviderKind) -> Usage {
    let raw_input = usage.input_tokens.unwrap_or(0);
    let cache_read = usage.cache_read_tokens.unwrap_or(0);
    let cache_write = usage.cache_write_tokens.unwrap_or(0);
    let reasoning = usage.reasoning_tokens.unwrap_or(0);

    match provider {
        ProviderKind::Anthropic => {
            // Anthropic reports non-cached input, cache_read, and cache_creation separately.
            let output = usage
                .output_tokens
                .unwrap_or_else(|| usage.total_tokens.unwrap_or(0).saturating_sub(raw_input));
            Usage {
                input_tokens: raw_input,
                output_tokens: output,
                cache_read_tokens: cache_read,
                cache_write_tokens: cache_write,
                reasoning_tokens: reasoning,
                ..Usage::default()
            }
        }
        ProviderKind::Gemini | ProviderKind::VertexAi => {
            // Gemini promptTokenCount includes cachedContentTokenCount, whereas
            // candidatesTokenCount excludes thoughtsTokenCount.
            let non_cached_input = raw_input.saturating_sub(cache_read);
            let output = usage.output_tokens.unwrap_or_else(|| {
                usage
                    .total_tokens
                    .unwrap_or(0)
                    .saturating_sub(raw_input)
                    .saturating_sub(reasoning)
            });
            Usage {
                input_tokens: non_cached_input,
                output_tokens: output,
                cache_read_tokens: cache_read,
                cache_write_tokens: cache_write,
                reasoning_tokens: reasoning,
                ..Usage::default()
            }
        }
        _ => {
            // OpenAI and OpenAI-compatible providers include cached_tokens inside prompt_tokens
            // and reasoning_tokens inside completion_tokens.
            let output = usage
                .output_tokens
                .unwrap_or_else(|| usage.total_tokens.unwrap_or(0).saturating_sub(raw_input));
            let raw = Usage {
                input_tokens: raw_input,
                output_tokens: output,
                cache_read_tokens: cache_read,
                cache_write_tokens: cache_write,
                reasoning_tokens: reasoning,
                ..Usage::default()
            };
            raw.split_totals().unwrap_or(raw)
        }
    }
}

/// Maximum streamed response bytes buffered in memory per turn for transcript capture (16 MiB, H3).
const MAX_STREAM_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

fn random_proxy_capture_suffix() -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

fn metering_usage_to_transcript(usage: &Usage) -> TranscriptUsage {
    TranscriptUsage {
        input_tokens: usage.input_tokens as i64,
        output_tokens: usage.output_tokens as i64,
        cache_read_tokens: usage.cache_read_tokens as i64,
        cache_write_tokens: usage.cache_write_tokens as i64,
        reasoning_tokens: usage.reasoning_tokens as i64,
        audio_input_ms: usage.audio_input_ms as i64,
        audio_output_ms: usage.audio_output_ms as i64,
        tts_characters: usage.tts_characters as i64,
        cost_usd_micros: None,
    }
}

struct StreamTranscriptCapture {
    recorder: TranscriptRecorder,
    source_record_id: String,
    usage_ledger_v2_id: Option<i64>,
    recorded_at: chrono::DateTime<Utc>,
    started_instant: Instant,
    app_id: String,
    attribution: RequestAttribution,
    provider: ProviderKind,
    account_id: String,
    model: String,
    requested_model: Option<String>,
    dialect: TranscriptDialect,
    http_method: String,
    request_path: String,
    request_query: Option<String>,
    status_code: i32,
    raw_request_headers: std::collections::BTreeMap<String, Vec<String>>,
    raw_response_headers: std::collections::BTreeMap<String, Vec<String>>,
    raw_request_body: Bytes,
    raw_request_content_type: Option<String>,
    raw_response_content_type: Option<String>,
    response_chunks: Vec<u8>,
    response_truncated: bool,
    reserved_live_bytes: usize,
    latest_usage: TokenUsage,
    flushed: bool,
}

impl StreamTranscriptCapture {
    fn push_chunk(&mut self, bytes: &[u8]) {
        if self.response_truncated {
            return;
        }
        let remaining = MAX_STREAM_CAPTURE_BYTES.saturating_sub(self.response_chunks.len());
        let take = bytes.len().min(remaining);
        if take < bytes.len() {
            self.response_truncated = true;
            tracing::warn!(
                max_bytes = MAX_STREAM_CAPTURE_BYTES,
                "streaming proxy transcript response exceeded capture cap; truncating"
            );
        }
        if take > 0 {
            if self
                .recorder
                .try_reserve_live_bytes_for_app(&self.app_id, take)
            {
                self.reserved_live_bytes = self.reserved_live_bytes.saturating_add(take);
                self.response_chunks.extend_from_slice(&bytes[..take]);
            } else {
                self.response_truncated = true;
                tracing::warn!(
                    "streaming proxy transcript response exceeded live capture byte budget; truncating"
                );
            }
        }
    }

    fn release_reserved_bytes(&mut self) {
        if self.reserved_live_bytes > 0 {
            self.recorder
                .release_live_bytes_for_app(&self.app_id, self.reserved_live_bytes);
            self.reserved_live_bytes = 0;
        }
    }

    fn set_latest_usage(&mut self, usage: TokenUsage) {
        if !usage.is_empty() {
            self.latest_usage = usage;
        }
    }

    fn flush(&mut self, outcome: &'static str) {
        if self.flushed {
            return;
        }
        self.flushed = true;
        self.release_reserved_bytes();
        let completed_at = Utc::now();
        let usage = if self.latest_usage.is_empty() {
            TranscriptUsage::default()
        } else {
            let m = token_usage_to_metering(self.latest_usage.clone(), self.provider);
            metering_usage_to_transcript(&m)
        };
        let mut raw_response_headers = std::mem::take(&mut self.raw_response_headers);
        raw_response_headers.insert(
            "x-gateway-transcript-outcome".to_string(),
            vec![outcome.to_string()],
        );
        if self.response_truncated {
            raw_response_headers.insert(
                "x-gateway-transcript-response-truncated".to_string(),
                vec!["true".to_string()],
            );
        }
        let raw_response_body =
            (!self.response_chunks.is_empty()).then(|| std::mem::take(&mut self.response_chunks));
        self.recorder.record_background(RawCapture {
            source_record_id: Some(std::mem::take(&mut self.source_record_id)),
            usage_ledger_v2_id: self.usage_ledger_v2_id,
            recorded_at: self.recorded_at,
            completed_at: Some(completed_at),
            app_id: std::mem::take(&mut self.app_id),
            project: self.attribution.project.take(),
            issue_id: self.attribution.issue.take(),
            agent_id: self.attribution.agent.take(),
            session_id: self.attribution.session.take(),
            provider: self.provider.as_str().to_string(),
            account_id: Some(std::mem::take(&mut self.account_id)),
            model: std::mem::take(&mut self.model),
            requested_model: self.requested_model.take(),
            modality: TranscriptModality::Text,
            track: Track::DirectHttp.as_str().to_string(),
            dialect: self.dialect,
            http_method: Some(std::mem::take(&mut self.http_method)),
            request_path: Some(std::mem::take(&mut self.request_path)),
            request_query: self.request_query.take(),
            status_code: Some(self.status_code),
            latency_ms: Some(self.started_instant.elapsed().as_millis() as i64),
            streaming: true,
            usage,
            raw_request_headers: std::mem::take(&mut self.raw_request_headers),
            raw_response_headers,
            raw_request_body: Some(self.raw_request_body.to_vec()),
            raw_request_content_type: self.raw_request_content_type.take(),
            raw_response_body,
            raw_response_content_type: self.raw_response_content_type.take(),
        });
    }
}

impl Drop for StreamTranscriptCapture {
    fn drop(&mut self) {
        if !self.flushed {
            self.flush("client_disconnected");
        } else {
            self.release_reserved_bytes();
        }
    }
}

struct PreAnswerDisconnectGuard {
    recorder: TranscriptRecorder,
    turn_id: i64,
    started_at: DateTime<Utc>,
    started_instant: Instant,
    app_id: String,
    attribution: RequestAttribution,
    provider: ProviderKind,
    model: String,
    requested_model: Option<String>,
    dialect: TranscriptDialect,
    http_method: String,
    request_path: String,
    request_query: Option<String>,
    raw_request_headers: std::collections::BTreeMap<String, Vec<String>>,
    raw_request_body: Bytes,
    raw_request_content_type: Option<String>,
    armed: bool,
}

impl PreAnswerDisconnectGuard {
    #[allow(clippy::too_many_arguments)]
    fn new(
        recorder: TranscriptRecorder,
        turn_id: i64,
        started_at: DateTime<Utc>,
        started_instant: Instant,
        app_id: String,
        attribution: RequestAttribution,
        provider: ProviderKind,
        model: String,
        requested_model: Option<String>,
        dialect: TranscriptDialect,
        http_method: String,
        request_path: String,
        request_query: Option<String>,
        raw_request_headers: std::collections::BTreeMap<String, Vec<String>>,
        raw_request_body: Bytes,
        raw_request_content_type: Option<String>,
    ) -> Self {
        Self {
            recorder,
            turn_id,
            started_at,
            started_instant,
            app_id,
            attribution,
            provider,
            model,
            requested_model,
            dialect,
            http_method,
            request_path,
            request_query,
            raw_request_headers,
            raw_request_body,
            raw_request_content_type,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PreAnswerDisconnectGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut raw_response_headers = std::collections::BTreeMap::new();
        raw_response_headers.insert(
            "x-gateway-transcript-outcome".to_string(),
            vec!["client_disconnected_before_response".to_string()],
        );
        self.recorder.record_background(RawCapture {
            source_record_id: Some(format!(
                "proxy:{}:{}",
                self.turn_id,
                random_proxy_capture_suffix()
            )),
            usage_ledger_v2_id: Some(self.turn_id),
            recorded_at: self.started_at,
            completed_at: Some(Utc::now()),
            app_id: std::mem::take(&mut self.app_id),
            project: self.attribution.project.take(),
            issue_id: self.attribution.issue.take(),
            agent_id: self.attribution.agent.take(),
            session_id: self.attribution.session.take(),
            provider: self.provider.as_str().to_string(),
            account_id: None,
            model: std::mem::take(&mut self.model),
            requested_model: self.requested_model.take(),
            modality: TranscriptModality::Text,
            track: Track::DirectHttp.as_str().to_string(),
            dialect: self.dialect,
            http_method: Some(std::mem::take(&mut self.http_method)),
            request_path: Some(std::mem::take(&mut self.request_path)),
            request_query: self.request_query.take(),
            status_code: None,
            latency_ms: Some(self.started_instant.elapsed().as_millis() as i64),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: std::mem::take(&mut self.raw_request_headers),
            raw_response_headers,
            raw_request_body: Some(self.raw_request_body.to_vec()),
            raw_request_content_type: self.raw_request_content_type.take(),
            raw_response_body: None,
            raw_response_content_type: None,
        });
    }
}

struct MeteredStreamState {
    stream: ByteStream,
    turn: Option<Turn>,
    usage_rx: Option<watch::Receiver<TokenUsage>>,
    abort: CancellationToken,
    shutdown: CancellationToken,
    status: StatusCode,
    provider: ProviderKind,
    is_count_tokens: bool,
    latest_usage: TokenUsage,
    last_covered_at: Option<Instant>,
    last_covered_tokens: u64,
    done: bool,
    transcript: StreamTranscriptCapture,
}

impl MeteredStreamState {
    async fn settle_now(&mut self, report: TurnReport, outcome: &'static str) {
        if let Some(turn) = self.turn.take() {
            if let Err(err) = turn.settle(report, Utc::now()).await {
                tracing::warn!(%err, "failed to settle streaming turn");
            }
        }
        self.transcript.set_latest_usage(self.latest_usage.clone());
        self.transcript.flush(outcome);
    }

    fn should_cover(&self, now: Instant, total_tokens: u64) -> bool {
        match self.last_covered_at {
            None => true,
            Some(prev) => {
                now.saturating_duration_since(prev) >= COVER_MIN_INTERVAL
                    || total_tokens.saturating_sub(self.last_covered_tokens) >= COVER_TOKEN_DELTA
            }
        }
    }
}

/// Relays a streaming proxy response lazily while calling throttled `Turn::cover` on usage updates
/// and `Turn::settle` when the stream completes, errors, is aborted, or is cancelled on shutdown.
/// Dropping this stream without reaching completion drops `Turn`, whose `Reservation::drop`
/// settles via the circuit breaker's tracked background task set (drained on shutdown).
#[allow(clippy::too_many_arguments)]
fn metered_stream_body(
    stream: ByteStream,
    turn: Turn,
    usage_rx: Option<watch::Receiver<TokenUsage>>,
    abort: CancellationToken,
    shutdown: CancellationToken,
    status: StatusCode,
    provider: ProviderKind,
    is_count_tokens: bool,
    transcript: StreamTranscriptCapture,
) -> Body {
    let state = MeteredStreamState {
        stream,
        turn: Some(turn),
        usage_rx,
        abort,
        shutdown,
        status,
        provider,
        is_count_tokens,
        latest_usage: TokenUsage::default(),
        last_covered_at: None,
        last_covered_tokens: 0,
        done: false,
        transcript,
    };

    let out_stream = futures_util::stream::unfold(state, |mut st| async move {
        if st.done {
            return None;
        }

        let next_part = tokio::select! {
            biased;
            () = st.shutdown.cancelled() => {
                st.abort.cancel();
                st.done = true;
                st.settle_now(TurnReport::interrupted(), "server_shutting_down").await;
                return Some((
                    Err(std::io::Error::other("stream cancelled by server shutdown")),
                    st,
                ));
            }
            () = st.abort.cancelled() => {
                st.done = true;
                st.settle_now(TurnReport::interrupted(), "aborted").await;
                return Some((
                    Err(std::io::Error::other("request aborted by runaway circuit breaker")),
                    st,
                ));
            }
            part = st.stream.next() => part,
        };

        // Cover newly observed streaming usage at a throttled cadence so chunk-by-chunk updates
        // do not hammer the metering store (M6).
        if let Some(rx_usage) = st.usage_rx.as_mut() {
            let current = rx_usage.borrow_and_update().clone();
            if current != st.latest_usage && !current.is_empty() {
                st.latest_usage = current.clone();
                st.transcript.set_latest_usage(current.clone());
                let metering_usage = token_usage_to_metering(current, st.provider);
                let total_tokens = metering_usage
                    .input_tokens
                    .saturating_add(metering_usage.output_tokens)
                    .saturating_add(metering_usage.cache_read_tokens)
                    .saturating_add(metering_usage.cache_write_tokens)
                    .saturating_add(metering_usage.reasoning_tokens);
                let now_inst = Instant::now();
                if st.should_cover(now_inst, total_tokens) {
                    if let Some(turn) = st.turn.as_mut() {
                        match turn.cover(&metering_usage, Utc::now()).await {
                            Ok(()) => {
                                st.last_covered_at = Some(now_inst);
                                st.last_covered_tokens = total_tokens;
                            }
                            Err(err) => {
                                tracing::warn!(%err, "streaming turn exceeded cap during cover");
                                st.abort.cancel();
                                st.done = true;
                                st.settle_now(TurnReport::interrupted(), "cap_exceeded")
                                    .await;
                                return Some((
                                    Err(std::io::Error::other("stream stopped by metering cap")),
                                    st,
                                ));
                            }
                        }
                    }
                }
            }
        }

        match next_part {
            Some(Ok(bytes)) => {
                st.transcript.push_chunk(&bytes);
                Some((Ok(bytes), st))
            }
            Some(Err(err)) => {
                st.done = true;
                st.settle_now(TurnReport::interrupted(), "upstream_error")
                    .await;
                Some((Err(std::io::Error::other(err.redacted_message(&[]))), st))
            }
            None => {
                st.done = true;
                if let Some(rx_usage) = st.usage_rx.as_mut() {
                    let final_usage = rx_usage.borrow_and_update().clone();
                    if !final_usage.is_empty() {
                        st.latest_usage = final_usage.clone();
                        st.transcript.set_latest_usage(final_usage);
                    }
                }
                let report = if st.status.is_success() {
                    let bill = if st.is_count_tokens {
                        gateway_metering::Bill::Nothing
                    } else if st.latest_usage.is_empty() {
                        gateway_metering::Bill::Unknown
                    } else {
                        gateway_metering::Bill::Usage(token_usage_to_metering(
                            st.latest_usage.clone(),
                            st.provider,
                        ))
                    };
                    TurnReport {
                        bill,
                        status_code: Some(st.status.as_u16()),
                        outcome: gateway_metering::Outcome::Answered,
                    }
                } else {
                    TurnReport::refused(st.status.as_u16())
                };
                st.settle_now(report, "completed").await;
                None
            }
        }
    });
    Body::from_stream(out_stream)
}

fn refusal_response(state: &AppState, refusal: &Refusal) -> Response {
    let now = Utc::now();
    let status = StatusCode::from_u16(refusal.http_status()).unwrap_or(StatusCode::FORBIDDEN);
    if status == StatusCode::FORBIDDEN {
        state
            .metrics
            .record_guard_rejection("direct_http", refusal.code());
    }
    let payload = json!({ "error": refusal.to_json(now) });
    let mut response = (status, Json(payload)).into_response();
    if let Some(secs) = refusal.retry_after_secs(now) {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(secs));
    }
    response
}

async fn read_body(body: Body, max_bytes: usize) -> Result<Bytes, Box<Response>> {
    axum::body::to_bytes(body, max_bytes)
        .await
        .map_err(|error| {
            let mut cause: Option<&(dyn Error + 'static)> = Some(&error);
            while let Some(error) = cause {
                if error.is::<LengthLimitError>() {
                    return Box::new(error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        &format!("the request body has more than {max_bytes} bytes"),
                    ));
                }
                if error.is::<BodyTimeout>() {
                    return Box::new(error_response(
                        StatusCode::REQUEST_TIMEOUT,
                        "request_timeout",
                        "the request body did not arrive in time",
                    ));
                }
                cause = error.source();
            }
            Box::new(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "the request body is not complete",
            ))
        })
}

fn proxy_error_response(state: &AppState, error: &ProxyError) -> Response {
    let status = error.status_code();
    if status == StatusCode::FORBIDDEN {
        state
            .metrics
            .record_guard_rejection("direct_http", error.error_code());
    }
    let mut response = error_response(status, error.error_code(), &error.redacted_message(&[]));
    if let ProxyError::Overloaded { retry_after_secs } = error {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(*retry_after_secs));
    }
    response
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let body = Json(json!({ "error": { "code": code, "message": message } }));
    (status, body).into_response()
}

fn wants_translation(headers: &HeaderMap) -> bool {
    headers
        .get(HEADER_GATEWAY_TRANSLATE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes"
            )
        })
}

fn extract_requested_model(
    dialect: Option<ApiDialect>,
    path: &str,
    body: &Bytes,
) -> Option<String> {
    if dialect == Some(ApiDialect::GeminiGenerateContent) {
        if let Some(rest) = path.strip_prefix("/v1beta/models/") {
            let model = rest.split(':').next().unwrap_or(rest).trim();
            if !model.is_empty() {
                return Some(model.to_string());
            }
        }
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|m| m.as_str())
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
        })
}

/// Snapshots the `AccountRef` (ID + UID + provider + auth class) of each candidate upstream
/// before forwarding so quota attribution uses the exact account identity selected for the
/// request rather than doing a post-response name lookup.
async fn resolve_candidate_accounts(
    state: &AppState,
    preferred_providers: &[ProviderKind],
    translate_opt_in: bool,
    headers: &HeaderMap,
) -> HashMap<String, AccountRef> {
    let pinned = if state.config.allow_upstream_pinning {
        headers
            .get(HEADER_GATEWAY_UPSTREAM)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let candidate_names: Vec<&str> = state
        .config
        .upstreams
        .iter()
        .filter(|u| u.enabled)
        .filter(|u| match pinned {
            Some(name) => u.name == name,
            None => translate_opt_in || preferred_providers.contains(&u.provider),
        })
        .map(|u| u.name.as_str())
        .collect();

    if candidate_names.is_empty() {
        return HashMap::new();
    }

    let store = state.pool_runtime.pool_store();
    let mut resolved = HashMap::with_capacity(candidate_names.len());
    let resolve = async {
        for name in candidate_names {
            match store.account(name).await {
                Ok(Some(account)) => {
                    if let Some(account_ref) = account.reference() {
                        resolved.insert(name.to_string(), account_ref);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        upstream = %name,
                        error = %err,
                        "failed to pre-resolve pool account reference before forwarding"
                    );
                }
            }
        }
    };

    if tokio::time::timeout(ACCOUNT_PRE_RESOLVE_TIMEOUT, resolve)
        .await
        .is_err()
    {
        warn!(
            resolved_count = resolved.len(),
            "timed out pre-resolving pool account references before forwarding; keeping partial results"
        );
    }
    resolved
}

/// Records provider quota headers asynchronously in a bounded background task so a slow pool
/// store never stalls returning the upstream response to the caller.
fn spawn_proxy_quota_report(
    state: &AppState,
    account_ref: AccountRef,
    headers: &HeaderMap,
    model: Option<String>,
) {
    let now = Utc::now();
    let readings = state
        .pool_runtime
        .quota_reader()
        .read_quota(headers, model.as_deref(), now);
    if readings.is_empty() {
        return;
    }

    let Ok(permit) = Arc::clone(quota_write_semaphore()).try_acquire_owned() else {
        warn!(
            account = %account_ref.id,
            "dropping async quota report because background quota write queue is saturated"
        );
        return;
    };

    let scheduler = state.pool_runtime.scheduler().clone();
    tokio::spawn(async move {
        let _permit = permit;
        match tokio::time::timeout(
            ASYNC_QUOTA_WRITE_TIMEOUT,
            scheduler.report_usage(&account_ref, model.as_deref(), 0, &readings, now),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(
                    account = %account_ref.id,
                    uid = %account_ref.uid,
                    error = %err,
                    "failed to report proxy quota headers to pool scheduler"
                );
            }
            Err(_) => {
                warn!(
                    account = %account_ref.id,
                    uid = %account_ref.uid,
                    "timed out reporting proxy quota headers to pool scheduler"
                );
            }
        }
    });
}
