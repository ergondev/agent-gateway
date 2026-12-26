//! The routes that forward requests to an upstream.

use std::error::Error;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Request, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use futures_util::StreamExt;
use gateway_core::{is_retired_provider, ProviderKind, RequestAttribution, Track};
use gateway_metering::{
    AppPolicy, Attribution, Caps, Fingerprint, MeteringError, Modality, Refusal, Turn, TurnReport,
    TurnRequest, Usage,
};
use gateway_proxy::{
    check_caller_auth_headers, extract_usage, inspect_request_body_json,
    validate_gemini_model_path, ApiDialect, ByteStream, Caller, ProxyError, ProxyRequest,
    ProxyResponseBody, TokenUsage, HEADER_GATEWAY_TRANSLATE, HEADER_GATEWAY_UPSTREAM,
};
use http_body_util::LengthLimitError;
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::serve::BodyTimeout;
use crate::{AppState, AuthenticatedApp};

const GEMINI_MODELS_PATH: &str = "/v1beta/models/";
/// Assigned when neither session nor agent attribution is supplied (PR #14 L1),
/// so the runaway circuit breaker always tracks the scope.
const DEFAULT_SESSION_NAME: &str = "default";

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

        let request = ProxyRequest {
            method: parts.method,
            path: self.path,
            query: parts.uri.query().map(str::to_string),
            translate_opt_in: wants_translation(&parts.headers),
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
        let body_check = tokio::task::spawn_blocking(move || preflight_body_check(&body_for_check))
            .await
            .unwrap_or(Ok(()));
        if let Err(error) = body_check {
            return proxy_error_response(state, &error);
        }

        // Resolve the target provider before admission so allowed_providers is enforced (PR #14 L2).
        let target_provider = match state.proxy.resolve_target_provider(&request) {
            Ok(provider) => provider,
            Err(error) => return proxy_error_response(state, &error),
        };

        let parsed = inspect_for_metering(&request);
        let model = parsed.model.unwrap_or_else(|| "unknown".to_string());

        // PR #14 L1: always supply a session name when neither session nor agent is present.
        if request_attribution.session.is_none() && request_attribution.agent.is_none() {
            request_attribution.session = Some(DEFAULT_SESSION_NAME.to_string());
        }

        let policy = AppPolicy {
            allowed_models: app.allowed_models.clone(),
            allowed_providers: state.allowed_providers.clone(),
            deny_by_default: state.deny_by_default_models,
            daily: Caps {
                usd_micros: app.daily_usd_micros_cap,
                tokens: app.daily_token_cap,
            },
            request: Caps::default(),
        };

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

        let abort = turn.abort_token();
        let answer = match state
            .proxy
            .forward_admitted_with_abort(permit, request, Some(abort.clone()))
            .await
        {
            Ok(answer) => answer,
            Err(ProxyError::Aborted) => {
                let refusal = turn.aborted().await;
                if let Err(err) = turn.settle(TurnReport::interrupted(), Utc::now()).await {
                    tracing::warn!(%err, "failed to settle aborted turn");
                }
                return refusal_response(state, &refusal);
            }
            Err(error) => {
                let report = TurnReport::refused(error.status_code().as_u16());
                if let Err(err) = turn.settle(report, Utc::now()).await {
                    tracing::warn!(%err, "failed to settle failed turn");
                }
                return proxy_error_response(state, &error);
            }
        };

        let served_model = answer.model.clone().unwrap_or(model);
        if let Err(refusal) = turn.served_by(
            answer.provider,
            Some(answer.upstream_name.clone()),
            served_model,
        ) {
            if let Err(err) = turn.settle(TurnReport::interrupted(), Utc::now()).await {
                tracing::warn!(%err, "failed to settle refused failover turn");
            }
            return refusal_response(state, &refusal);
        }

        let body = match answer.body {
            ProxyResponseBody::Buffered(bytes) => {
                let report = if answer.status.is_success() {
                    let usage = serde_json::from_slice::<Value>(&bytes)
                        .ok()
                        .and_then(|json| extract_usage(&json))
                        .map(token_usage_to_metering)
                        .unwrap_or_default();
                    TurnReport {
                        bill: gateway_metering::Bill::Usage(usage),
                        status_code: Some(answer.status.as_u16()),
                        outcome: gateway_metering::Outcome::Answered,
                    }
                } else {
                    TurnReport::refused(answer.status.as_u16())
                };
                if let Err(err) = turn.settle(report, Utc::now()).await {
                    tracing::warn!(%err, "failed to settle buffered turn");
                }
                Body::from(bytes)
            }
            ProxyResponseBody::Streaming(stream) => {
                metered_stream_body(stream, turn, answer.stream_usage, abort, answer.status)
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

fn inspect_for_metering(request: &ProxyRequest) -> MeteringInspection {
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

    let output_limit = body_json
        .as_ref()
        .and_then(extract_output_limit)
        .unwrap_or(0);
    // Honest prompt estimate (~4 bytes per token, minimum 1) + requested output limit.
    let input_estimate = (request.body.len() as u64).div_ceil(4).max(1);
    let estimate = Usage {
        input_tokens: input_estimate,
        output_tokens: output_limit,
        ..Usage::default()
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

fn extract_output_limit(json: &Value) -> Option<u64> {
    for key in ["max_output_tokens", "max_completion_tokens", "max_tokens"] {
        if let Some(limit) = json.get(key).and_then(Value::as_u64) {
            return Some(limit);
        }
    }
    json.get("generationConfig")
        .and_then(|cfg| cfg.get("maxOutputTokens"))
        .and_then(Value::as_u64)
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

fn token_usage_to_metering(usage: TokenUsage) -> Usage {
    let input = usage.input_tokens.unwrap_or(0);
    let output = usage
        .output_tokens
        .unwrap_or_else(|| usage.total_tokens.unwrap_or(0).saturating_sub(input));
    Usage {
        input_tokens: input,
        output_tokens: output,
        ..Usage::default()
    }
}

struct MeteredStreamState {
    stream: ByteStream,
    turn: Option<Turn>,
    usage_rx: Option<watch::Receiver<TokenUsage>>,
    abort: CancellationToken,
    status: StatusCode,
    last_covered: TokenUsage,
    done: bool,
}

impl MeteredStreamState {
    async fn settle_now(&mut self, report: TurnReport) {
        if let Some(turn) = self.turn.take() {
            if let Err(err) = turn.settle(report, Utc::now()).await {
                tracing::warn!(%err, "failed to settle streaming turn");
            }
        }
    }
}

impl Drop for MeteredStreamState {
    fn drop(&mut self) {
        if let Some(turn) = self.turn.take() {
            tokio::spawn(async move {
                if let Err(err) = turn.settle(TurnReport::interrupted(), Utc::now()).await {
                    tracing::warn!(%err, "failed to settle dropped streaming turn");
                }
            });
        }
    }
}

/// Relays a streaming proxy response lazily while calling `Turn::cover` on usage updates and
/// `Turn::settle` when the stream completes, errors, is aborted, or is dropped by the caller.
fn metered_stream_body(
    stream: ByteStream,
    turn: Turn,
    usage_rx: Option<watch::Receiver<TokenUsage>>,
    abort: CancellationToken,
    status: StatusCode,
) -> Body {
    let state = MeteredStreamState {
        stream,
        turn: Some(turn),
        usage_rx,
        abort,
        status,
        last_covered: TokenUsage::default(),
        done: false,
    };

    let out_stream = futures_util::stream::unfold(state, |mut st| async move {
        if st.done {
            return None;
        }

        let next_part = tokio::select! {
            biased;
            () = st.abort.cancelled() => {
                st.done = true;
                st.settle_now(TurnReport::interrupted()).await;
                return Some((
                    Err(std::io::Error::other("request aborted by runaway circuit breaker")),
                    st,
                ));
            }
            part = st.stream.next() => part,
        };

        // Cover any newly observed SSE usage before relaying more chunks.
        if let Some(rx_usage) = st.usage_rx.as_mut() {
            let current = rx_usage.borrow_and_update().clone();
            if current != st.last_covered {
                let metering_usage = token_usage_to_metering(current.clone());
                if let Some(turn) = st.turn.as_mut() {
                    match turn.cover(&metering_usage, Utc::now()).await {
                        Ok(()) => {
                            st.last_covered = current;
                        }
                        Err(err) => {
                            tracing::warn!(%err, "streaming turn exceeded cap during cover");
                            st.abort.cancel();
                            st.done = true;
                            st.settle_now(TurnReport::interrupted()).await;
                            return Some((
                                Err(std::io::Error::other("stream stopped by metering cap")),
                                st,
                            ));
                        }
                    }
                }
            }
        }

        match next_part {
            Some(Ok(bytes)) => Some((Ok(bytes), st)),
            Some(Err(err)) => {
                st.done = true;
                st.settle_now(TurnReport::interrupted()).await;
                Some((Err(std::io::Error::other(err.redacted_message(&[]))), st))
            }
            None => {
                st.done = true;
                if let Some(rx_usage) = st.usage_rx.as_mut() {
                    let final_usage = rx_usage.borrow_and_update().clone();
                    if final_usage != st.last_covered {
                        st.last_covered = final_usage;
                    }
                }
                let report = if st.status.is_success() {
                    let usage = token_usage_to_metering(st.last_covered.clone());
                    TurnReport {
                        bill: gateway_metering::Bill::Usage(usage),
                        status_code: Some(st.status.as_u16()),
                        outcome: gateway_metering::Outcome::Answered,
                    }
                } else {
                    TurnReport::refused(st.status.as_u16())
                };
                st.settle_now(report).await;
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
