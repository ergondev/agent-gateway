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
use gateway_core::ProviderKind;
use gateway_proxy::{
    ApiDialect, Caller, ProxyError, ProxyRequest, ProxyResponseBody, HEADER_GATEWAY_TRANSLATE,
    HEADER_GATEWAY_UPSTREAM,
};
use http_body_util::LengthLimitError;
use serde_json::json;
use tracing::warn;

use crate::pools::report_quota_headers;
use crate::serve::BodyTimeout;
use crate::{AppState, AuthenticatedApp};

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
    req: Request,
) -> Response {
    let route = Route {
        path: "/v1/messages".to_string(),
        dialect: Some(ApiDialect::AnthropicMessages),
        providers: &[ProviderKind::Anthropic],
    };
    route.proxy(&state, &app, req).await
}

async fn handle_chat_completions(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    req: Request,
) -> Response {
    let route = Route {
        path: "/v1/chat/completions".to_string(),
        dialect: Some(ApiDialect::OpenAiChat),
        providers: OPENAI_CHAT_PROVIDERS,
    };
    route.proxy(&state, &app, req).await
}

async fn handle_responses(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    req: Request,
) -> Response {
    let route = Route {
        path: "/v1/responses".to_string(),
        dialect: None,
        providers: OPENAI_RESPONSES_PROVIDERS,
    };
    route.proxy(&state, &app, req).await
}

async fn handle_gemini_models(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    Path(model_path): Path<String>,
    req: Request,
) -> Response {
    let route = Route {
        path: format!("/v1beta/models/{model_path}"),
        dialect: Some(ApiDialect::GeminiGenerateContent),
        providers: &[ProviderKind::Gemini],
    };
    route.proxy(&state, &app, req).await
}

struct Route {
    path: String,
    dialect: Option<ApiDialect>,
    providers: &'static [ProviderKind],
}

impl Route {
    async fn proxy(self, state: &AppState, app: &AuthenticatedApp, req: Request) -> Response {
        if has_daily_cap(app) {
            let code = "daily_cap_not_supported";
            state.metrics.record_guard_rejection("direct_http", code);
            return error_response(
                StatusCode::FORBIDDEN,
                code,
                "this app has a daily cap, and the gateway cannot enforce daily caps yet",
            );
        }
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

        let requested_model = extract_requested_model(self.dialect, &self.path, &body);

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
        let answer = match state.proxy.forward_admitted(permit, request).await {
            Ok(answer) => answer,
            Err(error) => return proxy_error_response(state, &error),
        };

        record_proxy_quota_headers(
            state,
            &answer.upstream_name,
            &answer.quota_headers,
            requested_model.as_deref(),
        )
        .await;

        let body = match answer.body {
            ProxyResponseBody::Buffered(bytes) => Body::from(bytes),
            ProxyResponseBody::Streaming(stream) => Body::from_stream(stream.map(|part| {
                part.map_err(|error| std::io::Error::other(error.redacted_message(&[])))
            })),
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

/// Whether the app has a daily cap. The gateway refuses all requests of such an app, because nothing
/// counts its tokens or costs yet. Without this check a configured cap would do nothing, in silence.
///
/// M3.1 (mo-54s419) adds the metering. It must replace this check with the real one.
fn has_daily_cap(app: &AuthenticatedApp) -> bool {
    app.daily_token_cap.is_some() || app.daily_usd_micros_cap.is_some()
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

async fn record_proxy_quota_headers(
    state: &AppState,
    upstream_name: &str,
    headers: &HeaderMap,
    model: Option<&str>,
) {
    let now = Utc::now();
    let reader = state.pool_runtime.quota_reader();
    if reader.read_quota(headers, model, now).is_empty() {
        return;
    }
    let account = match state.pool_runtime.pool_store().account(upstream_name).await {
        Ok(Some(account)) => account,
        Ok(None) => return,
        Err(err) => {
            warn!(
                upstream = %upstream_name,
                error = %err,
                "failed to look up pool account for proxy quota header reporting"
            );
            return;
        }
    };
    let Some(account_ref) = account.reference() else {
        return;
    };
    if let Err(err) = report_quota_headers(
        state.pool_runtime.scheduler(),
        &account_ref,
        reader.as_ref(),
        headers,
        model,
        0,
        now,
    )
    .await
    {
        warn!(
            account = %account_ref.id,
            error = %err,
            "failed to report proxy quota headers to pool scheduler"
        );
    }
}
