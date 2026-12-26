//! The routes that forward requests to an upstream.

use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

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
use gateway_pools::AccountRef;
use gateway_proxy::{
    ApiDialect, Caller, ProxyError, ProxyRequest, ProxyResponseBody, HEADER_GATEWAY_TRANSLATE,
    HEADER_GATEWAY_UPSTREAM,
};
use http_body_util::LengthLimitError;
use serde_json::json;
use tokio::sync::Semaphore;
use tracing::warn;

use crate::serve::BodyTimeout;
use crate::{AppState, AuthenticatedApp};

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
        let answer = match state.proxy.forward_admitted(permit, request).await {
            Ok(answer) => answer,
            Err(error) => return proxy_error_response(state, &error),
        };

        if let Some(account_ref) = candidate_accounts.remove(&answer.upstream_name) {
            spawn_proxy_quota_report(state, account_ref, &answer.quota_headers, requested_model);
        }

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
