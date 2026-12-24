use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures_util::StreamExt;
use gateway_core::ProviderKind;
use gateway_proxy::{
    inspect_request_body_json, validate_gemini_model_path, ApiDialect, ProxyError, ProxyRequest,
    ProxyResponseBody, DEFAULT_MAX_REQUEST_BODY_BYTES, HEADER_GATEWAY_TRANSLATE,
};
use serde_json::json;

use crate::AppState;

const MAX_BODY_LIMIT: usize = DEFAULT_MAX_REQUEST_BODY_BYTES;

pub fn proxy_router() -> Router<AppState> {
    Router::new()
        .route("/v1/messages", post(handle_messages))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/v1/responses", post(handle_responses))
        .route("/v1beta/models/{*path}", post(handle_gemini_models))
        .layer(DefaultBodyLimit::max(MAX_BODY_LIMIT))
}

async fn handle_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    let query = req.uri().query().map(str::to_string);
    let body = match read_request_body(req).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let model_hint = match inspect_request_body_json(&body) {
        Ok(info) => info.model,
        Err(err) => return proxy_error_response(&state, err),
    };
    let translate_opt_in = parse_translate_opt_in(&headers);

    let proxy_req = ProxyRequest {
        method: axum::http::Method::POST,
        path: "/v1/messages".to_string(),
        query,
        headers,
        body,
        source_dialect: Some(ApiDialect::AnthropicMessages),
        preferred_providers: vec![ProviderKind::Anthropic],
        translate_opt_in,
        model_hint,
    };
    dispatch_proxy(&state, proxy_req).await
}

async fn handle_chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    let query = req.uri().query().map(str::to_string);
    let body = match read_request_body(req).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let model_hint = match inspect_request_body_json(&body) {
        Ok(info) => info.model,
        Err(err) => return proxy_error_response(&state, err),
    };
    let translate_opt_in = parse_translate_opt_in(&headers);

    let proxy_req = ProxyRequest {
        method: axum::http::Method::POST,
        path: "/v1/chat/completions".to_string(),
        query,
        headers,
        body,
        source_dialect: Some(ApiDialect::OpenAiChat),
        preferred_providers: vec![
            ProviderKind::OpenAi,
            ProviderKind::Xai,
            ProviderKind::Zai,
            ProviderKind::OpenCode,
            ProviderKind::SubQ,
            ProviderKind::LocalLlm,
            ProviderKind::Basalt,
        ],
        translate_opt_in,
        model_hint,
    };
    dispatch_proxy(&state, proxy_req).await
}

async fn handle_responses(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    let query = req.uri().query().map(str::to_string);
    let body = match read_request_body(req).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let model_hint = match inspect_request_body_json(&body) {
        Ok(info) => info.model,
        Err(err) => return proxy_error_response(&state, err),
    };
    let translate_opt_in = parse_translate_opt_in(&headers);

    let proxy_req = ProxyRequest {
        method: axum::http::Method::POST,
        path: "/v1/responses".to_string(),
        query,
        headers,
        body,
        source_dialect: None,
        preferred_providers: vec![
            ProviderKind::OpenAi,
            ProviderKind::LocalLlm,
            ProviderKind::Basalt,
        ],
        translate_opt_in,
        model_hint,
    };
    dispatch_proxy(&state, proxy_req).await
}

async fn handle_gemini_models(
    State(state): State<AppState>,
    Path(model_path): Path<String>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    let query = req.uri().query().map(str::to_string);
    let body = match read_request_body(req).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let (model_id, _action) = match validate_gemini_model_path(&model_path) {
        Ok(pair) => pair,
        Err(err) => return proxy_error_response(&state, err),
    };
    let model_hint = Some(model_id.to_string());
    let translate_opt_in = parse_translate_opt_in(&headers);
    let full_path = format!("/v1beta/models/{model_path}");

    let proxy_req = ProxyRequest {
        method: axum::http::Method::POST,
        path: full_path,
        query,
        headers,
        body,
        source_dialect: Some(ApiDialect::GeminiGenerateContent),
        preferred_providers: vec![ProviderKind::Gemini],
        translate_opt_in,
        model_hint,
    };
    dispatch_proxy(&state, proxy_req).await
}

async fn dispatch_proxy(state: &AppState, proxy_req: ProxyRequest) -> Response {
    match state.proxy.forward(proxy_req).await {
        Ok(proxy_resp) => {
            let mut resp = match proxy_resp.body {
                ProxyResponseBody::Buffered(bytes) => Response::new(Body::from(bytes)),
                ProxyResponseBody::Streaming(stream) => {
                    let body_stream = stream
                        .map(|res| res.map_err(|e| std::io::Error::other(e.redacted_message(&[]))));
                    Response::new(Body::from_stream(body_stream))
                }
            };
            *resp.status_mut() = proxy_resp.status;
            *resp.headers_mut() = proxy_resp.headers;
            if let Ok(val) = HeaderValue::from_str(&proxy_resp.upstream_name) {
                resp.headers_mut().insert("x-gateway-upstream", val);
            }
            resp
        }
        Err(err) => proxy_error_response(state, err),
    }
}

fn proxy_error_response(state: &AppState, err: ProxyError) -> Response {
    if matches!(
        err,
        ProxyError::Guard(_) | ProxyError::TranslationRejected { .. }
    ) {
        state
            .metrics
            .record_guard_rejection("direct_http", err.error_code());
    }
    let status = err.status_code();
    let message = err.redacted_message(&[]);
    (
        status,
        Json(json!({
            "error": {
                "code": err.error_code(),
                "message": message,
            }
        })),
    )
        .into_response()
}

async fn read_request_body(req: Request) -> Result<Bytes, Response> {
    axum::body::to_bytes(req.into_body(), MAX_BODY_LIMIT)
        .await
        .map_err(|_| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "error": {
                        "code": "payload_too_large",
                        "message": format!("request body exceeds maximum allowed size of {MAX_BODY_LIMIT} bytes"),
                    }
                })),
            )
                .into_response()
        })
}

fn parse_translate_opt_in(headers: &HeaderMap) -> bool {
    headers
        .get(HEADER_GATEWAY_TRANSLATE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes"
            )
        })
}
