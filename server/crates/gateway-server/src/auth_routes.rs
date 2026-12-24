use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use gateway_core::{
    hash_token, parse_bearer_token, validate_app_name, verify_admin_token, verify_app_token_hashes,
    AdminAuthResult, AppToken, RequestAttribution, TokenVerification,
    DEFAULT_ROTATION_OVERLAP_SECS, HEADER_GATEWAY_AGENT, HEADER_GATEWAY_ISSUE,
    HEADER_GATEWAY_PROJECT, HEADER_GATEWAY_SESSION,
};
use gateway_store::{AppTokenMetadata, UpsertAppTokenRequest};
use serde::{Deserialize, Serialize};

use crate::AppState;

/// Authenticated application context inserted into request extensions by `app_auth_middleware`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedApp {
    pub app_name: String,
    pub allowed_models: Vec<String>,
    pub daily_token_cap: Option<i64>,
    pub daily_usd_micros_cap: Option<i64>,
    pub used_previous_token: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertAppBody {
    #[serde(default)]
    pub overlap_secs: Option<u64>,
    #[serde(default)]
    pub allowed_models: Option<Vec<String>>,
    #[serde(default)]
    pub daily_token_cap: Option<Option<i64>>,
    #[serde(default)]
    pub daily_usd_micros_cap: Option<Option<i64>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct UpsertAppResponse {
    pub app_name: String,
    pub token: String,
    pub created: bool,
    pub overlap_secs: u64,
    pub previous_expires_at: Option<DateTime<Utc>>,
    pub allowed_models: Vec<String>,
    pub daily_token_cap: Option<i64>,
    pub daily_usd_micros_cap: Option<i64>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ListAppsResponse {
    pub apps: Vec<AppTokenMetadata>,
}

#[derive(Debug, Serialize)]
pub struct RevokeAppResponse {
    pub app_name: String,
    pub revoked: bool,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: &'static str,
    message: String,
}

fn json_error(status: StatusCode, error: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorResponse {
            error,
            message: message.into(),
        }),
    )
        .into_response()
}

fn set_no_store_headers(resp: &mut Response) {
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

/// Builds the `/v1/admin/*` router protected by constant-time `GATEWAY_ADMIN_TOKEN` verification.
pub fn admin_router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/v1/admin/apps", get(list_apps))
        .route(
            "/v1/admin/apps/{name}",
            put(upsert_or_rotate_app).delete(revoke_app),
        )
        .route_layer(middleware::from_fn_with_state(state, admin_auth_middleware))
}

/// Middleware protecting `/v1/admin/*` routes.
///
/// Fails closed with `503 Service Unavailable` when `GATEWAY_ADMIN_TOKEN` is unset.
pub async fn admin_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let provided = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_bearer_token);

    match verify_admin_token(provided, state.admin_token.as_ref()) {
        AdminAuthResult::Authorized => next.run(req).await,
        AdminAuthResult::NotConfigured => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "admin_token_not_configured",
            "admin API is disabled because GATEWAY_ADMIN_TOKEN is not configured",
        ),
        AdminAuthResult::Unauthorized => {
            let mut resp = json_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing or invalid admin bearer token",
            );
            resp.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"admin\""),
            );
            resp
        }
    }
}

/// Middleware authenticating caller app bearer tokens, stripping `Authorization`,
/// and attaching `AuthenticatedApp` and `RequestAttribution` to request extensions.
pub async fn app_auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let raw_auth = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // Strip the caller Authorization header immediately so downstream proxy handlers
    // can never accidentally forward an app token to an upstream provider.
    req.headers_mut().remove(AUTHORIZATION);

    let Some(token) = raw_auth.as_deref().and_then(parse_bearer_token) else {
        let mut resp = json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or malformed bearer token",
        );
        resp.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"gateway\""),
        );
        return resp;
    };

    let token_hash = hash_token(token);
    let record = match state
        .app_store
        .lookup_by_token_hash(token_hash.as_str())
        .await
    {
        Ok(Some(record)) => record,
        Ok(None) => {
            return json_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid app bearer token",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "app token lookup failed");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "failed to verify app token",
            );
        }
    };

    if !record.enabled {
        return json_error(
            StatusCode::FORBIDDEN,
            "app_disabled",
            "application token is disabled",
        );
    }

    let now_unix = Utc::now().timestamp();
    let verification = verify_app_token_hashes(
        token,
        record.current_token_hash.as_str(),
        record.previous_token_hash.as_ref().map(|h| h.as_str()),
        record.previous_expires_at.map(|t| t.timestamp()),
        now_unix,
    );

    let used_previous_token = match verification {
        TokenVerification::MatchedCurrent => false,
        TokenVerification::MatchedPrevious => true,
        TokenVerification::Invalid => {
            return json_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid or expired app bearer token",
            );
        }
    };

    let attribution = match extract_attribution_headers(&record.app_name, req.headers()) {
        Ok(attr) => attr,
        Err(msg) => {
            return json_error(StatusCode::BAD_REQUEST, "invalid_attribution", msg);
        }
    };

    req.extensions_mut().insert(AuthenticatedApp {
        app_name: record.app_name,
        allowed_models: record.allowed_models,
        daily_token_cap: record.daily_token_cap,
        daily_usd_micros_cap: record.daily_usd_micros_cap,
        used_previous_token,
    });
    req.extensions_mut().insert(attribution);

    next.run(req).await
}

fn extract_attribution_headers(
    app_name: &str,
    headers: &HeaderMap,
) -> Result<RequestAttribution, String> {
    let project = get_optional_utf8_header(headers, HEADER_GATEWAY_PROJECT)?;
    let issue = get_optional_utf8_header(headers, HEADER_GATEWAY_ISSUE)?;
    let agent = get_optional_utf8_header(headers, HEADER_GATEWAY_AGENT)?;
    let session = get_optional_utf8_header(headers, HEADER_GATEWAY_SESSION)?;

    RequestAttribution::from_raw_headers(app_name, project, issue, agent, session)
        .map_err(|e| e.to_string())
}

fn get_optional_utf8_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, String> {
    match headers.get(name) {
        Some(value) => value
            .to_str()
            .map(Some)
            .map_err(|_| format!("header \"{name}\" must be valid UTF-8")),
        None => Ok(None),
    }
}

async fn upsert_or_rotate_app(
    State(state): State<AppState>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_app_name(&name) {
        return json_error(StatusCode::BAD_REQUEST, "invalid_app_name", err.to_string());
    }

    let payload: UpsertAppBody = if body.is_empty() {
        UpsertAppBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_body",
                    format!("invalid JSON body: {err}"),
                );
            }
        }
    };

    if let Some(Some(cap)) = payload.daily_token_cap {
        if cap < 0 {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "daily_token_cap must be non-negative",
            );
        }
    }
    if let Some(Some(cap)) = payload.daily_usd_micros_cap {
        if cap < 0 {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "daily_usd_micros_cap must be non-negative",
            );
        }
    }

    let overlap_secs = payload
        .overlap_secs
        .unwrap_or(DEFAULT_ROTATION_OVERLAP_SECS);
    let token = match AppToken::generate() {
        Ok(tok) => tok,
        Err(err) => {
            tracing::error!(error = %err, "failed to generate app token");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "token_generation_failed",
                "failed to generate cryptographically random token",
            );
        }
    };
    let token_hash = token.hash();

    let result = match state
        .app_store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: name,
            new_token_hash: token_hash,
            overlap_secs,
            allowed_models: payload.allowed_models,
            daily_token_cap: payload.daily_token_cap,
            daily_usd_micros_cap: payload.daily_usd_micros_cap,
            enabled: payload.enabled,
            now: Utc::now(),
        })
        .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::error!(error = %err, "failed to upsert or rotate app token");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "failed to persist app token",
            );
        }
    };

    let status = if result.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let mut resp = (
        status,
        Json(UpsertAppResponse {
            app_name: result.metadata.app_name,
            token: token.expose().to_string(),
            created: result.created,
            overlap_secs,
            previous_expires_at: result.metadata.previous_expires_at,
            allowed_models: result.metadata.allowed_models,
            daily_token_cap: result.metadata.daily_token_cap,
            daily_usd_micros_cap: result.metadata.daily_usd_micros_cap,
            enabled: result.metadata.enabled,
            created_at: result.metadata.created_at,
            updated_at: result.metadata.updated_at,
        }),
    )
        .into_response();
    set_no_store_headers(&mut resp);
    resp
}

async fn list_apps(State(state): State<AppState>) -> Response {
    match state.app_store.list_apps().await {
        Ok(apps) => {
            let mut resp = (StatusCode::OK, Json(ListAppsResponse { apps })).into_response();
            set_no_store_headers(&mut resp);
            resp
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to list apps");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "failed to list apps",
            )
        }
    }
}

async fn revoke_app(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    if let Err(err) = validate_app_name(&name) {
        return json_error(StatusCode::BAD_REQUEST, "invalid_app_name", err.to_string());
    }

    match state.app_store.revoke_app(&name).await {
        Ok(true) => (
            StatusCode::OK,
            Json(RevokeAppResponse {
                app_name: name,
                revoked: true,
            }),
        )
            .into_response(),
        Ok(false) => json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("app \"{name}\" not found"),
        ),
        Err(err) => {
            tracing::error!(error = %err, "failed to revoke app");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "failed to revoke app",
            )
        }
    }
}
