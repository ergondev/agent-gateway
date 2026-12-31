use std::fmt;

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
    has_valid_app_token_shape, hash_token, parse_bearer_token, validate_app_name,
    validate_default_project, validate_model_patterns, verify_admin_token, verify_app_token_hashes,
    AdminAuthResult, AppToken, AttributionError, ModelPolicyMode, RequestAttribution,
    TokenVerification, DEFAULT_ROTATION_OVERLAP_SECS, HEADER_GATEWAY_AGENT, HEADER_GATEWAY_ISSUE,
    HEADER_GATEWAY_PROJECT, HEADER_GATEWAY_SESSION,
};
use gateway_store::{AppTokenMetadata, StoreError, UpsertAppTokenRequest};
use serde::{Deserialize, Serialize};

use crate::AppState;

/// Authenticated application context inserted into request extensions by `app_auth_middleware`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedApp {
    pub app_name: String,
    pub model_policy_mode: ModelPolicyMode,
    pub allowed_models: Vec<String>,
    pub daily_token_cap: Option<i64>,
    pub daily_usd_micros_cap: Option<i64>,
    pub default_project: Option<String>,
    pub require_explicit_project: bool,
    pub used_previous_token: bool,
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertAppBody {
    #[serde(default)]
    pub overlap_secs: Option<u64>,
    #[serde(default)]
    pub rotate: Option<bool>,
    #[serde(default)]
    pub force: Option<bool>,
    #[serde(default)]
    pub model_policy_mode: Option<ModelPolicyMode>,
    #[serde(default)]
    pub allowed_models: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub daily_token_cap: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub daily_usd_micros_cap: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub default_project: Option<Option<String>>,
    #[serde(default)]
    pub require_explicit_project: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Serialize)]
pub struct UpsertAppResponse {
    pub app_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub created: bool,
    pub rotated: bool,
    pub overlap_secs: u64,
    pub previous_expires_at: Option<DateTime<Utc>>,
    pub model_policy_mode: ModelPolicyMode,
    pub allowed_models: Vec<String>,
    pub daily_token_cap: Option<i64>,
    pub daily_usd_micros_cap: Option<i64>,
    pub default_project: Option<String>,
    pub require_explicit_project: bool,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for UpsertAppResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpsertAppResponse")
            .field("app_name", &self.app_name)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("created", &self.created)
            .field("rotated", &self.rotated)
            .field("overlap_secs", &self.overlap_secs)
            .field("previous_expires_at", &self.previous_expires_at)
            .field("model_policy_mode", &self.model_policy_mode)
            .field("allowed_models", &self.allowed_models)
            .field("daily_token_cap", &self.daily_token_cap)
            .field("daily_usd_micros_cap", &self.daily_usd_micros_cap)
            .field("default_project", &self.default_project)
            .field("require_explicit_project", &self.require_explicit_project)
            .field("enabled", &self.enabled)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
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

fn store_error_response(err: StoreError, fallback_msg: &'static str) -> Response {
    match err {
        StoreError::InvalidInput(msg) => json_error(StatusCode::BAD_REQUEST, "invalid_input", msg),
        StoreError::Conflict(msg) => json_error(StatusCode::CONFLICT, "conflict", msg),
        StoreError::Unavailable(msg) => {
            tracing::error!(error = %msg, "storage backend unavailable");
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "storage backend is temporarily unavailable",
            )
        }
        StoreError::Backend(msg) => {
            tracing::error!(error = %msg, "{fallback_msg}");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                fallback_msg,
            )
        }
    }
}

fn set_no_store_headers(resp: &mut Response) {
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

fn get_single_auth_header(headers: &HeaderMap) -> Result<Option<String>, &'static str> {
    let mut iter = headers.get_all(AUTHORIZATION).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err("duplicate Authorization headers are not allowed");
    }
    Ok(first.to_str().ok().map(str::to_owned))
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
    let raw_auth = match get_single_auth_header(req.headers()) {
        Ok(val) => val,
        Err(msg) => {
            return json_error(StatusCode::BAD_REQUEST, "duplicate_header", msg);
        }
    };
    let provided = raw_auth.as_deref().and_then(parse_bearer_token);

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
    let auth_header_result = get_single_auth_header(req.headers());

    // Strip all caller Authorization headers immediately so downstream proxy handlers
    // can never accidentally forward an app token to an upstream provider.
    req.headers_mut().remove(AUTHORIZATION);

    let raw_auth = match auth_header_result {
        Ok(val) => val,
        Err(msg) => {
            return json_error(StatusCode::BAD_REQUEST, "duplicate_header", msg);
        }
    };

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

    // Fast-reject tokens that do not match the expected `agw_` prefix/shape before hitting the store.
    if !has_valid_app_token_shape(token) {
        let mut resp = json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid app bearer token",
        );
        resp.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"gateway\""),
        );
        return resp;
    }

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
            return store_error_response(err, "failed to verify app token");
        }
    };

    // Verify token hash and expiry BEFORE checking enabled status so expired tokens
    // on disabled apps consistently return 401 rather than 403.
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

    if !record.enabled {
        return json_error(
            StatusCode::FORBIDDEN,
            "app_disabled",
            "application token is disabled",
        );
    }

    let mut attribution = match extract_attribution_headers(&record.app_name, req.headers()) {
        Ok(attr) => attr,
        Err(msg) => {
            return json_error(StatusCode::BAD_REQUEST, "invalid_attribution", msg);
        }
    };

    let attribution_source = match attribution.resolve_project(
        record.default_project.as_deref(),
        record.require_explicit_project,
    ) {
        Ok(source) => source,
        Err(AttributionError::MissingProjectAttribution) => {
            state.metrics.record_project_attribution_rejected();
            return json_error(
                StatusCode::BAD_REQUEST,
                "missing_project_attribution",
                format!(
                    "app \"{}\" requires the \"{HEADER_GATEWAY_PROJECT}\" header",
                    record.app_name
                ),
            );
        }
        Err(err) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_attribution",
                err.to_string(),
            );
        }
    };
    state.metrics.record_project_attribution(attribution_source);

    req.extensions_mut().insert(AuthenticatedApp {
        app_name: record.app_name,
        model_policy_mode: record.model_policy_mode,
        allowed_models: record.allowed_models,
        daily_token_cap: record.daily_token_cap,
        daily_usd_micros_cap: record.daily_usd_micros_cap,
        default_project: record.default_project,
        require_explicit_project: record.require_explicit_project,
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
    let mut iter = headers.get_all(name).iter();
    let Some(value) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(format!("duplicate header \"{name}\" is not allowed"));
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| format!("header \"{name}\" must be valid UTF-8"))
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

    if let Some(ref models) = payload.allowed_models {
        if let Err(msg) = validate_model_patterns(models) {
            return json_error(StatusCode::BAD_REQUEST, "invalid_model_pattern", msg);
        }
    }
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
    let default_project = match payload.default_project {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => match validate_default_project(&raw) {
            Ok(v) => Some(Some(v)),
            Err(err) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_default_project",
                    err.to_string(),
                );
            }
        },
    };

    let rotate = payload.rotate.unwrap_or(false);
    let force = payload.force.unwrap_or(false);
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
            rotate,
            force,
            model_policy_mode: payload.model_policy_mode,
            allowed_models: payload.allowed_models,
            daily_token_cap: payload.daily_token_cap,
            daily_usd_micros_cap: payload.daily_usd_micros_cap,
            default_project,
            require_explicit_project: payload.require_explicit_project,
            enabled: payload.enabled,
            now: Utc::now(),
        })
        .await
    {
        Ok(res) => res,
        Err(err) => {
            return store_error_response(err, "failed to persist app token");
        }
    };

    let status = if result.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let issued_token = if result.created || result.rotated {
        Some(token.expose().to_string())
    } else {
        None
    };
    let response_overlap_secs = if result.rotated { overlap_secs } else { 0 };
    let mut resp = (
        status,
        Json(UpsertAppResponse {
            app_name: result.metadata.app_name,
            token: issued_token,
            created: result.created,
            rotated: result.rotated,
            overlap_secs: response_overlap_secs,
            previous_expires_at: result.metadata.previous_expires_at,
            model_policy_mode: result.metadata.model_policy_mode,
            allowed_models: result.metadata.allowed_models,
            daily_token_cap: result.metadata.daily_token_cap,
            daily_usd_micros_cap: result.metadata.daily_usd_micros_cap,
            default_project: result.metadata.default_project,
            require_explicit_project: result.metadata.require_explicit_project,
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
        Err(err) => store_error_response(err, "failed to list apps"),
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
        Err(err) => store_error_response(err, "failed to revoke app"),
    }
}
