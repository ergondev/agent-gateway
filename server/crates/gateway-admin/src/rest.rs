//! Versioned REST Admin API under `/v1/admin`, with its OpenAPI 3.1 document.

use std::sync::Arc;

use axum::body::{Body as AxumBody, Bytes};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Utc};
use gateway_core::redact_secrets;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{IntoParams, IntoResponses, Modify, OpenApi, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{AdminAuth, AuthFailure};
use crate::dry_run::{DryRunRequest, RouteInspection};
use crate::error::AdminError;
use crate::model::{
    Account, AccountStatus, App, Breaker, LedgerRow, Overview, Pool, UsageDimension, UsageFilter,
};
use crate::service::{
    AdminService, AppChange, CreateAccount, CreatePool, PricingSnapshot, PricingStatusResponse,
    UpdateAccount, UpdatePool, UpsertApp, UsageSummary, DEFAULT_LEDGER_LIMIT,
};

type Service = State<Arc<AdminService>>;
type ApiResult<T> = Result<Json<T>, ApiError>;

// ---------------------------------------------------------------- Router

#[derive(OpenApi)]
#[openapi(
    info(
        title = "agent-gateway Admin API",
        description = "Control and inspect agent-gateway. Every endpoint, this document included, \
                       needs the admin bearer token. The gRPC service \
                       `agentgateway.admin.v1.AdminService` serves the same data.",
        license(name = "MIT", identifier = "MIT")
    ),
    // The error responses of `Common` do not register their body by themselves.
    components(schemas(ErrorBody)),
    modifiers(&AdminBearer),
    security(("adminBearer" = [])),
    tags(
        (name = "gateway", description = "Health, totals, and this document"),
        (name = "pools", description = "Account pools"),
        (name = "accounts", description = "Provider accounts"),
        (name = "routing", description = "Dry-run route inspection"),
        (name = "apps", description = "Apps, their tokens, caps, and allowlists"),
        (name = "usage", description = "Usage and cost"),
        (name = "efficiency", description = "Weighted efficiency scores and verification outcomes"),
        (name = "pricing", description = "Live model pricing catalog and upstream sync"),
        (name = "transcripts", description = "Forever raw and normalised transcript storage"),
        (name = "runaway", description = "Runaway circuit breakers"),
    )
)]
struct ApiDoc;

struct AdminBearer;

impl Modify for AdminBearer {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi
            .components
            .get_or_insert_default()
            .add_security_scheme(
                "adminBearer",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .description(Some("The value of GATEWAY_ADMIN_TOKEN."))
                        .build(),
                ),
            );
    }
}

#[derive(Clone)]
struct OpenApiJson(Bytes);

/// Body size limit for `POST /v1/admin/transcripts/ingest` (48 MiB).
/// Covers 16 MiB raw request + 16 MiB raw response with base64 (~4/3x) overhead plus JSON metadata.
const TRANSCRIPT_INGEST_MAX_BODY_BYTES: usize = 48 * 1024 * 1024;

/// Body size limit for `POST /v1/admin/efficiency/outcomes` (16 KiB).
const EFFICIENCY_OUTCOME_MAX_BODY_BYTES: usize = 16 * 1024;

/// Routes and their documentation come from the same list, so they cannot drift apart.
fn documented_routes() -> (Router<Arc<AdminService>>, utoipa::openapi::OpenApi) {
    let ingest_route = OpenApiRouter::new()
        .routes(routes!(ingest_transcript))
        .layer(DefaultBodyLimit::max(TRANSCRIPT_INGEST_MAX_BODY_BYTES));
    let efficiency_outcome_route = OpenApiRouter::new()
        .routes(routes!(record_efficiency_outcome))
        .layer(DefaultBodyLimit::max(EFFICIENCY_OUTCOME_MAX_BODY_BYTES));
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(get_openapi))
        .routes(routes!(get_overview))
        .routes(routes!(list_pools, create_pool))
        .routes(routes!(get_pool, update_pool, delete_pool))
        .routes(routes!(reset_pool_cooldowns))
        .routes(routes!(list_accounts, create_account))
        .routes(routes!(get_account, update_account, delete_account))
        .routes(routes!(reset_account_cooldown))
        .routes(routes!(dry_run_route))
        .routes(routes!(list_apps))
        .routes(routes!(get_app, put_app, delete_app))
        .routes(routes!(get_usage_summary))
        .routes(routes!(list_usage_ledger))
        .merge(efficiency_outcome_route)
        .routes(routes!(get_efficiency_scores))
        .routes(routes!(get_pricing))
        .routes(routes!(refresh_pricing))
        .routes(routes!(list_transcripts))
        .routes(routes!(get_transcript_stats))
        .routes(routes!(export_transcripts))
        .merge(ingest_route)
        .routes(routes!(get_transcript))
        .routes(routes!(get_transcript_raw))
        .routes(routes!(list_breakers, reset_breaker))
        .routes(routes!(trip_breaker))
        .split_for_parts()
}

pub(crate) fn router<S>(service: Arc<AdminService>, auth: AdminAuth) -> Router<S> {
    let (router, openapi) = documented_routes();
    let openapi = serde_json::to_vec(&openapi).expect("the OpenAPI document is plain data");
    router
        .merge(crate::auth_routes::users_router(auth.clone()))
        .layer(Extension(OpenApiJson(openapi.into())))
        .route_layer(middleware::from_fn_with_state(auth, guard))
        .with_state(service)
}

/// Checks bearer token or session cookie (with CSRF/Origin/RBAC checks), and keeps every answer out of caches.
async fn guard(State(auth): State<AdminAuth>, mut request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let checked = auth
        .authenticate_rest(&method, &path, request.headers())
        .await;
    let mut response = match checked {
        Ok(caller) => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Err(failure) => refuse(failure),
    };
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

fn refuse(failure: AuthFailure) -> Response {
    let (status, code) = match failure {
        AuthFailure::DuplicateHeader => (StatusCode::BAD_REQUEST, "duplicate_header"),
        AuthFailure::NotConfigured => (
            StatusCode::SERVICE_UNAVAILABLE,
            "admin_token_not_configured",
        ),
        AuthFailure::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthFailure::CsrfInvalid => (StatusCode::FORBIDDEN, "csrf_invalid"),
        AuthFailure::OriginMismatch => (StatusCode::FORBIDDEN, "origin_mismatch"),
        AuthFailure::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
        AuthFailure::StoreUnavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, "auth_store_unavailable")
        }
    };
    let mut response = error_response(status, code, failure.message().to_string());
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"admin\""),
        );
    }
    response
}

// ---------------------------------------------------------------- Errors

#[derive(Serialize, ToSchema)]
pub(crate) struct ErrorBody {
    /// Stable machine-readable code.
    #[schema(example = "not_found")]
    error: &'static str,
    /// Text for people. It can change.
    message: String,
}

fn error_response(status: StatusCode, error: &'static str, message: String) -> Response {
    (status, Json(ErrorBody { error, message })).into_response()
}

pub(crate) struct ApiError(AdminError);

impl From<AdminError> for ApiError {
    fn from(err: AdminError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.0.log();
        let retry_after = match &self.0 {
            AdminError::TooManyRequests {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
            _ => None,
        };
        let status = match &self.0 {
            AdminError::Invalid { .. } => StatusCode::BAD_REQUEST,
            AdminError::NotFound(_) => StatusCode::NOT_FOUND,
            AdminError::Conflict(_) => StatusCode::CONFLICT,
            AdminError::NotSupported(_) => StatusCode::NOT_IMPLEMENTED,
            AdminError::Unavailable(_) | AdminError::ServiceUnavailable { .. } => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            AdminError::TooManyRequests { .. } => StatusCode::TOO_MANY_REQUESTS,
            AdminError::BadGateway(_) => StatusCode::BAD_GATEWAY,
            AdminError::Backend(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let mut response = error_response(status, self.0.code(), self.0.public_message());
        if let Some(secs) = retry_after {
            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
        }
        response
    }
}

/// Errors that every endpoint can return.
#[derive(IntoResponses)]
#[allow(dead_code)]
enum Common {
    /// The request is not valid.
    #[response(status = 400)]
    BadRequest(ErrorBody),
    /// The admin bearer token is missing or wrong.
    #[response(status = 401)]
    Unauthorized(ErrorBody),
    /// The request body exceeded the configured size limit.
    #[response(status = 413)]
    PayloadTooLarge(ErrorBody),
    /// The storage backend failed.
    #[response(status = 500)]
    Backend(ErrorBody),
    /// This gateway has no backend that can answer.
    #[response(status = 501)]
    NotSupported(ErrorBody),
    /// No admin token is configured, or the storage backend is down.
    #[response(status = 503)]
    Unavailable(ErrorBody),
}

/// The named item does not exist.
#[derive(IntoResponses)]
#[response(status = 404)]
#[allow(dead_code)]
struct Missing(ErrorBody);

/// The current state does not allow this change.
#[derive(IntoResponses)]
#[response(status = 409)]
#[allow(dead_code)]
struct Conflict(ErrorBody);

// ---------------------------------------------------------------- Extractors with JSON errors

/// JSON request body. An empty body reads as `{}`.
struct Body<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Response> {
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|err| error_response(err.status(), "invalid_body", err.body_text()))?;
        let json: &[u8] = if bytes.is_empty() { b"{}" } else { &bytes };
        serde_json::from_slice(json).map(Self).map_err(|err| {
            // The parser quotes input, and a misplaced field can hold a credential.
            let message = redact_secrets(&format!("invalid JSON body: {err}"), &[]);
            error_response(StatusCode::BAD_REQUEST, "invalid_body", message)
        })
    }
}

struct Params<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Params<T> {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let Query(params) = Query::from_request_parts(parts, state)
            .await
            .map_err(|err| {
                error_response(StatusCode::BAD_REQUEST, "invalid_query", err.body_text())
            })?;
        Ok(Self(params))
    }
}

/// The one path parameter of a route.
struct Name(String);

impl<S: Send + Sync> FromRequestParts<S> for Name {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let Path(name) = Path::from_request_parts(parts, state)
            .await
            .map_err(|err| {
                error_response(StatusCode::BAD_REQUEST, "invalid_path", err.body_text())
            })?;
        Ok(Self(name))
    }
}

// ---------------------------------------------------------------- Gateway

/// This OpenAPI 3.1 document
#[utoipa::path(
    get,
    path = "/v1/admin/openapi.json",
    tag = "gateway",
    responses((status = 200, description = "The OpenAPI document", body = Object), Common)
)]
async fn get_openapi(Extension(OpenApiJson(document)): Extension<OpenApiJson>) -> Response {
    ([(CONTENT_TYPE, "application/json")], document).into_response()
}

/// Gateway health and headline totals
#[utoipa::path(
    get,
    path = "/v1/admin/overview",
    tag = "gateway",
    responses((status = 200, description = "Health and totals", body = Overview), Common)
)]
async fn get_overview(State(service): Service) -> ApiResult<Overview> {
    Ok(Json(service.overview().await?))
}

// ---------------------------------------------------------------- Pools

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct PoolParams {
    provider: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct PoolList {
    pools: Vec<Pool>,
}

/// Accounts whose cooldown ended.
#[derive(Serialize, ToSchema)]
struct CooldownReset {
    reset_accounts: Vec<String>,
}

/// List pools with their health
#[utoipa::path(
    get,
    path = "/v1/admin/pools",
    tag = "pools",
    params(PoolParams),
    responses((status = 200, description = "Matching pools", body = PoolList), Common)
)]
async fn list_pools(
    State(service): Service,
    Params(params): Params<PoolParams>,
) -> ApiResult<PoolList> {
    let pools = service.list_pools(params.provider.as_deref()).await?;
    Ok(Json(PoolList { pools }))
}

/// Create a pool
#[utoipa::path(
    post,
    path = "/v1/admin/pools",
    tag = "pools",
    request_body = CreatePool,
    responses((status = 201, description = "The new pool", body = Pool), Conflict, Common)
)]
async fn create_pool(
    State(service): Service,
    Body(body): Body<CreatePool>,
) -> Result<(StatusCode, Json<Pool>), ApiError> {
    Ok((StatusCode::CREATED, Json(service.create_pool(body).await?)))
}

/// Read one pool
#[utoipa::path(
    get,
    path = "/v1/admin/pools/{name}",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    responses((status = 200, description = "The pool", body = Pool), Missing, Common)
)]
async fn get_pool(State(service): Service, Name(name): Name) -> ApiResult<Pool> {
    Ok(Json(service.get_pool(&name).await?))
}

/// Change a pool, or enable or disable it
#[utoipa::path(
    put,
    path = "/v1/admin/pools/{name}",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    request_body = UpdatePool,
    responses((status = 200, description = "The changed pool", body = Pool), Missing, Conflict, Common)
)]
async fn update_pool(
    State(service): Service,
    Name(name): Name,
    Body(body): Body<UpdatePool>,
) -> ApiResult<Pool> {
    Ok(Json(service.update_pool(&name, body).await?))
}

/// Delete an empty pool
#[utoipa::path(
    delete,
    path = "/v1/admin/pools/{name}",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    responses((status = 204, description = "Deleted"), Missing, Conflict, Common)
)]
async fn delete_pool(State(service): Service, Name(name): Name) -> Result<StatusCode, ApiError> {
    service.delete_pool(&name).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// End every cooldown in a pool
#[utoipa::path(
    post,
    path = "/v1/admin/pools/{name}/cooldown-reset",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    responses(
        (status = 200, description = "Accounts that are back in use", body = CooldownReset),
        Missing,
        Common
    )
)]
async fn reset_pool_cooldowns(
    State(service): Service,
    Name(name): Name,
) -> ApiResult<CooldownReset> {
    let reset_accounts = service.reset_pool_cooldowns(&name).await?;
    Ok(Json(CooldownReset { reset_accounts }))
}

// ---------------------------------------------------------------- Accounts

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct AccountParams {
    provider: Option<String>,
    pool: Option<String>,
    status: Option<AccountStatus>,
}

#[derive(Serialize, ToSchema)]
struct AccountList {
    accounts: Vec<Account>,
}

/// List provider accounts with their status
#[utoipa::path(
    get,
    path = "/v1/admin/accounts",
    tag = "accounts",
    params(AccountParams),
    responses((status = 200, description = "Matching accounts", body = AccountList), Common)
)]
async fn list_accounts(
    State(service): Service,
    Params(params): Params<AccountParams>,
) -> ApiResult<AccountList> {
    let accounts = service
        .list_accounts(
            params.provider.as_deref(),
            params.pool.as_deref(),
            params.status,
        )
        .await?;
    Ok(Json(AccountList { accounts }))
}

/// Add an account
///
/// The credential guard refuses OAuth logins on the direct HTTP track and paid API keys on the
/// OAuth track.
#[utoipa::path(
    post,
    path = "/v1/admin/accounts",
    tag = "accounts",
    request_body = CreateAccount,
    responses((status = 201, description = "The new account", body = Account), Conflict, Common)
)]
async fn create_account(
    State(service): Service,
    Body(body): Body<CreateAccount>,
) -> Result<(StatusCode, Json<Account>), ApiError> {
    Ok((
        StatusCode::CREATED,
        Json(service.create_account(body).await?),
    ))
}

/// Read one account
#[utoipa::path(
    get,
    path = "/v1/admin/accounts/{id}",
    tag = "accounts",
    params(("id" = String, Path, description = "Account id")),
    responses((status = 200, description = "The account", body = Account), Missing, Common)
)]
async fn get_account(State(service): Service, Name(id): Name) -> ApiResult<Account> {
    Ok(Json(service.get_account(&id).await?))
}

/// Change an account, or enable or disable it
#[utoipa::path(
    put,
    path = "/v1/admin/accounts/{id}",
    tag = "accounts",
    params(("id" = String, Path, description = "Account id")),
    request_body = UpdateAccount,
    responses((status = 200, description = "The changed account", body = Account), Missing, Conflict, Common)
)]
async fn update_account(
    State(service): Service,
    Name(id): Name,
    Body(body): Body<UpdateAccount>,
) -> ApiResult<Account> {
    Ok(Json(service.update_account(&id, body).await?))
}

/// Delete an account
#[utoipa::path(
    delete,
    path = "/v1/admin/accounts/{id}",
    tag = "accounts",
    params(("id" = String, Path, description = "Account id")),
    responses((status = 204, description = "Deleted"), Missing, Conflict, Common)
)]
async fn delete_account(State(service): Service, Name(id): Name) -> Result<StatusCode, ApiError> {
    service.delete_account(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// End the cooldown of an account
#[utoipa::path(
    post,
    path = "/v1/admin/accounts/{id}/cooldown-reset",
    tag = "accounts",
    params(("id" = String, Path, description = "Account id")),
    responses(
        (status = 200, description = "The account, when it was cooling down", body = CooldownReset),
        Missing,
        Common
    )
)]
async fn reset_account_cooldown(
    State(service): Service,
    Name(id): Name,
) -> ApiResult<CooldownReset> {
    let reset_accounts = service.reset_account_cooldown(&id).await?;
    Ok(Json(CooldownReset { reset_accounts }))
}

// ---------------------------------------------------------------- Routing

/// Explain how the gateway would route a request
///
/// Calls no provider and changes no state.
#[utoipa::path(
    post,
    path = "/v1/admin/dry-run/route",
    tag = "routing",
    request_body = DryRunRequest,
    responses((status = 200, description = "The decision", body = RouteInspection), Common)
)]
async fn dry_run_route(
    State(service): Service,
    Body(body): Body<DryRunRequest>,
) -> ApiResult<RouteInspection> {
    Ok(Json(service.inspect_route(body).await?))
}

// ---------------------------------------------------------------- Apps

#[derive(Serialize, ToSchema)]
struct AppList {
    apps: Vec<App>,
}

#[derive(Serialize, ToSchema)]
struct AppRevoked {
    app_name: String,
    revoked: bool,
}

/// List apps
#[utoipa::path(
    get,
    path = "/v1/admin/apps",
    tag = "apps",
    responses((status = 200, description = "Every app", body = AppList), Common)
)]
async fn list_apps(State(service): Service) -> ApiResult<AppList> {
    let apps = service.list_apps().await?;
    Ok(Json(AppList { apps }))
}

/// Read one app
#[utoipa::path(
    get,
    path = "/v1/admin/apps/{name}",
    tag = "apps",
    params(("name" = String, Path, description = "App name")),
    responses((status = 200, description = "The app", body = App), Missing, Common)
)]
async fn get_app(State(service): Service, Name(name): Name) -> ApiResult<App> {
    Ok(Json(service.get_app(&name).await?))
}

/// Create an app, change its policy, or rotate its token
///
/// With `rotate: true` the old token stays valid for `overlap_secs`, so clients can switch without
/// downtime. The answer holds the new token once.
#[utoipa::path(
    put,
    path = "/v1/admin/apps/{name}",
    tag = "apps",
    params(("name" = String, Path, description = "App name")),
    request_body = UpsertApp,
    responses(
        (status = 200, description = "The changed app", body = AppChange),
        (status = 201, description = "The new app with its token", body = AppChange),
        Missing,
        Conflict,
        Common
    )
)]
async fn put_app(
    State(service): Service,
    Name(name): Name,
    Body(body): Body<UpsertApp>,
) -> Result<(StatusCode, Json<AppChange>), ApiError> {
    let change = service.upsert_app(&name, body).await?;
    let status = if change.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(change)))
}

/// Delete an app and revoke its tokens
#[utoipa::path(
    delete,
    path = "/v1/admin/apps/{name}",
    tag = "apps",
    params(("name" = String, Path, description = "App name")),
    responses((status = 200, description = "Revoked", body = AppRevoked), Missing, Common)
)]
async fn delete_app(State(service): Service, Name(name): Name) -> ApiResult<AppRevoked> {
    service.delete_app(&name).await?;
    Ok(Json(AppRevoked {
        app_name: name,
        revoked: true,
    }))
}

// ---------------------------------------------------------------- Usage

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct SummaryParams {
    /// Without it the answer holds totals only.
    group_by: Option<UsageDimension>,
    app: Option<String>,
    project: Option<String>,
    issue: Option<String>,
    agent: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    account: Option<String>,
    modality: Option<String>,
    /// Inclusive start, RFC 3339.
    since: Option<DateTime<Utc>>,
    /// Exclusive end, RFC 3339.
    until: Option<DateTime<Utc>>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct LedgerParams {
    app: Option<String>,
    project: Option<String>,
    issue: Option<String>,
    agent: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    account: Option<String>,
    modality: Option<String>,
    /// Inclusive start, RFC 3339.
    since: Option<DateTime<Utc>>,
    /// Exclusive end, RFC 3339.
    until: Option<DateTime<Utc>>,
    /// Rows on one page.
    #[param(minimum = 1, maximum = 500, default = 50)]
    limit: Option<u32>,
    /// `next_cursor` of the previous page.
    cursor: Option<String>,
}

/// One page of the ledger, newest first.
#[derive(Serialize, ToSchema)]
struct Ledger {
    rows: Vec<LedgerRow>,
    /// Pass it as `cursor` to read the next page. Null on the last page.
    next_cursor: Option<String>,
}

/// Sum usage and cost, with an optional breakdown
#[utoipa::path(
    get,
    path = "/v1/admin/usage/summary",
    tag = "usage",
    params(SummaryParams),
    responses((status = 200, description = "Totals and groups", body = UsageSummary), Common)
)]
async fn get_usage_summary(
    State(service): Service,
    Params(params): Params<SummaryParams>,
) -> ApiResult<UsageSummary> {
    let filter = UsageFilter {
        app: params.app,
        project: params.project,
        issue: params.issue,
        agent: params.agent,
        provider: params.provider,
        model: params.model,
        account: params.account,
        modality: params.modality,
        since: params.since,
        until: params.until,
    };
    Ok(Json(service.usage_summary(&filter, params.group_by).await?))
}

/// List single requests, newest first
#[utoipa::path(
    get,
    path = "/v1/admin/usage/ledger",
    tag = "usage",
    params(LedgerParams),
    responses((status = 200, description = "One page of rows", body = Ledger), Common)
)]
async fn list_usage_ledger(
    State(service): Service,
    Params(params): Params<LedgerParams>,
) -> ApiResult<Ledger> {
    let filter = UsageFilter {
        app: params.app,
        project: params.project,
        issue: params.issue,
        agent: params.agent,
        provider: params.provider,
        model: params.model,
        account: params.account,
        modality: params.modality,
        since: params.since,
        until: params.until,
    };
    let limit = params.limit.unwrap_or(DEFAULT_LEDGER_LIMIT);
    let page = service
        .usage_ledger(&filter, limit, params.cursor.as_deref())
        .await?;
    Ok(Json(Ledger {
        rows: page.rows,
        next_cursor: page.next.map(|cursor| cursor.to_string()),
    }))
}

/// The upstream pricing catalog failed to respond.
#[derive(IntoResponses)]
#[response(status = 502)]
#[allow(dead_code)]
struct UpstreamError(ErrorBody);

// ---------------------------------------------------------------- Runaway breakers

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct BreakerParams {
    /// `true` returns only tripped breakers.
    tripped: Option<bool>,
}

#[derive(Serialize, ToSchema)]
struct BreakerList {
    breakers: Vec<Breaker>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct TripBreaker {
    scope_key: String,
    /// How long the breaker stays open, in seconds (default 300, max 604800).
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct ResetBreaker {
    scope_key: String,
}

#[derive(Serialize, ToSchema)]
struct BreakerReset {
    scope_key: String,
    reset: bool,
}

/// List runaway breakers, tripped ones first
#[utoipa::path(
    get,
    path = "/v1/admin/runaway",
    tag = "runaway",
    params(BreakerParams),
    responses((status = 200, description = "Matching breakers", body = BreakerList), Common)
)]
async fn list_breakers(
    State(service): Service,
    Params(params): Params<BreakerParams>,
) -> ApiResult<BreakerList> {
    let mut breakers = service.list_breakers().await?;
    breakers.retain(|breaker| {
        params
            .tripped
            .is_none_or(|wanted| breaker.tripped == wanted)
    });
    Ok(Json(BreakerList { breakers }))
}

/// Reset a breaker
#[utoipa::path(
    post,
    path = "/v1/admin/runaway",
    tag = "runaway",
    request_body = ResetBreaker,
    responses((status = 200, description = "Reset", body = BreakerReset), Missing, Common)
)]
async fn reset_breaker(
    State(service): Service,
    Body(body): Body<ResetBreaker>,
) -> ApiResult<BreakerReset> {
    service.reset_breaker(&body.scope_key).await?;
    Ok(Json(BreakerReset {
        scope_key: body.scope_key,
        reset: true,
    }))
}

/// Manually trip a runaway breaker
#[utoipa::path(
    post,
    path = "/v1/admin/runaway/trip",
    tag = "runaway",
    request_body = TripBreaker,
    responses((status = 200, description = "Tripped", body = Breaker), Common)
)]
async fn trip_breaker(
    State(service): Service,
    Body(body): Body<TripBreaker>,
) -> ApiResult<Breaker> {
    let breaker = service
        .trip_breaker(&body.scope_key, body.duration_secs, body.reason.as_deref())
        .await?;
    Ok(Json(breaker))
}

// ---------------------------------------------------------------- Pricing

/// Read the active live pricing catalog and sync status
#[utoipa::path(
    get,
    path = "/v1/admin/pricing",
    tag = "pricing",
    responses((status = 200, description = "Live pricing catalog snapshot", body = PricingSnapshot), Common)
)]
async fn get_pricing(State(service): Service) -> ApiResult<PricingSnapshot> {
    Ok(Json(service.pricing_snapshot()?))
}

/// Trigger an on-demand refresh of the upstream pricing catalog
///
/// Retains the last-good catalog if the upstream fetch or parse fails.
#[utoipa::path(
    post,
    path = "/v1/admin/pricing/refresh",
    tag = "pricing",
    responses(
        (status = 200, description = "Updated pricing sync status", body = PricingStatusResponse),
        (status = 429, description = "Manual refresh is cooling down", body = ErrorBody),
        UpstreamError,
        Common
    )
)]
async fn refresh_pricing(State(service): Service) -> ApiResult<PricingStatusResponse> {
    Ok(Json(service.refresh_pricing().await?))
}

// ---------------------------------------------------------------- Transcripts

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct TranscriptListParams {
    /// Filter by source gateway (`agent-gateway`, `ergon-gateway`, etc.).
    source_gateway: Option<String>,
    app_id: Option<String>,
    project: Option<String>,
    issue_id: Option<String>,
    session_id: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    modality: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    limit: Option<usize>,
    offset: Option<usize>,
    /// Opaque keyset pagination cursor (`next_cursor` from the previous page).
    cursor: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct TranscriptExportParams {
    source_gateway: Option<String>,
    app_id: Option<String>,
    project: Option<String>,
    issue_id: Option<String>,
    session_id: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    modality: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    limit: Option<usize>,
    offset: Option<usize>,
    /// Opaque keyset pagination cursor (`x-next-cursor` response header from the previous export).
    cursor: Option<String>,
    /// Include base64-encoded exact raw request/response payloads (default `true`).
    include_raw: Option<bool>,
}

fn parse_transcript_modality(
    raw: Option<String>,
) -> Result<Option<gateway_transcripts::TranscriptModality>, AdminError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    gateway_transcripts::TranscriptModality::parse(&s)
        .map(Some)
        .map_err(|err| AdminError::invalid(err.to_string()))
}

fn parse_transcript_cursor(
    cursor: Option<&str>,
) -> Result<(Option<DateTime<Utc>>, Option<String>), AdminError> {
    let Some(raw) = cursor.filter(|s| !s.trim().is_empty()) else {
        return Ok((None, None));
    };
    let (at, id) = gateway_transcripts::decode_cursor(raw)
        .map_err(|err| AdminError::invalid(err.to_string()))?;
    Ok((Some(at), Some(id)))
}

/// List stored transcripts across all gateways and providers, newest first
#[utoipa::path(
    get,
    path = "/v1/admin/transcripts",
    tag = "transcripts",
    params(TranscriptListParams),
    responses((status = 200, description = "One page of transcript summaries", body = gateway_transcripts::TranscriptPage), Common)
)]
async fn list_transcripts(
    State(service): Service,
    Params(params): Params<TranscriptListParams>,
) -> ApiResult<gateway_transcripts::TranscriptPage> {
    let (cursor_before_at, cursor_before_id) = parse_transcript_cursor(params.cursor.as_deref())?;
    let filter = gateway_transcripts::TranscriptFilter {
        source_gateway: params.source_gateway,
        app_id: params.app_id,
        project: params.project,
        issue_id: params.issue_id,
        session_id: params.session_id,
        provider: params.provider,
        model: params.model,
        modality: parse_transcript_modality(params.modality)?,
        from: params.from,
        to: params.to,
        limit: params.limit.unwrap_or(50),
        offset: params.offset.unwrap_or(0),
        cursor_before_at,
        cursor_before_id,
        skip_count: false,
    };
    Ok(Json(service.list_transcripts(&filter).await?))
}

/// Read forever-retention transcript storage, compression, and per-gateway statistics
#[utoipa::path(
    get,
    path = "/v1/admin/transcripts/stats",
    tag = "transcripts",
    responses((status = 200, description = "Transcript storage and deduplication stats", body = gateway_transcripts::TranscriptStorageStats), Common)
)]
async fn get_transcript_stats(
    State(service): Service,
) -> ApiResult<gateway_transcripts::TranscriptStorageStats> {
    Ok(Json(service.transcript_stats().await?))
}

/// Export matching transcripts as a streamed NDJSON response for cold archiving or offline replay
#[utoipa::path(
    get,
    path = "/v1/admin/transcripts/export",
    tag = "transcripts",
    params(TranscriptExportParams),
    responses((status = 200, description = "NDJSON stream of transcript export records", content_type = "application/x-ndjson"), Common)
)]
async fn export_transcripts(
    State(service): Service,
    Params(params): Params<TranscriptExportParams>,
) -> Result<Response, ApiError> {
    let (cursor_before_at, cursor_before_id) = parse_transcript_cursor(params.cursor.as_deref())?;
    let filter = gateway_transcripts::TranscriptFilter {
        source_gateway: params.source_gateway,
        app_id: params.app_id,
        project: params.project,
        issue_id: params.issue_id,
        session_id: params.session_id,
        provider: params.provider,
        model: params.model,
        modality: parse_transcript_modality(params.modality)?,
        from: params.from,
        to: params.to,
        limit: params.limit.unwrap_or(200),
        offset: params.offset.unwrap_or(0),
        cursor_before_at,
        cursor_before_id,
        skip_count: true,
    };
    let include_raw = params.include_raw.unwrap_or(true);
    let page = service.list_transcripts(&filter).await?;
    let next_cursor = page.next_cursor.clone();
    let ids: Vec<String> = page.items.into_iter().map(|item| item.id).collect();

    // Stream one transcript record at a time with bounded backpressure (H6) so large exports
    // never buffer all base64 payloads in memory at once.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    let export_service = Arc::clone(&service);
    tokio::spawn(async move {
        for id in ids {
            match export_service.export_transcript_one(&id, include_raw).await {
                Ok(Some(item)) => match serde_json::to_vec(&item) {
                    Ok(mut line) => {
                        line.push(b'\n');
                        if tx.send(Ok(Bytes::from(line))).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx
                            .send(Err(std::io::Error::other(format!(
                                "failed to serialize transcript export item: {err}"
                            ))))
                            .await;
                        break;
                    }
                },
                Ok(None) => continue,
                Err(err) => {
                    let _ = tx
                        .send(Err(std::io::Error::other(err.public_message())))
                        .await;
                    break;
                }
            }
        }
    });

    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut response = Response::new(AxumBody::from_stream(stream));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    if let Some(cursor) = next_cursor {
        if let Ok(val) = HeaderValue::from_str(&cursor) {
            response.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-next-cursor"),
                val,
            );
        }
    }
    Ok(response)
}

/// Idempotently ingest a transcript from a side-by-side gateway during cutover
///
/// Deduplicates on `(source_gateway, source_record_id)` so partial dual-track cutovers never
/// double-count records. Returns `409 Conflict` if the same key already exists with different content.
#[utoipa::path(
    post,
    path = "/v1/admin/transcripts/ingest",
    tag = "transcripts",
    request_body = gateway_transcripts::ExternalTranscriptIngest,
    responses(
        (status = 201, description = "Transcript ingested", body = gateway_transcripts::IngestOutcome),
        (status = 200, description = "Duplicate record already stored (idempotent no-op)", body = gateway_transcripts::IngestOutcome),
        Conflict,
        Common
    )
)]
async fn ingest_transcript(
    State(service): Service,
    Body(ingest): Body<gateway_transcripts::ExternalTranscriptIngest>,
) -> Result<Response, ApiError> {
    let outcome = service.ingest_transcript(ingest).await?;
    let status = if outcome.inserted {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(outcome)).into_response())
}

/// Read one full transcript record (normalised schema + raw payload descriptors)
#[utoipa::path(
    get,
    path = "/v1/admin/transcripts/{id}",
    tag = "transcripts",
    params(("id" = String, Path, description = "Transcript record ID")),
    responses((status = 200, description = "Transcript record", body = gateway_transcripts::TranscriptRecord), Missing, Common)
)]
async fn get_transcript(
    State(service): Service,
    Path(id): Path<String>,
) -> ApiResult<gateway_transcripts::TranscriptRecord> {
    Ok(Json(service.get_transcript(&id).await?))
}

/// Download the exact lossless raw request or response payload for a transcript
#[utoipa::path(
    get,
    path = "/v1/admin/transcripts/{id}/raw/{direction}",
    tag = "transcripts",
    params(
        ("id" = String, Path, description = "Transcript record ID"),
        ("direction" = String, Path, description = "Payload direction: request or response")
    ),
    responses(
        (status = 200, description = "Exact raw payload bytes"),
        Missing,
        Common
    )
)]
async fn get_transcript_raw(
    State(service): Service,
    Path((id, direction)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (direction_enum, dir_label) = match direction.trim().to_ascii_lowercase().as_str() {
        "request" => (gateway_transcripts::RawPayloadDirection::Request, "request"),
        "response" => (
            gateway_transcripts::RawPayloadDirection::Response,
            "response",
        ),
        other => {
            return Err(AdminError::invalid(format!(
                "invalid raw payload direction \"{other}\" (expected \"request\" or \"response\")"
            ))
            .into());
        }
    };
    let (content_type, sha256, bytes) = service.get_transcript_raw(&id, direction_enum).await?;
    let mut response = (StatusCode::OK, bytes).into_response();
    let ct = content_type
        .as_deref()
        .and_then(|s| HeaderValue::from_str(s).ok())
        .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
    response.headers_mut().insert(CONTENT_TYPE, ct);
    let safe_id: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    let filename = if safe_id.is_empty() {
        format!("transcript-{dir_label}.bin")
    } else {
        format!("transcript-{safe_id}-{dir_label}.bin")
    };
    if let Ok(disposition) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
    {
        response
            .headers_mut()
            .insert(CONTENT_DISPOSITION, disposition);
    }
    if let Ok(hash_header) = HeaderValue::from_str(&sha256) {
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-transcript-sha256"),
            hash_header,
        );
    }
    Ok(response)
}

// ---------------------------------------------------------------- Efficiency

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct AdminRecordOutcomeBody {
    #[serde(default)]
    ledger_id: Option<i64>,
    app_id: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    issue_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    provider: String,
    model: String,
    #[serde(default)]
    task_type: Option<String>,
    outcome: String,
    #[serde(default)]
    verification_score: Option<f64>,
    #[serde(default)]
    rework_count: i32,
    #[serde(default)]
    recorded_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
struct EfficiencyScoresParams {
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    /// Comma-separated list of dimensions: `provider`, `model`, `project`, `app`, `task_type`.
    /// Defaults to `provider,model`.
    group_by: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    project: Option<String>,
    app: Option<String>,
    task_type: Option<String>,
    min_samples: Option<usize>,
}

/// Record a verification/quality outcome (admin only).
#[utoipa::path(
    post,
    path = "/v1/admin/efficiency/outcomes",
    tag = "efficiency",
    request_body = AdminRecordOutcomeBody,
    responses(
        (status = 201, description = "Recorded efficiency outcome", body = serde_json::Value),
        Common
    )
)]
async fn record_efficiency_outcome(
    State(service): Service,
    Body(body): Body<AdminRecordOutcomeBody>,
) -> Result<(StatusCode, Json<gateway_metering::EfficiencyOutcomeRecord>), ApiError> {
    let outcome = gateway_metering::VerificationOutcome::parse(&body.outcome).ok_or_else(|| {
        AdminError::invalid(format!(
            "invalid outcome \"{}\" (expected passed, failed, partial, or aborted)",
            body.outcome
        ))
    })?;
    let new_outcome = gateway_metering::NewEfficiencyOutcome {
        ledger_id: body.ledger_id,
        app_id: body.app_id,
        project: body.project,
        issue_id: body.issue_id,
        session_id: body.session_id,
        provider: body.provider,
        model: body.model,
        task_type: body.task_type,
        outcome,
        verification_score: body.verification_score,
        rework_count: body.rework_count,
        recorded_at: body.recorded_at.unwrap_or_else(Utc::now),
    };
    let record = service.record_efficiency_outcome(&new_outcome).await?;
    Ok((StatusCode::CREATED, Json(record)))
}

/// Query weighted efficiency scores (admin or viewer).
#[utoipa::path(
    get,
    path = "/v1/admin/efficiency/scores",
    tag = "efficiency",
    params(EfficiencyScoresParams),
    responses(
        (status = 200, description = "Weighted efficiency scores sorted descending", body = serde_json::Value),
        Common
    )
)]
async fn get_efficiency_scores(
    State(service): Service,
    Query(params): Query<EfficiencyScoresParams>,
) -> ApiResult<gateway_metering::EfficiencyScoresResponse> {
    let now = Utc::now();
    let default_window = gateway_metering::EfficiencyQuery::default_window(
        now,
        gateway_core::DEFAULT_EFFICIENCY_WINDOW_DAYS,
    );
    let until = params.until.unwrap_or(default_window.until);
    let since = params.since.unwrap_or_else(|| {
        until - chrono::TimeDelta::days(i64::from(gateway_core::DEFAULT_EFFICIENCY_WINDOW_DAYS))
    });
    if since >= until {
        return Err(AdminError::invalid(
            "the start time (since) must be before the end time (until)",
        )
        .into());
    }
    let group_by = match params.group_by.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let mut set = std::collections::BTreeSet::new();
            for part in raw.split(',') {
                let dim = gateway_metering::EfficiencyGroupBy::parse(part).ok_or_else(|| {
                    AdminError::invalid(format!(
                        "invalid group_by dimension \"{part}\" (expected provider, model, project, app, or task_type)"
                    ))
                })?;
                set.insert(dim);
            }
            set
        }
        _ => gateway_metering::EfficiencyQuery::default_group_by(),
    };
    let query = gateway_metering::EfficiencyQuery {
        since,
        until,
        group_by,
        provider: params.provider,
        model: params.model,
        project: params.project,
        app_id: params.app,
        task_type: params.task_type,
        min_samples: params.min_samples.unwrap_or(0),
    };
    let response = service.efficiency_scores(&query).await?;
    Ok(Json(response))
}
