//! HTTP routes for login enrolment and leases.
//!
//! | Route | Caller | Result |
//! | --- | --- | --- |
//! | `PUT /v1/admin/class-b/{engine}/accounts/{account_id}` | admin | enrols a login |
//! | `POST /v1/admin/class-b/{engine}/leases/{id}/revoke` | admin | ends any lease |
//! | `POST /v1/class-b/{engine}/leases` | app | issues a lease with its login |
//! | `POST /v1/class-b/{engine}/leases/{id}/renew` | holder | extends the lease |
//! | `POST /v1/class-b/{engine}/leases/{id}/revoke` | holder | ends the lease |
//!
//! A `login` in the body of a renew or a revoke gets the error `login_not_accepted`, and the lease does
//! not change. An app whose CLI refreshed the login gives it to the operator, who enrols it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, map_response, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::Json;
use axum::Router;
use chrono::{DateTime, Utc};
use gateway_core::{
    assert_oauth_track_allowed, parse_bearer_token, verify_admin_token, AdminAuthResult,
    AdminToken, MetricsRegistry, OAuthGuardInput,
};
use gateway_store::AppTokenStore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api_error::ApiError;
use crate::auth::{authenticate, resolve_caller_project, AuthenticatedCaller};
use crate::custody::Custody;
use crate::engine::Engine;
use crate::error::ClassBError;
use crate::lease::{Lease, Revoker};
use crate::login::ValidatedLogin;

/// Room for the JSON around a login file.
const BODY_OVERHEAD_BYTES: usize = 16 * 1024;

/// Error returned by a [`LeaseGate`] when a lease request must be refused before a login leaves
/// custody.
#[derive(Debug, Clone)]
pub struct LeaseDenied {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl From<LeaseDenied> for ApiError {
    fn from(denied: LeaseDenied) -> Self {
        Self::new(denied.status, denied.code, denied.message)
    }
}

/// Optional admission and live-tracking hook run by the Class B lease API.
///
/// The server wires this to `CircuitBreaker::start` so tripped apps are refused before any login
/// leaves custody and live leases remain tracked until revoked.
#[async_trait]
pub trait LeaseGate: Send + Sync {
    /// Checks and starts tracking a pending lease for `(app_id, engine)`.
    ///
    /// Returns a guard that keeps the lease tracked until either [`LeaseGuard::attach_lease`]
    /// transfers ownership to the issued `lease_id` or the guard is dropped.
    async fn start_lease(
        &self,
        app_id: &str,
        engine: Engine,
    ) -> Result<Box<dyn LeaseGuard>, LeaseDenied>;

    /// Checks whether an existing lease may be renewed before the store extends it.
    ///
    /// Refuses when the app's circuit breaker is tripped or the lease's abort token has fired.
    async fn check_renew(&self, _lease_id: &str, _app_id: &str) -> Result<(), LeaseDenied> {
        Ok(())
    }

    /// Updates the tracked expiry after custody has already committed a renewal.
    ///
    /// Must be infallible: admission and abort checks run in [`LeaseGate::check_renew`] before
    /// custody mutates the lease.
    fn renew_lease(&self, _lease_id: &str, _app_id: &str, _new_expires_at: DateTime<Utc>) {}

    /// Ends tracking for a previously issued lease when it is revoked.
    fn end_lease(&self, lease_id: &str);

    /// Returns the currently tracked lease IDs for `(engine, account_id)` so a re-enrolment can
    /// end only leases that existed before custody committed.
    fn account_lease_ids(&self, _engine: Engine, _account_id: &str) -> Vec<String> {
        Vec::new()
    }

    /// Sweeps expired entries and reconciles active leases against the backing store so
    /// cross-replica revokes and re-enrolments release tracking promptly.
    async fn reconcile(&self) {}
}

/// Handle returned by [`LeaseGate::start_lease`] representing an in-flight or issued lease.
pub trait LeaseGuard: Send + Sync {
    /// Binds this tracked lease to the issued `lease_id`, account, and expiry so it stays tracked
    /// until revoked, expired, or superseded.
    fn attach_lease(
        self: Box<Self>,
        lease_id: String,
        engine: Engine,
        account_id: String,
        expires_at: DateTime<Utc>,
    );
}

/// Shared state of the Class B routes.
#[derive(Clone)]
pub struct ClassBState {
    pub custody: Custody,
    pub app_tokens: Arc<dyn AppTokenStore>,
    pub admin_token: Option<AdminToken>,
    pub metrics: Arc<MetricsRegistry>,
    pub lease_gate: Option<Arc<dyn LeaseGate>>,
}

/// Builds the Class B router. Every answer carries `Cache-Control: no-store`.
///
/// The layers cover only these routes, so a router that merges this one keeps its own fallback.
pub fn class_b_router(state: ClassBState) -> Router {
    let body_limit = state.custody.config().max_login_bytes + BODY_OVERHEAD_BYTES;
    Router::new()
        .route(
            "/v1/admin/class-b/{engine}/accounts/{account_id}",
            put(enrol),
        )
        .route(
            "/v1/admin/class-b/{engine}/leases/{lease_id}/revoke",
            post(admin_revoke),
        )
        .route("/v1/class-b/{engine}/leases", post(issue))
        .route("/v1/class-b/{engine}/leases/{lease_id}/renew", post(renew))
        .route(
            "/v1/class-b/{engine}/leases/{lease_id}/revoke",
            post(revoke),
        )
        .route_layer(DefaultBodyLimit::max(body_limit))
        .route_layer(from_fn_with_state(state.clone(), refuse_paid_keys))
        .route_layer(map_response(|mut response: Response| async {
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }))
        .with_state(state)
}

/// Refuses a request with a paid API key in a header or in the URL. The body has its own check,
/// because only its login may hold tokens.
async fn refuse_paid_keys(
    State(state): State<ClassBState>,
    request: Request,
    next: Next,
) -> Response {
    let mut headers = BTreeMap::<String, String>::new();
    for (name, value) in request.headers() {
        // A repeated header keeps every value.
        let values = headers.entry(name.to_string()).or_default();
        values.push_str(&String::from_utf8_lossy(value.as_bytes()));
        values.push(' ');
    }
    let target = request.uri().path_and_query();
    let checked = assert_oauth_track_allowed(&OAuthGuardInput {
        provider: "class-b".to_string(),
        base_url: target.map(|target| format!("http://gateway{target}")),
        headers,
        ..OAuthGuardInput::default()
    });
    match checked {
        Ok(()) => next.run(request).await,
        Err(err) => state.fail(err.into()).into_response(),
    }
}

impl ClassBState {
    /// Converts a custody error and counts a guard rejection.
    fn fail(&self, err: ClassBError) -> ApiError {
        if matches!(err, ClassBError::Guard(_)) {
            self.metrics
                .record_guard_rejection("oauth_official_sdk_cli", "paid_api_key");
        }
        err.into()
    }

    fn check_admin(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        let provided = authorization(headers)?.and_then(parse_bearer_token);
        match verify_admin_token(provided, self.admin_token.as_ref()) {
            AdminAuthResult::Authorized => Ok(()),
            AdminAuthResult::Unauthorized => Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing or invalid admin bearer token",
            )),
            AdminAuthResult::NotConfigured => Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "admin_token_not_configured",
                "the admin API is disabled because no admin token is configured",
            )),
        }
    }

    async fn holder(
        &self,
        headers: &HeaderMap,
        engine: Engine,
    ) -> Result<AuthenticatedCaller, ApiError> {
        let token = authorization(headers)?.and_then(parse_bearer_token);
        Ok(authenticate(self.app_tokens.as_ref(), token, &engine.scope()).await?)
    }
}

/// Reads the one `Authorization` header. Two headers could be read differently by two servers.
fn authorization(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let first = values.next().and_then(|value| value.to_str().ok());
    if values.next().is_some() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "duplicate_header",
            "duplicate Authorization headers are not allowed",
        ));
    }
    Ok(first)
}

fn parse_engine(raw: &str) -> Result<Engine, ApiError> {
    raw.parse()
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "unknown_engine", "unknown engine"))
}

/// Parses a JSON body. An empty body means "use the defaults".
fn parse_body<T: DeserializeOwned + Default>(body: &Bytes) -> Result<T, ApiError> {
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|err| {
        // The parser text can quote the body, so only the position is reported.
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            format!(
                "invalid JSON body at line {} column {}",
                err.line(),
                err.column()
            ),
        )
    })
}

fn ttl(secs: Option<u64>) -> Option<Duration> {
    secs.map(Duration::from_secs)
}

#[derive(Default, Deserialize)]
struct EnrolQuery {
    #[serde(default)]
    end_active_lease: bool,
}

async fn enrol(
    State(state): State<ClassBState>,
    Path((engine, account_id)): Path<(String, String)>,
    Query(query): Query<EnrolQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    state.check_admin(&headers)?;
    let engine = parse_engine(&engine)?;
    let login = ValidatedLogin::parse(engine, &body).map_err(|err| state.fail(err))?;
    let prior_lease_ids = if query.end_active_lease {
        state
            .lease_gate
            .as_deref()
            .map(|gate| gate.account_lease_ids(engine, &account_id))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    state
        .custody
        .enrol(&account_id, &login, query.end_active_lease)
        .await
        .map_err(|err| state.fail(err))?;
    if query.end_active_lease {
        if let Some(gate) = state.lease_gate.as_deref() {
            for lease_id in prior_lease_ids {
                gate.end_lease(&lease_id);
            }
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    account_id: Option<String>,
    ttl_secs: Option<u64>,
}

#[derive(Serialize)]
struct IssueResponse {
    lease: Lease,
    login: Value,
}

async fn issue(
    State(state): State<ClassBState>,
    Path(engine): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<IssueResponse>), ApiError> {
    let engine = parse_engine(&engine)?;
    let caller = state.holder(&headers, engine).await?;
    let _attribution = match resolve_caller_project(&caller, &headers) {
        Ok(attr) => attr,
        Err(err) => {
            if err.code == "missing_project_attribution" {
                state.metrics.record_project_attribution_rejected();
            }
            return Err(err);
        }
    };
    let holder = caller.app_name;
    let body: IssueBody = parse_body(&body)?;
    // Check and register with the runaway circuit breaker BEFORE any login leaves custody.
    let lease_guard = match state.lease_gate.as_deref() {
        Some(gate) => Some(gate.start_lease(&holder, engine).await?),
        None => None,
    };
    let issued = state
        .custody
        .issue_lease(
            engine,
            body.account_id.as_deref(),
            &holder,
            ttl(body.ttl_secs),
        )
        .await
        .map_err(|err| state.fail(err))?;
    let login = issued.login.to_value().map_err(|err| state.fail(err))?;
    if let Some(guard) = lease_guard {
        guard.attach_lease(
            issued.lease.lease_id.clone(),
            issued.lease.engine,
            issued.lease.account_id.clone(),
            issued.lease.expires_at,
        );
    }
    let response = IssueResponse {
        lease: issued.lease,
        login,
    };
    Ok((StatusCode::CREATED, Json(response)))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewBody {
    ttl_secs: Option<u64>,
    login: Option<Value>,
}

#[derive(Serialize)]
struct LeaseResponse {
    lease: Lease,
}

async fn renew(
    State(state): State<ClassBState>,
    Path((engine, lease_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<LeaseResponse>, ApiError> {
    let engine = parse_engine(&engine)?;
    let holder = state.holder(&headers, engine).await?.app_name;
    let body: RenewBody = parse_body(&body)?;
    let login = updated_login(&state, engine, body.login.as_ref())?;
    if let Some(gate) = state.lease_gate.as_deref() {
        gate.check_renew(&lease_id, &holder).await?;
    }
    let lease = state
        .custody
        .renew_lease(
            engine,
            &lease_id,
            &holder,
            ttl(body.ttl_secs),
            login.as_ref(),
        )
        .await
        .map_err(|err| state.fail(err))?;
    if let Some(gate) = state.lease_gate.as_deref() {
        gate.renew_lease(&lease.lease_id, &holder, lease.expires_at);
    }
    Ok(Json(LeaseResponse { lease }))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    login: Option<Value>,
}

#[derive(Serialize)]
struct RevokeResponse {
    lease: Lease,
    login_stored: bool,
}

async fn revoke(
    State(state): State<ClassBState>,
    Path((engine, lease_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RevokeResponse>, ApiError> {
    let engine = parse_engine(&engine)?;
    let holder = state.holder(&headers, engine).await?.app_name;
    let body: RevokeBody = parse_body(&body)?;
    let login = updated_login(&state, engine, body.login.as_ref())?;
    end_lease(
        &state,
        engine,
        &lease_id,
        &Revoker::Holder(holder),
        login.as_ref(),
    )
    .await
}

async fn admin_revoke(
    State(state): State<ClassBState>,
    Path((engine, lease_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<RevokeResponse>, ApiError> {
    state.check_admin(&headers)?;
    let engine = parse_engine(&engine)?;
    end_lease(&state, engine, &lease_id, &Revoker::Operator, None).await
}

async fn end_lease(
    state: &ClassBState,
    engine: Engine,
    lease_id: &str,
    revoker: &Revoker,
    login: Option<&ValidatedLogin>,
) -> Result<Json<RevokeResponse>, ApiError> {
    let revoked = state
        .custody
        .revoke_lease(engine, lease_id, revoker, login)
        .await
        .map_err(|err| state.fail(err))?;
    if let Some(gate) = state.lease_gate.as_deref() {
        gate.end_lease(&revoked.lease.lease_id);
    }
    Ok(Json(RevokeResponse {
        lease: revoked.lease,
        login_stored: revoked.login_stored,
    }))
}

fn updated_login(
    state: &ClassBState,
    engine: Engine,
    login: Option<&Value>,
) -> Result<Option<ValidatedLogin>, ApiError> {
    login
        .map(|value| ValidatedLogin::from_value(engine, value))
        .transpose()
        .map_err(|err| state.fail(err))
}
