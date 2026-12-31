//! Authentication endpoints (`/v1/admin/auth/*`) and admin user management (`/v1/admin/users*`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, PRAGMA, SET_COOKIE, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use gateway_core::{verify_admin_token, AdminAuthResult, BootstrapUserConfig};
use gateway_store::{
    AdminAuthStore, AdminAuthStoreError, AdminIdentityRecord, AdminOidcPendingRecord, AdminRole,
    AdminSessionRecord, AdminUserRecord, IdentityMethod, UpdateAdminUserRequest,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::auth::{extract_cookie, AdminAuth, Caller, OIDC_BINDER_COOKIE_NAME};
use crate::oidc::{safe_next, OIDC_PENDING_TTL_SECS};
use crate::password::{
    ct_eq, random_token, sha256_hex, PasswordError, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN,
};

const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const MAX_FAILS_PER_IP: usize = 10;
const MAX_FAILS_PER_IP_USER: usize = 5;

/// In-memory sliding-window login failure throttler (per-IP and per-(IP, username)).
#[derive(Clone, Default)]
pub(crate) struct LoginThrottle {
    inner: Arc<Mutex<ThrottleState>>,
}

#[derive(Default)]
struct ThrottleState {
    by_ip: HashMap<String, VecDeque<Instant>>,
    by_ip_user: HashMap<(String, String), VecDeque<Instant>>,
}

impl LoginThrottle {
    async fn is_blocked(&self, ip: &str, username: &str) -> bool {
        let now = Instant::now();
        let mut state = self.inner.lock().await;
        prune_deque(state.by_ip.entry(ip.to_string()).or_default(), now);
        let key = (ip.to_string(), username.to_ascii_lowercase());
        prune_deque(state.by_ip_user.entry(key.clone()).or_default(), now);
        let ip_count = state.by_ip.get(ip).map_or(0, VecDeque::len);
        let user_count = state.by_ip_user.get(&key).map_or(0, VecDeque::len);
        ip_count >= MAX_FAILS_PER_IP || user_count >= MAX_FAILS_PER_IP_USER
    }

    async fn record_failure(&self, ip: &str, username: &str) {
        let now = Instant::now();
        let mut state = self.inner.lock().await;
        let ip_q = state.by_ip.entry(ip.to_string()).or_default();
        prune_deque(ip_q, now);
        ip_q.push_back(now);

        let key = (ip.to_string(), username.to_ascii_lowercase());
        let user_q = state.by_ip_user.entry(key).or_default();
        prune_deque(user_q, now);
        user_q.push_back(now);
    }

    async fn clear_user(&self, ip: &str, username: &str) {
        let mut state = self.inner.lock().await;
        state
            .by_ip_user
            .remove(&(ip.to_string(), username.to_ascii_lowercase()));
    }
}

fn prune_deque(q: &mut VecDeque<Instant>, now: Instant) {
    while let Some(&front) = q.front() {
        if now.saturating_duration_since(front) >= LOGIN_WINDOW {
            q.pop_front();
        } else {
            break;
        }
    }
}

#[derive(Clone)]
struct AuthRouteState {
    auth: AdminAuth,
    throttle: LoginThrottle,
}

/// Public `/v1/admin/auth/*` routes (do NOT require an existing session/bearer token).
pub(crate) fn public_auth_router<S>(auth: AdminAuth) -> Router<S> {
    let state = AuthRouteState {
        auth,
        throttle: LoginThrottle::default(),
    };
    Router::new()
        .route("/v1/admin/auth/methods", get(get_methods))
        .route("/v1/admin/auth/login", post(post_login))
        .route("/v1/admin/auth/token", post(post_token_login))
        .route("/v1/admin/auth/logout", post(post_logout))
        .route("/v1/admin/auth/oidc/{provider_id}/start", get(oidc_start))
        .route(
            "/v1/admin/auth/oidc/{provider_id}/callback",
            get(oidc_callback),
        )
        .route("/v1/admin/auth/tailscale", post(post_tailscale_login))
        .with_state(state)
}

/// Protected `/v1/admin/users*` routes (mounted inside the REST `guard` middleware; admin only).
pub(crate) fn users_router(auth: AdminAuth) -> Router<Arc<crate::service::AdminService>> {
    Router::new()
        .route("/v1/admin/users", get(list_users).post(create_user))
        .route(
            "/v1/admin/users/{id}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route(
            "/v1/admin/users/{id}/identities",
            get(list_identities).post(link_identity),
        )
        .route(
            "/v1/admin/users/{id}/identities/{identity_id}",
            delete(unlink_identity),
        )
        .layer(axum::Extension(auth))
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

fn json_error(status: StatusCode, error: &'static str, message: impl Into<String>) -> Response {
    no_store(
        (
            status,
            Json(serde_json::json!({ "error": error, "message": message.into() })),
        )
            .into_response(),
    )
}

fn peer_ip_from_request(extensions: &axum::http::Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
}

async fn create_session_response(
    auth: &AdminAuth,
    store: &dyn AdminAuthStore,
    user: &AdminUserRecord,
    auth_method: &str,
) -> Result<(String, String, DateTime<Utc>), AdminAuthStoreError> {
    let raw_token = random_token(32);
    let token_hash = sha256_hex(&raw_token);
    let csrf_token = random_token(24);
    let now = Utc::now();
    let expires_at = now + chrono::Duration::seconds(auth.session_ttl_secs as i64);
    store
        .create_session(AdminSessionRecord {
            token_hash,
            user_id: user.id.clone(),
            csrf_token: csrf_token.clone(),
            auth_method: auth_method.to_string(),
            created_at: now,
            expires_at,
            last_seen_at: now,
        })
        .await?;
    Ok((raw_token, csrf_token, expires_at))
}

#[derive(Serialize)]
struct AuthMethodsResponse {
    local_enabled: bool,
    admin_token_ui_enabled: bool,
    oidc_providers: Vec<OidcMethodInfo>,
    tailscale: Option<TailscaleMethodInfo>,
    session: Option<SessionInfo>,
}

#[derive(Serialize)]
struct OidcMethodInfo {
    id: String,
    display_name: String,
}

#[derive(Serialize)]
struct TailscaleMethodInfo {
    enabled: bool,
    automatic_entry: bool,
}

#[derive(Serialize)]
struct SessionInfo {
    user_id: String,
    username: String,
    display_name: String,
    role: AdminRole,
    auth_method: String,
    csrf_token: String,
}

async fn get_methods(State(state): State<AuthRouteState>, headers: HeaderMap) -> Response {
    let auth = &state.auth;
    let oidc_providers = auth
        .oidc_providers
        .iter()
        .map(|p| OidcMethodInfo {
            id: p.id.clone(),
            display_name: p.display_name.clone(),
        })
        .collect();
    let tailscale = auth.tailscale.as_ref().map(|ts| TailscaleMethodInfo {
        enabled: true,
        automatic_entry: ts.automatic_entry,
    });

    let mut session = None;
    if let (Some(store), Some(raw)) = (
        &auth.store,
        extract_cookie(&headers, crate::auth::SESSION_COOKIE_NAME),
    ) {
        let token_hash = sha256_hex(&raw);
        if let Ok(Some((sess, user))) = store
            .get_active_session_with_user(&token_hash, Utc::now())
            .await
        {
            session = Some(SessionInfo {
                user_id: user.id,
                username: user.username,
                display_name: user.display_name,
                role: user.role,
                auth_method: sess.auth_method,
                csrf_token: sess.csrf_token,
            });
        }
    }

    no_store(
        Json(AuthMethodsResponse {
            local_enabled: auth.local_enabled,
            admin_token_ui_enabled: auth.admin_token_ui_enabled && auth.token.is_some(),
            oidc_providers,
            tailscale,
            session,
        })
        .into_response(),
    )
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn post_login(
    State(state): State<AuthRouteState>,
    extensions: axum::http::Extensions,
    Json(body): Json<LoginRequest>,
) -> Response {
    let auth = &state.auth;
    if !auth.local_enabled {
        return json_error(
            StatusCode::NOT_FOUND,
            "local_auth_disabled",
            "local username/password login is disabled",
        );
    }
    let Some(store) = &auth.store else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_store_unavailable",
            "authentication store is not configured",
        );
    };

    let ip = peer_ip_from_request(&extensions)
        .map(|a| a.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let username = body.username.trim();
    if username.is_empty() || body.password.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_credentials",
            "username and password are required",
        );
    }
    if state.throttle.is_blocked(&ip, username).await {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many failed login attempts; please wait and try again",
        );
    }

    let user = match store.get_user_by_username(username).await {
        Ok(u) => u,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_error",
                "failed to look up user",
            )
        }
    };

    let password_hash = user.as_ref().and_then(|u| u.password_hash.clone());
    let verified = auth.passwords.verify(body.password, password_hash).await;
    let Some(user) = user.filter(|u| verified && !u.disabled) else {
        state.throttle.record_failure(&ip, username).await;
        return json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "invalid username or password",
        );
    };

    state.throttle.clear_user(&ip, username).await;
    let Ok((raw_token, csrf_token, expires_at)) =
        create_session_response(auth, store.as_ref(), &user, "local").await
    else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session_error",
            "failed to create session",
        );
    };

    let mut response = Json(serde_json::json!({
        "user_id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "auth_method": "local",
        "csrf_token": csrf_token,
        "expires_at": expires_at,
    }))
    .into_response();
    if let Ok(cookie) = HeaderValue::from_str(&auth.build_session_cookie(&raw_token)) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    no_store(response)
}

#[derive(Deserialize)]
struct TokenLoginRequest {
    token: String,
}

async fn post_token_login(
    State(state): State<AuthRouteState>,
    Json(body): Json<TokenLoginRequest>,
) -> Response {
    let auth = &state.auth;
    if !auth.admin_token_ui_enabled {
        return json_error(
            StatusCode::NOT_FOUND,
            "token_login_disabled",
            "admin token UI login is disabled",
        );
    }
    match verify_admin_token(Some(body.token.trim()), auth.token.as_ref()) {
        AdminAuthResult::Authorized => {}
        AdminAuthResult::NotConfigured => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "admin_token_not_configured",
                "GATEWAY_ADMIN_TOKEN is not configured",
            );
        }
        AdminAuthResult::Unauthorized => {
            return json_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "invalid admin token",
            );
        }
    }
    let Some(store) = &auth.store else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_store_unavailable",
            "authentication store is not configured",
        );
    };

    // Ensure a synthetic record exists for token-backed UI sessions so FK constraints pass.
    let token_user_id = "system:admin-token";
    let user = match store.get_user_by_id(token_user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            let now = Utc::now();
            let rec = AdminUserRecord {
                id: token_user_id.to_string(),
                username: "admin-token".to_string(),
                display_name: "Admin Token".to_string(),
                role: AdminRole::Admin,
                disabled: false,
                password_hash: None,
                created_at: now,
                updated_at: now,
            };
            match store.create_user(rec).await {
                Ok(u) => u,
                Err(_) => match store.get_user_by_id(token_user_id).await {
                    Ok(Some(u)) => u,
                    _ => {
                        return json_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "auth_error",
                            "failed to initialize token session user",
                        )
                    }
                },
            }
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_error",
                "failed to query token session user",
            )
        }
    };

    let Ok((raw_token, csrf_token, expires_at)) =
        create_session_response(auth, store.as_ref(), &user, "token").await
    else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session_error",
            "failed to create session",
        );
    };

    let mut response = Json(serde_json::json!({
        "user_id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "auth_method": "token",
        "csrf_token": csrf_token,
        "expires_at": expires_at,
    }))
    .into_response();
    if let Ok(cookie) = HeaderValue::from_str(&auth.build_session_cookie(&raw_token)) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    no_store(response)
}

async fn post_logout(State(state): State<AuthRouteState>, headers: HeaderMap) -> Response {
    let auth = &state.auth;
    if let (Some(store), Some(raw)) = (
        &auth.store,
        extract_cookie(&headers, crate::auth::SESSION_COOKIE_NAME),
    ) {
        let token_hash = sha256_hex(&raw);
        if let Ok(Some((sess, user))) = store
            .get_active_session_with_user(&token_hash, Utc::now())
            .await
        {
            let caller = Caller::Session {
                user_id: user.id,
                username: user.username,
                display_name: user.display_name,
                role: user.role,
                csrf_token: sess.csrf_token,
                auth_method: sess.auth_method,
                token_hash: sess.token_hash.clone(),
            };
            if let Err(failure) = auth.verify_csrf_and_origin(&headers, &caller) {
                return json_error(StatusCode::FORBIDDEN, "csrf_invalid", failure.message());
            }
            let _ = store.delete_session(&sess.token_hash).await;
        }
    }
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&auth.clear_session_cookie()) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    no_store(response)
}

#[derive(Deserialize)]
struct OidcStartQuery {
    next: Option<String>,
}

async fn oidc_start(
    State(state): State<AuthRouteState>,
    Path(provider_id): Path<String>,
    Query(query): Query<OidcStartQuery>,
) -> Response {
    let auth = &state.auth;
    let Some(provider) = auth.find_oidc_provider(&provider_id) else {
        return json_error(
            StatusCode::NOT_FOUND,
            "unknown_provider",
            "unknown OIDC provider",
        );
    };
    let Some(store) = &auth.store else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_store_unavailable",
            "authentication store is not configured",
        );
    };

    let start = match provider.start(query.next.as_deref()).await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, provider = %provider_id, "failed to start OIDC flow");
            return json_error(
                StatusCode::BAD_GATEWAY,
                "oidc_unavailable",
                "identity provider is temporarily unavailable",
            );
        }
    };

    let now = Utc::now();
    let pending = AdminOidcPendingRecord {
        state_hash: sha256_hex(&start.state),
        provider_id: provider.id.clone(),
        binder_hash: sha256_hex(&start.binder),
        pkce_verifier: start.pkce_verifier,
        nonce: start.nonce,
        next_path: start.next_path,
        expires_at: now + chrono::Duration::seconds(OIDC_PENDING_TTL_SECS),
    };
    if store.put_oidc_pending(pending, now).await.is_err() {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "auth_error",
            "failed to store OIDC login state",
        );
    }

    let mut response = Redirect::to(&start.authorization_url).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&auth.build_binder_cookie(&start.binder)) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    no_store(response)
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn oidc_callback(
    State(state): State<AuthRouteState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    let auth = &state.auth;
    let clear_binder = |mut resp: Response| {
        if let Ok(cookie) = HeaderValue::from_str(&auth.clear_binder_cookie()) {
            resp.headers_mut().append(SET_COOKIE, cookie);
        }
        no_store(resp)
    };

    if query.error.is_some() {
        return clear_binder(json_error(
            StatusCode::UNAUTHORIZED,
            "oidc_denied",
            "sign-in was denied by the identity provider",
        ));
    }
    let (Some(code), Some(state_val)) = (query.code.as_deref(), query.state.as_deref()) else {
        return clear_binder(json_error(
            StatusCode::BAD_REQUEST,
            "oidc_invalid_callback",
            "missing code or state parameter",
        ));
    };
    let Some(provider) = auth.find_oidc_provider(&provider_id) else {
        return clear_binder(json_error(
            StatusCode::NOT_FOUND,
            "unknown_provider",
            "unknown OIDC provider",
        ));
    };
    let Some(store) = &auth.store else {
        return clear_binder(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_store_unavailable",
            "authentication store is not configured",
        ));
    };

    // Atomic single-use state consume BEFORE any network call or check.
    let state_hash = sha256_hex(state_val);
    let pending = match store.consume_oidc_pending(&state_hash, Utc::now()).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return clear_binder(json_error(
                StatusCode::UNAUTHORIZED,
                "oidc_invalid_state",
                "invalid or expired OIDC state",
            ))
        }
        Err(_) => {
            return clear_binder(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_error",
                "failed to verify OIDC state",
            ))
        }
    };

    if !pending.provider_id.eq_ignore_ascii_case(&provider.id) {
        return clear_binder(json_error(
            StatusCode::UNAUTHORIZED,
            "oidc_provider_mismatch",
            "OIDC state does not match provider",
        ));
    }

    // Constant-time binder cookie verification.
    let Some(binder) = extract_cookie(&headers, OIDC_BINDER_COOKIE_NAME) else {
        return clear_binder(json_error(
            StatusCode::UNAUTHORIZED,
            "oidc_missing_binder",
            "missing browser binding cookie",
        ));
    };
    if !ct_eq(&pending.binder_hash, &sha256_hex(&binder)) {
        return clear_binder(json_error(
            StatusCode::UNAUTHORIZED,
            "oidc_binder_mismatch",
            "browser binding cookie mismatch",
        ));
    }

    let identity = match provider
        .exchange_and_verify(code, &pending.pkce_verifier, &pending.nonce)
        .await
    {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(error = %err, provider = %provider.id, "OIDC callback verification failed");
            return clear_binder(json_error(
                StatusCode::UNAUTHORIZED,
                "oidc_verification_failed",
                "OIDC authentication failed",
            ));
        }
    };

    // Strict (oidc, issuer, subject) lookup. NEVER link or match by email alone.
    let existing = store
        .find_identity(IdentityMethod::Oidc, &identity.issuer, &identity.subject)
        .await;
    let user = match existing {
        Ok(Some(ident)) => match store.get_user_by_id(&ident.user_id).await {
            Ok(Some(u)) => u,
            _ => {
                return clear_binder(json_error(
                    StatusCode::UNAUTHORIZED,
                    "oidc_user_not_found",
                    "linked user account not found",
                ))
            }
        },
        Ok(None) => {
            if !provider.auto_provision {
                return clear_binder(json_error(
                    StatusCode::FORBIDDEN,
                    "oidc_not_provisioned",
                    "no user account is linked to this identity",
                ));
            }
            let now = Utc::now();
            let user_id = Uuid::new_v4().to_string();
            let base_username = identity
                .email
                .clone()
                .unwrap_or_else(|| format!("oidc-{}", &user_id[..8]));
            let username = if store
                .get_user_by_username(&base_username)
                .await
                .ok()
                .flatten()
                .is_some()
            {
                format!("{base_username}-{}", &user_id[..6])
            } else {
                base_username
            };
            let display_name = identity
                .display_name
                .clone()
                .unwrap_or_else(|| username.clone());
            let new_user = AdminUserRecord {
                id: user_id.clone(),
                username,
                display_name,
                role: AdminRole::Viewer,
                disabled: false,
                password_hash: None,
                created_at: now,
                updated_at: now,
            };
            let created = match store.create_user(new_user).await {
                Ok(u) => u,
                Err(_) => {
                    return clear_binder(json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "auth_error",
                        "failed to provision user",
                    ))
                }
            };
            let ident_rec = AdminIdentityRecord {
                id: Uuid::new_v4().to_string(),
                user_id: created.id.clone(),
                method: IdentityMethod::Oidc,
                issuer: identity.issuer.clone(),
                subject: identity.subject.clone(),
                email: identity.email.clone(),
                created_at: now,
            };
            if store.link_identity(ident_rec).await.is_err() {
                return clear_binder(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "auth_error",
                    "failed to link provisioned identity",
                ));
            }
            created
        }
        Err(_) => {
            return clear_binder(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_error",
                "failed to look up identity",
            ))
        }
    };

    if user.disabled {
        return clear_binder(json_error(
            StatusCode::FORBIDDEN,
            "user_disabled",
            "this user account is disabled",
        ));
    }

    let Ok((raw_token, _, _)) = create_session_response(auth, store.as_ref(), &user, "oidc").await
    else {
        return clear_binder(json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session_error",
            "failed to create session",
        ));
    };

    let target = safe_next(Some(&pending.next_path));
    let mut response = Redirect::to(&target).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&auth.build_session_cookie(&raw_token)) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    clear_binder(response)
}

async fn post_tailscale_login(
    State(state): State<AuthRouteState>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
) -> Response {
    let auth = &state.auth;
    let Some(ts) = &auth.tailscale else {
        return json_error(
            StatusCode::NOT_FOUND,
            "tailscale_disabled",
            "Tailscale sign-in is not enabled",
        );
    };
    let Some(store) = &auth.store else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_store_unavailable",
            "authentication store is not configured",
        );
    };

    let peer_ip = peer_ip_from_request(&extensions);
    let ts_user = match ts.authenticate(peer_ip, &headers).await {
        Ok(u) => u,
        Err(err) => {
            tracing::warn!(error = %err, "Tailscale authentication failed");
            return json_error(
                StatusCode::UNAUTHORIZED,
                "tailscale_unauthorized",
                "Tailscale identity could not be verified",
            );
        }
    };

    let ident = match store
        .find_identity(IdentityMethod::Tailscale, &ts.tailnet, &ts_user.login)
        .await
    {
        Ok(Some(i)) => i,
        Ok(None) => {
            return json_error(
                StatusCode::FORBIDDEN,
                "tailscale_not_linked",
                "no user account is linked to this Tailscale login",
            )
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_error",
                "failed to look up Tailscale identity",
            )
        }
    };

    let user = match store.get_user_by_id(&ident.user_id).await {
        Ok(Some(u)) => u,
        _ => {
            return json_error(
                StatusCode::UNAUTHORIZED,
                "user_not_found",
                "linked user account not found",
            )
        }
    };
    if user.disabled {
        return json_error(
            StatusCode::FORBIDDEN,
            "user_disabled",
            "this user account is disabled",
        );
    }

    let Ok((raw_token, csrf_token, expires_at)) =
        create_session_response(auth, store.as_ref(), &user, "tailscale").await
    else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session_error",
            "failed to create session",
        );
    };

    let mut response = Json(serde_json::json!({
        "user_id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "auth_method": "tailscale",
        "csrf_token": csrf_token,
        "expires_at": expires_at,
    }))
    .into_response();
    if let Ok(cookie) = HeaderValue::from_str(&auth.build_session_cookie(&raw_token)) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    no_store(response)
}

// ---------------------------------------------------------------- User Management (/v1/admin/users*)

#[derive(Serialize)]
struct UserResponse {
    id: String,
    username: String,
    display_name: String,
    role: AdminRole,
    disabled: bool,
    has_password: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    identities: Vec<AdminIdentityRecord>,
}

impl UserResponse {
    fn from_record(u: AdminUserRecord, identities: Vec<AdminIdentityRecord>) -> Self {
        Self {
            id: u.id,
            username: u.username,
            display_name: u.display_name,
            role: u.role,
            disabled: u.disabled,
            has_password: u.password_hash.is_some(),
            created_at: u.created_at,
            updated_at: u.updated_at,
            identities,
        }
    }
}

fn map_store_error(err: AdminAuthStoreError) -> Response {
    match err {
        AdminAuthStoreError::NotFound(m) => json_error(StatusCode::NOT_FOUND, "not_found", m),
        AdminAuthStoreError::Conflict(m) => json_error(StatusCode::CONFLICT, "conflict", m),
        AdminAuthStoreError::LastAdmin => json_error(
            StatusCode::CONFLICT,
            "last_admin",
            "cannot remove, demote, or disable the last active admin user",
        ),
        AdminAuthStoreError::InvalidInput(m) => {
            json_error(StatusCode::BAD_REQUEST, "invalid_input", m)
        }
        AdminAuthStoreError::Backend(m) => {
            tracing::error!(error = %m, "admin auth store failure");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "storage backend failed",
            )
        }
    }
}

fn require_store(auth: &AdminAuth) -> Result<&Arc<dyn AdminAuthStore>, Response> {
    auth.store.as_ref().ok_or_else(|| {
        json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_store_unavailable",
            "authentication store is not configured",
        )
    })
}

async fn list_users(axum::Extension(auth): axum::Extension<AdminAuth>) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let users = match store.list_users().await {
        Ok(u) => u,
        Err(e) => return map_store_error(e),
    };
    let mut out = Vec::with_capacity(users.len());
    for u in users {
        if u.id == "system:admin-token" {
            continue;
        }
        let idents = store
            .list_identities_for_user(&u.id)
            .await
            .unwrap_or_default();
        out.push(UserResponse::from_record(u, idents));
    }
    no_store(Json(serde_json::json!({ "users": out })).into_response())
}

async fn get_user(
    axum::Extension(auth): axum::Extension<AdminAuth>,
    Path(id): Path<String>,
) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match store.get_user_by_id(&id).await {
        Ok(Some(u)) => {
            let idents = store
                .list_identities_for_user(&u.id)
                .await
                .unwrap_or_default();
            no_store(Json(UserResponse::from_record(u, idents)).into_response())
        }
        Ok(None) => json_error(StatusCode::NOT_FOUND, "not_found", "user not found"),
        Err(e) => map_store_error(e),
    }
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    role: AdminRole,
    #[serde(default)]
    password: Option<String>,
}

async fn create_user(
    axum::Extension(auth): axum::Extension<AdminAuth>,
    Json(body): Json<CreateUserRequest>,
) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let username = body.username.trim();
    if username.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "username must not be empty",
        );
    }
    let password_hash = if let Some(pw) = body.password.filter(|p| !p.is_empty()) {
        match auth.passwords.hash(pw).await {
            Ok(h) => Some(h),
            Err(PasswordError::Length { .. }) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_password",
                    format!(
                    "password must be between {MIN_PASSWORD_LEN} and {MAX_PASSWORD_LEN} characters"
                ),
                )
            }
            Err(PasswordError::Hash) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "hash_error",
                    "failed to hash password",
                )
            }
        }
    } else {
        None
    };

    let now = Utc::now();
    let rec = AdminUserRecord {
        id: Uuid::new_v4().to_string(),
        username: username.to_string(),
        display_name: body
            .display_name
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| username.to_string()),
        role: body.role,
        disabled: false,
        password_hash,
        created_at: now,
        updated_at: now,
    };
    match store.create_user(rec).await {
        Ok(u) => no_store(
            (
                StatusCode::CREATED,
                Json(UserResponse::from_record(u, vec![])),
            )
                .into_response(),
        ),
        Err(e) => map_store_error(e),
    }
}

#[derive(Deserialize)]
struct UpdateUserBody {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    role: Option<AdminRole>,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    clear_password: Option<bool>,
}

async fn update_user(
    axum::Extension(auth): axum::Extension<AdminAuth>,
    Path(id): Path<String>,
    Json(body): Json<UpdateUserBody>,
) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let password_patch = if body.clear_password == Some(true) {
        Some(None)
    } else if let Some(pw) = body.password.filter(|p| !p.is_empty()) {
        match auth.passwords.hash(pw).await {
            Ok(h) => Some(Some(h)),
            Err(PasswordError::Length { .. }) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_password",
                    format!(
                    "password must be between {MIN_PASSWORD_LEN} and {MAX_PASSWORD_LEN} characters"
                ),
                )
            }
            Err(PasswordError::Hash) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "hash_error",
                    "failed to hash password",
                )
            }
        }
    } else {
        None
    };

    let patch = UpdateAdminUserRequest {
        display_name: body
            .display_name
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty()),
        role: body.role,
        disabled: body.disabled,
        password_hash: password_patch,
    };
    match store.update_user(&id, patch, Utc::now()).await {
        Ok(u) => {
            let idents = store
                .list_identities_for_user(&u.id)
                .await
                .unwrap_or_default();
            no_store(Json(UserResponse::from_record(u, idents)).into_response())
        }
        Err(e) => map_store_error(e),
    }
}

async fn delete_user(
    axum::Extension(auth): axum::Extension<AdminAuth>,
    Path(id): Path<String>,
) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match store.delete_user(&id).await {
        Ok(()) => no_store(StatusCode::NO_CONTENT.into_response()),
        Err(e) => map_store_error(e),
    }
}

async fn list_identities(
    axum::Extension(auth): axum::Extension<AdminAuth>,
    Path(user_id): Path<String>,
) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match store.list_identities_for_user(&user_id).await {
        Ok(identities) => {
            no_store(Json(serde_json::json!({ "identities": identities })).into_response())
        }
        Err(e) => map_store_error(e),
    }
}

#[derive(Deserialize)]
struct LinkIdentityBody {
    method: IdentityMethod,
    issuer: String,
    subject: String,
    #[serde(default)]
    email: Option<String>,
}

async fn link_identity(
    axum::Extension(auth): axum::Extension<AdminAuth>,
    Path(user_id): Path<String>,
    Json(body): Json<LinkIdentityBody>,
) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let issuer = match body.method {
        IdentityMethod::Tailscale => body.issuer.trim().to_ascii_lowercase(),
        IdentityMethod::Oidc => body.issuer.trim().to_string(),
    };
    let subject = match body.method {
        IdentityMethod::Tailscale => body.subject.trim().to_ascii_lowercase(),
        IdentityMethod::Oidc => body.subject.trim().to_string(),
    };
    if issuer.is_empty() || subject.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "issuer and subject are required",
        );
    }
    let ident = AdminIdentityRecord {
        id: Uuid::new_v4().to_string(),
        user_id,
        method: body.method,
        issuer,
        subject,
        email: body
            .email
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty()),
        created_at: Utc::now(),
    };
    match store.link_identity(ident).await {
        Ok(i) => no_store((StatusCode::CREATED, Json(i)).into_response()),
        Err(e) => map_store_error(e),
    }
}

async fn unlink_identity(
    axum::Extension(auth): axum::Extension<AdminAuth>,
    Path((user_id, identity_id)): Path<(String, String)>,
) -> Response {
    let store = match require_store(&auth) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match store.unlink_identity(&user_id, &identity_id).await {
        Ok(()) => no_store(StatusCode::NO_CONTENT.into_response()),
        Err(e) => map_store_error(e),
    }
}

// ---------------------------------------------------------------- Bootstrap reconciliation

/// Idempotently reconcile `auth.bootstrap_users` into `store` on startup.
pub async fn reconcile_bootstrap_users<F>(
    store: &dyn AdminAuthStore,
    bootstrap_users: &[BootstrapUserConfig],
    default_tailnet: Option<&str>,
    get_env: F,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<String>,
{
    let passwords = crate::password::PasswordService::default();
    let now = Utc::now();

    for cfg in bootstrap_users {
        let username = cfg.username.trim();
        let role = AdminRole::parse(&cfg.role).map_err(|e| e.to_string())?;
        let display_name = cfg
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(username)
            .to_string();

        let password_hash = if let Some(env_name) = cfg
            .password_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(pw) = get_env(env_name).filter(|s| !s.is_empty()) {
                Some(
                    passwords
                        .hash(pw)
                        .await
                        .map_err(|e| format!("bootstrap user \"{username}\": {e}"))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let user = match store
            .get_user_by_username(username)
            .await
            .map_err(|e| e.to_string())?
        {
            Some(existing) => {
                let mut patch = UpdateAdminUserRequest::default();
                let mut changed = false;
                if existing.role != role {
                    patch.role = Some(role);
                    changed = true;
                }
                if existing.display_name != display_name {
                    patch.display_name = Some(display_name);
                    changed = true;
                }
                if existing.password_hash.is_none() && password_hash.is_some() {
                    patch.password_hash = Some(password_hash);
                    changed = true;
                }
                if changed {
                    store
                        .update_user(&existing.id, patch, now)
                        .await
                        .map_err(|e| e.to_string())?
                } else {
                    existing
                }
            }
            None => {
                let rec = AdminUserRecord {
                    id: Uuid::new_v4().to_string(),
                    username: username.to_string(),
                    display_name,
                    role,
                    disabled: false,
                    password_hash,
                    created_at: now,
                    updated_at: now,
                };
                store.create_user(rec).await.map_err(|e| e.to_string())?
            }
        };

        for ident in &cfg.identities {
            let method = IdentityMethod::parse(&ident.method).map_err(|e| e.to_string())?;
            let issuer = match (method, ident.issuer.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
                (_, Some(iss)) => match method {
                    IdentityMethod::Tailscale => iss.to_ascii_lowercase(),
                    IdentityMethod::Oidc => iss.to_string(),
                },
                (IdentityMethod::Tailscale, None) => default_tailnet
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        format!("bootstrap user \"{username}\" tailscale identity has no issuer or tailnet")
                    })?,
                (IdentityMethod::Oidc, None) => {
                    return Err(format!(
                        "bootstrap user \"{username}\" oidc identity requires issuer"
                    ));
                }
            };
            let subject = match method {
                IdentityMethod::Tailscale => ident.subject.trim().to_ascii_lowercase(),
                IdentityMethod::Oidc => ident.subject.trim().to_string(),
            };
            if store
                .find_identity(method, &issuer, &subject)
                .await
                .map_err(|e| e.to_string())?
                .is_none()
            {
                let rec = AdminIdentityRecord {
                    id: Uuid::new_v4().to_string(),
                    user_id: user.id.clone(),
                    method,
                    issuer,
                    subject,
                    email: None,
                    created_at: now,
                };
                store.link_identity(rec).await.map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}
