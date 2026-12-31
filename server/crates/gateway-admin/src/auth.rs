use std::sync::Arc;

use axum::http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN};
use axum::http::{HeaderMap, Method};
use chrono::Utc;
use gateway_core::{
    parse_bearer_token, verify_admin_token, AdminAuthResult, AdminToken, AuthConfig,
};
use gateway_store::{AdminAuthStore, AdminRole};

use crate::oidc::OidcClient;
use crate::password::{ct_eq, sha256_hex, PasswordService};
use crate::tailscale::TailscaleAuth;

pub const SESSION_COOKIE_NAME: &str = "gateway_session";
pub const OIDC_BINDER_COOKIE_NAME: &str = "gateway_oidc_binder";
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Authenticated principal attached to a request by the REST guard middleware.
#[derive(Debug, Clone)]
pub enum Caller {
    /// Authenticated with `GATEWAY_ADMIN_TOKEN` bearer header (full admin, no CSRF required).
    BearerAdmin,
    /// Authenticated with a server-side `gateway_session` cookie.
    Session {
        user_id: String,
        username: String,
        display_name: String,
        role: AdminRole,
        csrf_token: String,
        auth_method: String,
        token_hash: String,
    },
}

impl Caller {
    pub fn role(&self) -> AdminRole {
        match self {
            Self::BearerAdmin => AdminRole::Admin,
            Self::Session { role, .. } => *role,
        }
    }

    pub fn is_admin(&self) -> bool {
        self.role() == AdminRole::Admin
    }

    pub fn is_cookie_session(&self) -> bool {
        matches!(self, Self::Session { .. })
    }
}

/// Shared authentication & RBAC runtime state used by REST middleware, auth routes, and gRPC.
#[derive(Clone, Default)]
pub struct AdminAuth {
    pub(crate) token: Option<AdminToken>,
    pub(crate) store: Option<Arc<dyn AdminAuthStore>>,
    pub(crate) external_urls: Vec<String>,
    pub(crate) cookie_secure: bool,
    pub(crate) session_ttl_secs: u64,
    pub(crate) local_enabled: bool,
    pub(crate) admin_token_ui_enabled: bool,
    pub(crate) oidc_providers: Vec<Arc<OidcClient>>,
    pub(crate) tailscale: Option<Arc<TailscaleAuth>>,
    pub(crate) passwords: PasswordService,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthFailure {
    DuplicateHeader,
    /// No admin token is set (and no session cookie matched), so every call fails closed.
    NotConfigured,
    Unauthorized,
    CsrfInvalid,
    OriginMismatch,
    Forbidden,
}

impl AuthFailure {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::DuplicateHeader => "duplicate Authorization headers are not allowed",
            Self::NotConfigured => {
                "admin API is disabled because GATEWAY_ADMIN_TOKEN is not configured"
            }
            Self::Unauthorized => "missing or invalid admin credentials",
            Self::CsrfInvalid => "missing or invalid X-CSRF-Token header",
            Self::OriginMismatch => "request Origin does not match allowed external URLs or host",
            Self::Forbidden => "insufficient role for this operation",
        }
    }
}

impl AdminAuth {
    pub(crate) fn new(token: Option<AdminToken>) -> Self {
        Self {
            token,
            store: None,
            external_urls: Vec::new(),
            cookie_secure: true,
            session_ttl_secs: gateway_core::DEFAULT_AUTH_SESSION_TTL_SECS,
            local_enabled: false,
            admin_token_ui_enabled: true,
            oidc_providers: Vec::new(),
            tailscale: None,
            passwords: PasswordService::default(),
        }
    }

    pub(crate) fn with_config(
        mut self,
        config: &AuthConfig,
        store: Arc<dyn AdminAuthStore>,
        oidc_providers: Vec<Arc<OidcClient>>,
        tailscale: Option<Arc<TailscaleAuth>>,
    ) -> Self {
        self.store = Some(store);
        self.external_urls = config.external_urls.clone();
        self.cookie_secure = config.cookie_secure;
        self.session_ttl_secs = config.session_ttl_secs;
        self.local_enabled = config.local_enabled;
        self.admin_token_ui_enabled = config.admin_token_ui_enabled;
        self.oidc_providers = oidc_providers;
        self.tailscale = tailscale;
        self
    }

    /// Bearer-only check used by the gRPC interceptor.
    pub(crate) fn check<'a>(
        &self,
        mut values: impl Iterator<Item = Option<&'a str>>,
    ) -> Result<(), AuthFailure> {
        let first = values.next();
        if values.next().is_some() {
            return Err(AuthFailure::DuplicateHeader);
        }
        let provided = first.flatten().and_then(parse_bearer_token);
        match verify_admin_token(provided, self.token.as_ref()) {
            AdminAuthResult::Authorized => Ok(()),
            AdminAuthResult::NotConfigured => Err(AuthFailure::NotConfigured),
            AdminAuthResult::Unauthorized => Err(AuthFailure::Unauthorized),
        }
    }

    /// Full REST authentication check: accepts `Authorization: Bearer <token>` OR a valid
    /// `gateway_session` cookie (with CSRF + Origin checks on unsafe methods and RBAC check).
    pub(crate) async fn authenticate_rest(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<Caller, AuthFailure> {
        let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
        let first_auth = auth_headers.next();
        if auth_headers.next().is_some() {
            return Err(AuthFailure::DuplicateHeader);
        }

        // 1. If an Authorization header is present, verify as bearer token (never fall back to cookie).
        if let Some(val) = first_auth {
            let provided = val.to_str().ok().and_then(parse_bearer_token);
            return match verify_admin_token(provided, self.token.as_ref()) {
                AdminAuthResult::Authorized => Ok(Caller::BearerAdmin),
                AdminAuthResult::NotConfigured => Err(AuthFailure::NotConfigured),
                AdminAuthResult::Unauthorized => Err(AuthFailure::Unauthorized),
            };
        }

        // 2. Otherwise try the session cookie if an auth store is configured.
        if let Some(raw_token) = extract_cookie(headers, SESSION_COOKIE_NAME) {
            if let Some(store) = &self.store {
                let token_hash = sha256_hex(&raw_token);
                let active = store
                    .get_active_session_with_user(&token_hash, Utc::now())
                    .await
                    .map_err(|_| AuthFailure::Unauthorized)?;
                if let Some((session, user)) = active {
                    let caller = Caller::Session {
                        user_id: user.id,
                        username: user.username,
                        display_name: user.display_name,
                        role: user.role,
                        csrf_token: session.csrf_token,
                        auth_method: session.auth_method,
                        token_hash: session.token_hash,
                    };
                    if is_unsafe_method(method) {
                        self.verify_csrf_and_origin(headers, &caller)?;
                    }
                    if !rbac_allowed(caller.role(), method, path) {
                        return Err(AuthFailure::Forbidden);
                    }
                    return Ok(caller);
                }
            }
            return Err(AuthFailure::Unauthorized);
        }

        // 3. No credentials provided at all.
        if self.token.is_none() && self.store.is_none() {
            return Err(AuthFailure::NotConfigured);
        }
        Err(AuthFailure::Unauthorized)
    }

    pub(crate) fn verify_csrf_and_origin(
        &self,
        headers: &HeaderMap,
        caller: &Caller,
    ) -> Result<(), AuthFailure> {
        let Caller::Session { csrf_token, .. } = caller else {
            return Ok(());
        };
        let provided = headers
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or_default();
        if provided.is_empty() || !ct_eq(provided, csrf_token) {
            return Err(AuthFailure::CsrfInvalid);
        }
        if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
            if !self.origin_allowed(origin, headers) {
                return Err(AuthFailure::OriginMismatch);
            }
        }
        Ok(())
    }

    pub(crate) fn origin_allowed(&self, origin: &str, headers: &HeaderMap) -> bool {
        let origin_norm = origin.trim().trim_end_matches('/').to_ascii_lowercase();
        if origin_norm.is_empty() || origin_norm == "null" {
            return false;
        }
        for ext in &self.external_urls {
            if let Ok(parsed) = url::Url::parse(ext) {
                let candidate = parsed.origin().ascii_serialization().to_ascii_lowercase();
                if candidate == origin_norm {
                    return true;
                }
            }
        }
        if let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
            let host_lower = host.trim().to_ascii_lowercase();
            if origin_norm == format!("https://{host_lower}")
                || origin_norm == format!("http://{host_lower}")
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn build_session_cookie(&self, raw_token: &str) -> String {
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!(
            "{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{secure}",
            self.session_ttl_secs
        )
    }

    pub(crate) fn clear_session_cookie(&self) -> String {
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
    }

    pub(crate) fn build_binder_cookie(&self, binder: &str) -> String {
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!(
            "{OIDC_BINDER_COOKIE_NAME}={binder}; HttpOnly; SameSite=Lax; Path=/v1/admin/auth/oidc; Max-Age=600{secure}"
        )
    }

    pub(crate) fn clear_binder_cookie(&self) -> String {
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!(
            "{OIDC_BINDER_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/v1/admin/auth/oidc; Max-Age=0{secure}"
        )
    }

    pub(crate) fn find_oidc_provider(&self, id: &str) -> Option<Arc<OidcClient>> {
        self.oidc_providers
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(id))
            .cloned()
    }
}

pub fn is_unsafe_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// RBAC policy:
/// - `admin`: full access.
/// - `viewer`: safe methods (`GET`, `HEAD`, `OPTIONS`) on non-user-management endpoints,
///   plus `POST /v1/admin/dry-run` and `POST /v1/admin/auth/logout`.
pub fn rbac_allowed(role: AdminRole, method: &Method, path: &str) -> bool {
    if role == AdminRole::Admin {
        return true;
    }
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        if path.starts_with("/v1/admin/users") {
            return false;
        }
        return true;
    }
    *method == Method::POST
        && (path == "/v1/admin/dry-run"
            || path.starts_with("/v1/admin/dry-run/")
            || path == "/v1/admin/auth/logout")
}

/// Extract a named cookie value from the `Cookie` request header(s).
pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for header in headers.get_all(COOKIE) {
        let Ok(raw) = header.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let value = v.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}
