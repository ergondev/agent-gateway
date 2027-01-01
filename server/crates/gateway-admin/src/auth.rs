use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use axum::http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN, REFERER};
use axum::http::{HeaderMap, Method};
use chrono::Utc;
use gateway_core::{
    parse_bearer_token, verify_admin_token, AdminAuthResult, AdminToken, AuthConfig,
};
use gateway_store::{
    AdminAuthStore, AdminRole, AdminSessionRecord, AdminUserRecord, SYSTEM_ADMIN_TOKEN_USER_ID,
};
use ipnet::IpNet;

use crate::oidc::OidcClient;
use crate::password::{ct_eq, sha256_hex, PasswordService};
use crate::tailscale::{resolve_client_ip_from_headers, TailscaleAuth};

pub const SESSION_COOKIE_NAME: &str = "gateway_session";
pub const HOST_SESSION_COOKIE_NAME: &str = "__Host-gateway_session";
pub const OIDC_BINDER_COOKIE_NAME: &str = "gateway_oidc_binder";
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Compute a keyed fingerprint of the configured `GATEWAY_ADMIN_TOKEN` so token-backed UI
/// sessions are immediately invalidated if the token is rotated or disabled.
pub(crate) fn admin_token_session_method(token: &AdminToken) -> String {
    let fp = sha256_hex(&format!("admin-token-session-v1:{}", token.expose()));
    format!("token:{fp}")
}

/// Normalize stored session `auth_method` for API responses so token fingerprints are never exposed.
pub(crate) fn public_auth_method(auth_method: &str) -> &str {
    if auth_method.starts_with("token:") {
        "token"
    } else {
        auth_method
    }
}

/// Authenticated principal attached to a request by the REST guard middleware.
#[derive(Clone)]
pub enum Caller {
    /// Authenticated with `GATEWAY_ADMIN_TOKEN` bearer header (full admin, no CSRF required).
    BearerAdmin,
    /// Authenticated with a server-side session cookie.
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

impl fmt::Debug for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BearerAdmin => f.write_str("Caller::BearerAdmin"),
            Self::Session {
                user_id,
                username,
                display_name,
                role,
                auth_method,
                ..
            } => f
                .debug_struct("Caller::Session")
                .field("user_id", user_id)
                .field("username", username)
                .field("display_name", display_name)
                .field("role", role)
                .field("auth_method", &public_auth_method(auth_method))
                .field("csrf_token", &"[REDACTED]")
                .field("token_hash", &"[REDACTED]")
                .finish(),
        }
    }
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
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) forwarded_hops: u32,
    pub(crate) passwords: PasswordService,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthFailure {
    DuplicateHeader,
    /// No admin token or interactive auth method is configured, so every call fails closed.
    NotConfigured,
    Unauthorized,
    CsrfInvalid,
    OriginMismatch,
    Forbidden,
    StoreUnavailable,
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
            Self::StoreUnavailable => "authentication store is temporarily unavailable",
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
            trusted_proxies: Vec::new(),
            forwarded_hops: 0,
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
        self.trusted_proxies = config.parsed_trusted_proxies().unwrap_or_default();
        self.forwarded_hops = config.effective_forwarded_hops();
        self
    }

    /// Resolve a client IP bucket key for auth rate limiting, respecting `trusted_proxies` and
    /// `forwarded_hops` via the same strict right-to-left `X-Forwarded-For` parser used by
    /// Tailscale auth. If a trusted proxy omits or sends an invalid `X-Forwarded-For`, falls
    /// back to a dedicated proxy-malformed bucket so legitimate proxied clients are unaffected.
    pub(crate) fn resolve_throttle_ip(
        &self,
        peer_ip: Option<IpAddr>,
        headers: &HeaderMap,
    ) -> String {
        let Some(peer) = peer_ip else {
            return "unknown".to_string();
        };
        match resolve_client_ip_from_headers(
            peer,
            headers,
            &self.trusted_proxies,
            self.forwarded_hops,
            false,
        ) {
            Ok(client_ip) => client_ip.to_string(),
            Err(_) => format!("proxy-invalid-xff:{}", peer.to_canonical()),
        }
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

    pub(crate) fn session_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            HOST_SESSION_COOKIE_NAME
        } else {
            SESSION_COOKIE_NAME
        }
    }

    pub(crate) fn has_any_auth_method(&self) -> bool {
        self.token.is_some()
            || self.local_enabled
            || !self.oidc_providers.is_empty()
            || self.tailscale.is_some()
    }

    pub(crate) fn is_token_session_valid(
        &self,
        session: &AdminSessionRecord,
        user: &AdminUserRecord,
    ) -> bool {
        let is_token_session = user.id == SYSTEM_ADMIN_TOKEN_USER_ID
            || session.auth_method == "token"
            || session.auth_method.starts_with("token:");
        if !is_token_session {
            return true;
        }
        if !self.admin_token_ui_enabled {
            return false;
        }
        let Some(token) = &self.token else {
            return false;
        };
        let expected = admin_token_session_method(token);
        ct_eq(&session.auth_method, &expected)
    }

    /// Full REST authentication check: accepts `Authorization: Bearer <token>` OR a valid
    /// session cookie (with CSRF + Origin checks on unsafe methods and RBAC check).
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

        // 2. If no admin auth method is configured at all, fail closed with 503 NotConfigured.
        if !self.has_any_auth_method() {
            return Err(AuthFailure::NotConfigured);
        }

        // 3. Otherwise try the session cookie if an auth store is configured.
        if let Some(raw_token) = extract_cookie(headers, self.session_cookie_name()) {
            if let Some(store) = &self.store {
                let token_hash = sha256_hex(&raw_token);
                let active = store
                    .get_active_session_with_user(&token_hash, Utc::now())
                    .await
                    .map_err(|_| AuthFailure::StoreUnavailable)?;
                if let Some((session, user)) = active {
                    if !self.is_token_session_valid(&session, &user) {
                        return Err(AuthFailure::Unauthorized);
                    }
                    let caller = Caller::Session {
                        user_id: user.id,
                        username: user.username,
                        display_name: user.display_name,
                        role: user.role,
                        csrf_token: session.csrf_token,
                        auth_method: public_auth_method(&session.auth_method).to_string(),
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
        self.verify_origin(headers, false)
    }

    /// Verify `Sec-Fetch-Site` and `Origin` (or `Referer`) on state-changing auth/admin requests.
    /// When `external_urls` is configured, ONLY those origins are accepted (never falling back to `Host`).
    pub(crate) fn verify_origin(
        &self,
        headers: &HeaderMap,
        require_origin_when_external: bool,
    ) -> Result<(), AuthFailure> {
        let sec_fetch_site = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase());
        if matches!(sec_fetch_site.as_deref(), Some("cross-site")) {
            return Err(AuthFailure::OriginMismatch);
        }
        if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
            if !self.origin_allowed(origin, headers) {
                return Err(AuthFailure::OriginMismatch);
            }
            return Ok(());
        }
        if let Some(referer) = headers.get(REFERER).and_then(|v| v.to_str().ok()) {
            let parsed = url::Url::parse(referer).map_err(|_| AuthFailure::OriginMismatch)?;
            let ref_origin = parsed.origin().ascii_serialization();
            if !self.origin_allowed(&ref_origin, headers) {
                return Err(AuthFailure::OriginMismatch);
            }
            return Ok(());
        }
        if require_origin_when_external
            && !self.external_urls.is_empty()
            && !matches!(sec_fetch_site.as_deref(), Some("same-origin"))
        {
            return Err(AuthFailure::OriginMismatch);
        }
        Ok(())
    }

    pub(crate) fn origin_allowed(&self, origin: &str, headers: &HeaderMap) -> bool {
        let origin_norm = origin.trim().trim_end_matches('/').to_ascii_lowercase();
        if origin_norm.is_empty() || origin_norm == "null" {
            return false;
        }
        if !self.external_urls.is_empty() {
            return self.external_urls.iter().any(|ext| {
                url::Url::parse(ext)
                    .ok()
                    .map(|p| p.origin().ascii_serialization().to_ascii_lowercase())
                    .is_some_and(|candidate| candidate == origin_norm)
            });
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
        let name = self.session_cookie_name();
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!(
            "{name}={raw_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{secure}",
            self.session_ttl_secs
        )
    }

    pub(crate) fn clear_session_cookie(&self) -> String {
        let name = self.session_cookie_name();
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!("{name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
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

/// RBAC policy (explicit viewer allowlist):
/// - `admin`: full access.
/// - `viewer`: safe methods (`GET`, `HEAD`, `OPTIONS`) ONLY on operational read endpoints
///   (never `/v1/admin/users*` and never raw/individual transcripts — only aggregate `/v1/admin/transcripts/stats`),
///   plus `POST /v1/admin/dry-run` and `POST /v1/admin/auth/logout`.
pub fn rbac_allowed(role: AdminRole, method: &Method, path: &str) -> bool {
    if role == AdminRole::Admin {
        return true;
    }
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return path == "/v1/admin/openapi.json"
            || path == "/v1/admin/overview"
            || path == "/v1/admin/pools"
            || path.starts_with("/v1/admin/pools/")
            || path == "/v1/admin/accounts"
            || path.starts_with("/v1/admin/accounts/")
            || path == "/v1/admin/apps"
            || path.starts_with("/v1/admin/apps/")
            || path == "/v1/admin/usage/summary"
            || path == "/v1/admin/usage/ledger"
            || path == "/v1/admin/pricing"
            || path == "/v1/admin/runaway"
            || path == "/v1/admin/transcripts/stats"
            || path == "/v1/admin/efficiency/scores";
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
