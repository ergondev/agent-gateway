use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tokio_postgres::Row;

use crate::traits::StoreError;

/// Idempotent SQL migration creating admin authentication tables.
pub const ADMIN_AUTH_SCHEMA_SQL: &str = include_str!("../../../migrations/0008_admin_auth.sql");

/// Role assigned to an admin console user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    Admin,
    Viewer,
}

impl AdminRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Viewer => "viewer",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(Self::Admin),
            "viewer" => Ok(Self::Viewer),
            other => Err(StoreError::InvalidInput(format!(
                "invalid admin role \"{other}\" (expected admin or viewer)"
            ))),
        }
    }
}

/// External identity provider method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMethod {
    Oidc,
    Tailscale,
}

impl IdentityMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Tailscale => "tailscale",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "oidc" => Ok(Self::Oidc),
            "tailscale" => Ok(Self::Tailscale),
            other => Err(StoreError::InvalidInput(format!(
                "invalid identity method \"{other}\" (expected oidc or tailscale)"
            ))),
        }
    }
}

/// Stored admin user record. `password_hash` is redacted in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct AdminUserRecord {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: AdminRole,
    pub disabled: bool,
    #[serde(skip_serializing)]
    pub password_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for AdminUserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminUserRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Stored external identity linked to an admin user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdentityRecord {
    pub id: String,
    pub user_id: String,
    pub method: IdentityMethod,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Stored server-side session record. `token_hash` and `csrf_token` are redacted in `Debug`.
#[derive(Clone)]
pub struct AdminSessionRecord {
    pub token_hash: String,
    pub user_id: String,
    pub csrf_token: String,
    pub auth_method: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

impl fmt::Debug for AdminSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminSessionRecord")
            .field("token_hash", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("csrf_token", &"[REDACTED]")
            .field("auth_method", &self.auth_method)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("last_seen_at", &self.last_seen_at)
            .finish()
    }
}

/// Pending OIDC authorization code exchange state. Secrets are redacted in `Debug`.
#[derive(Clone)]
pub struct AdminOidcPendingRecord {
    pub state_hash: String,
    pub provider_id: String,
    pub binder_hash: String,
    pub pkce_verifier: String,
    pub nonce: String,
    pub next_path: String,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for AdminOidcPendingRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminOidcPendingRecord")
            .field("state_hash", &"[REDACTED]")
            .field("provider_id", &self.provider_id)
            .field("binder_hash", &"[REDACTED]")
            .field("pkce_verifier", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("next_path", &self.next_path)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Precondition checked atomically inside [`AdminAuthStore::create_session_if`] so an in-flight
/// login cannot mint a session after a concurrent password reset, disablement, or identity unlink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionPrecondition {
    /// No extra precondition (used for system admin-token sessions).
    None,
    /// User must still exist, be enabled, and have this exact `password_hash`.
    LocalPasswordHash(String),
    /// User must still exist, be enabled, and still have this external identity linked.
    LinkedIdentity {
        method: IdentityMethod,
        issuer: String,
        subject: String,
    },
}

/// Fields updated when modifying an existing admin user.
#[derive(Clone, Default)]
pub struct UpdateAdminUserRequest {
    pub display_name: Option<String>,
    pub role: Option<AdminRole>,
    pub disabled: Option<bool>,
    /// `Some(Some(hash))` sets a new hash, `Some(None)` clears the password, `None` keeps it.
    pub password_hash: Option<Option<String>>,
}

impl fmt::Debug for UpdateAdminUserRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateAdminUserRequest")
            .field("display_name", &self.display_name)
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .field(
                "password_hash",
                &self
                    .password_hash
                    .as_ref()
                    .map(|inner| inner.as_ref().map(|_| "[REDACTED]")),
            )
            .finish()
    }
}

/// Error returned by [`AdminAuthStore`] operations.
#[derive(Debug, Clone, thiserror::Error)]
pub enum AdminAuthStoreError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("cannot remove, demote, or disable the last active admin user")]
    LastAdmin,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("storage error: {0}")]
    Backend(String),
}

impl From<StoreError> for AdminAuthStoreError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::InvalidInput(m) => Self::InvalidInput(m),
            StoreError::Conflict(m) => Self::Conflict(m),
            StoreError::Unavailable(m) | StoreError::Backend(m) => Self::Backend(m),
        }
    }
}

/// Storage trait for multi-user admin authentication, sessions, identities, and OIDC pending state.
#[async_trait]
pub trait AdminAuthStore: Send + Sync {
    // Users
    async fn list_users(&self) -> Result<Vec<AdminUserRecord>, AdminAuthStoreError>;
    async fn get_user_by_id(
        &self,
        id: &str,
    ) -> Result<Option<AdminUserRecord>, AdminAuthStoreError>;
    async fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AdminUserRecord>, AdminAuthStoreError>;
    async fn create_user(
        &self,
        user: AdminUserRecord,
    ) -> Result<AdminUserRecord, AdminAuthStoreError>;
    /// Atomically creates a user and links an initial external identity in one transaction.
    async fn create_user_with_identity(
        &self,
        user: AdminUserRecord,
        identity: AdminIdentityRecord,
    ) -> Result<(AdminUserRecord, AdminIdentityRecord), AdminAuthStoreError>;
    /// Atomically updates a user while preventing demoting or disabling the last active admin.
    async fn update_user(
        &self,
        id: &str,
        patch: UpdateAdminUserRequest,
        now: DateTime<Utc>,
    ) -> Result<AdminUserRecord, AdminAuthStoreError>;
    /// Atomically deletes a user while preventing deleting the last active admin.
    async fn delete_user(&self, id: &str) -> Result<(), AdminAuthStoreError>;

    // Identities
    async fn list_identities_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<AdminIdentityRecord>, AdminAuthStoreError>;
    async fn find_identity(
        &self,
        method: IdentityMethod,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<AdminIdentityRecord>, AdminAuthStoreError>;
    async fn link_identity(
        &self,
        identity: AdminIdentityRecord,
    ) -> Result<AdminIdentityRecord, AdminAuthStoreError>;
    async fn unlink_identity(
        &self,
        user_id: &str,
        identity_id: &str,
    ) -> Result<(), AdminAuthStoreError>;

    // Sessions
    async fn create_session(&self, session: AdminSessionRecord) -> Result<(), AdminAuthStoreError> {
        self.create_session_if(session, SessionPrecondition::None)
            .await
    }
    /// Atomically verifies `precondition` under the store lock / SQL transaction and inserts the
    /// session. Returns [`AdminAuthStoreError::Conflict`] if the precondition no longer holds.
    async fn create_session_if(
        &self,
        session: AdminSessionRecord,
        precondition: SessionPrecondition,
    ) -> Result<(), AdminAuthStoreError>;
    async fn get_active_session_with_user(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(AdminSessionRecord, AdminUserRecord)>, AdminAuthStoreError>;
    async fn delete_session(&self, token_hash: &str) -> Result<(), AdminAuthStoreError>;
    async fn delete_sessions_for_user(&self, user_id: &str) -> Result<(), AdminAuthStoreError>;
    async fn prune_expired_sessions(&self, now: DateTime<Utc>) -> Result<u64, AdminAuthStoreError>;

    // OIDC pending
    async fn put_oidc_pending(
        &self,
        pending: AdminOidcPendingRecord,
        now: DateTime<Utc>,
    ) -> Result<(), AdminAuthStoreError>;
    /// Atomically removes and returns the pending state for `state_hash` if present and unexpired.
    async fn consume_oidc_pending(
        &self,
        state_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AdminOidcPendingRecord>, AdminAuthStoreError>;
}

// ---------------------------------------------------------------- InMemory

#[derive(Default)]
struct MemoryState {
    users: HashMap<String, AdminUserRecord>,
    identities: HashMap<String, AdminIdentityRecord>,
    sessions: HashMap<String, AdminSessionRecord>,
    oidc_pending: HashMap<String, AdminOidcPendingRecord>,
}

/// Thread-safe in-memory implementation of [`AdminAuthStore`] for tests and ephemeral runs.
#[derive(Clone, Default)]
pub struct InMemoryAdminAuthStore {
    inner: Arc<RwLock<MemoryState>>,
}

impl InMemoryAdminAuthStore {
    pub fn new() -> Self {
        Self::default()
    }
}

pub const SYSTEM_ADMIN_TOKEN_USER_ID: &str = "system:admin-token";

fn active_admin_count(users: &HashMap<String, AdminUserRecord>) -> usize {
    users
        .values()
        .filter(|u| u.role == AdminRole::Admin && !u.disabled && u.id != SYSTEM_ADMIN_TOKEN_USER_ID)
        .count()
}

#[async_trait]
impl AdminAuthStore for InMemoryAdminAuthStore {
    async fn list_users(&self) -> Result<Vec<AdminUserRecord>, AdminAuthStoreError> {
        let state = self.inner.read().await;
        let mut users: Vec<_> = state.users.values().cloned().collect();
        users.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(users)
    }

    async fn get_user_by_id(
        &self,
        id: &str,
    ) -> Result<Option<AdminUserRecord>, AdminAuthStoreError> {
        Ok(self.inner.read().await.users.get(id).cloned())
    }

    async fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AdminUserRecord>, AdminAuthStoreError> {
        let target = username.trim().to_ascii_lowercase();
        Ok(self
            .inner
            .read()
            .await
            .users
            .values()
            .find(|u| u.username.to_ascii_lowercase() == target)
            .cloned())
    }

    async fn create_user(
        &self,
        user: AdminUserRecord,
    ) -> Result<AdminUserRecord, AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        let uname_lower = user.username.to_ascii_lowercase();
        if state.users.contains_key(&user.id)
            || state
                .users
                .values()
                .any(|u| u.username.to_ascii_lowercase() == uname_lower)
        {
            return Err(AdminAuthStoreError::Conflict(format!(
                "user \"{}\" already exists",
                user.username
            )));
        }
        state.users.insert(user.id.clone(), user.clone());
        Ok(user)
    }

    async fn create_user_with_identity(
        &self,
        user: AdminUserRecord,
        identity: AdminIdentityRecord,
    ) -> Result<(AdminUserRecord, AdminIdentityRecord), AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        let uname_lower = user.username.to_ascii_lowercase();
        if state.users.contains_key(&user.id)
            || state
                .users
                .values()
                .any(|u| u.username.to_ascii_lowercase() == uname_lower)
        {
            return Err(AdminAuthStoreError::Conflict(format!(
                "user \"{}\" already exists",
                user.username
            )));
        }
        let duplicate = state.identities.values().any(|i| {
            i.method == identity.method
                && i.issuer == identity.issuer
                && i.subject == identity.subject
        });
        if duplicate {
            return Err(AdminAuthStoreError::Conflict(
                "identity is already linked to a user".to_string(),
            ));
        }
        state.users.insert(user.id.clone(), user.clone());
        state
            .identities
            .insert(identity.id.clone(), identity.clone());
        Ok((user, identity))
    }

    async fn update_user(
        &self,
        id: &str,
        patch: UpdateAdminUserRequest,
        now: DateTime<Utc>,
    ) -> Result<AdminUserRecord, AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        let current = state
            .users
            .get(id)
            .cloned()
            .ok_or_else(|| AdminAuthStoreError::NotFound(format!("user \"{id}\" not found")))?;

        let next_role = patch.role.unwrap_or(current.role);
        let next_disabled = patch.disabled.unwrap_or(current.disabled);
        let password_changed = patch.password_hash.is_some();
        let role_changed = next_role != current.role;
        let was_active_admin = current.id != SYSTEM_ADMIN_TOKEN_USER_ID
            && current.role == AdminRole::Admin
            && !current.disabled;
        let stays_active_admin = next_role == AdminRole::Admin && !next_disabled;
        if was_active_admin && !stays_active_admin && active_admin_count(&state.users) <= 1 {
            return Err(AdminAuthStoreError::LastAdmin);
        }

        let user = state.users.get_mut(id).expect("checked above");
        if let Some(name) = patch.display_name {
            user.display_name = name;
        }
        user.role = next_role;
        user.disabled = next_disabled;
        if let Some(pw) = patch.password_hash {
            user.password_hash = pw;
        }
        user.updated_at = now;
        let updated = user.clone();
        if next_disabled || password_changed || role_changed {
            state.sessions.retain(|_, s| s.user_id != id);
        }
        Ok(updated)
    }

    async fn delete_user(&self, id: &str) -> Result<(), AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        let current = state
            .users
            .get(id)
            .ok_or_else(|| AdminAuthStoreError::NotFound(format!("user \"{id}\" not found")))?;
        if current.id != SYSTEM_ADMIN_TOKEN_USER_ID
            && current.role == AdminRole::Admin
            && !current.disabled
            && active_admin_count(&state.users) <= 1
        {
            return Err(AdminAuthStoreError::LastAdmin);
        }
        state.users.remove(id);
        state.identities.retain(|_, ident| ident.user_id != id);
        state.sessions.retain(|_, s| s.user_id != id);
        Ok(())
    }

    async fn list_identities_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<AdminIdentityRecord>, AdminAuthStoreError> {
        let state = self.inner.read().await;
        let mut out: Vec<_> = state
            .identities
            .values()
            .filter(|i| i.user_id == user_id)
            .cloned()
            .collect();
        out.sort_by_key(|a| a.created_at);
        Ok(out)
    }

    async fn find_identity(
        &self,
        method: IdentityMethod,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<AdminIdentityRecord>, AdminAuthStoreError> {
        let state = self.inner.read().await;
        Ok(state
            .identities
            .values()
            .find(|i| i.method == method && i.issuer == issuer && i.subject == subject)
            .cloned())
    }

    async fn link_identity(
        &self,
        identity: AdminIdentityRecord,
    ) -> Result<AdminIdentityRecord, AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        if !state.users.contains_key(&identity.user_id) {
            return Err(AdminAuthStoreError::NotFound(format!(
                "user \"{}\" not found",
                identity.user_id
            )));
        }
        let duplicate = state.identities.values().any(|i| {
            i.method == identity.method
                && i.issuer == identity.issuer
                && i.subject == identity.subject
        });
        if duplicate {
            return Err(AdminAuthStoreError::Conflict(
                "identity is already linked to a user".to_string(),
            ));
        }
        state
            .identities
            .insert(identity.id.clone(), identity.clone());
        Ok(identity)
    }

    async fn unlink_identity(
        &self,
        user_id: &str,
        identity_id: &str,
    ) -> Result<(), AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        match state.identities.get(identity_id) {
            Some(ident) if ident.user_id == user_id => {
                state.identities.remove(identity_id);
                state.sessions.retain(|_, s| s.user_id != user_id);
                Ok(())
            }
            _ => Err(AdminAuthStoreError::NotFound(format!(
                "identity \"{identity_id}\" not found for user \"{user_id}\""
            ))),
        }
    }

    async fn create_session_if(
        &self,
        session: AdminSessionRecord,
        precondition: SessionPrecondition,
    ) -> Result<(), AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        match precondition {
            SessionPrecondition::None => {}
            SessionPrecondition::LocalPasswordHash(expected_hash) => {
                let Some(user) = state.users.get(&session.user_id) else {
                    return Err(AdminAuthStoreError::Conflict(
                        "user account no longer exists".to_string(),
                    ));
                };
                if user.disabled || user.password_hash.as_deref() != Some(expected_hash.as_str()) {
                    return Err(AdminAuthStoreError::Conflict(
                        "user credentials changed or account disabled".to_string(),
                    ));
                }
            }
            SessionPrecondition::LinkedIdentity {
                method,
                issuer,
                subject,
            } => {
                let Some(user) = state.users.get(&session.user_id) else {
                    return Err(AdminAuthStoreError::Conflict(
                        "user account no longer exists".to_string(),
                    ));
                };
                let linked = state.identities.values().any(|i| {
                    i.user_id == session.user_id
                        && i.method == method
                        && i.issuer == issuer
                        && i.subject == subject
                });
                if user.disabled || !linked {
                    return Err(AdminAuthStoreError::Conflict(
                        "user identity unlinked or account disabled".to_string(),
                    ));
                }
            }
        }
        state.sessions.insert(session.token_hash.clone(), session);
        Ok(())
    }

    async fn get_active_session_with_user(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(AdminSessionRecord, AdminUserRecord)>, AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        let Some(session) = state.sessions.get_mut(token_hash) else {
            return Ok(None);
        };
        if session.expires_at <= now {
            state.sessions.remove(token_hash);
            return Ok(None);
        }
        let user_id = session.user_id.clone();
        session.last_seen_at = now;
        let session_cloned = session.clone();
        let Some(user) = state.users.get(&user_id).cloned() else {
            state.sessions.remove(token_hash);
            return Ok(None);
        };
        if user.disabled {
            state.sessions.remove(token_hash);
            return Ok(None);
        }
        Ok(Some((session_cloned, user)))
    }

    async fn delete_session(&self, token_hash: &str) -> Result<(), AdminAuthStoreError> {
        self.inner.write().await.sessions.remove(token_hash);
        Ok(())
    }

    async fn delete_sessions_for_user(&self, user_id: &str) -> Result<(), AdminAuthStoreError> {
        self.inner
            .write()
            .await
            .sessions
            .retain(|_, s| s.user_id != user_id);
        Ok(())
    }

    async fn prune_expired_sessions(&self, now: DateTime<Utc>) -> Result<u64, AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        let before = state.sessions.len();
        state.sessions.retain(|_, s| s.expires_at > now);
        Ok((before - state.sessions.len()) as u64)
    }

    async fn put_oidc_pending(
        &self,
        pending: AdminOidcPendingRecord,
        now: DateTime<Utc>,
    ) -> Result<(), AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        state.oidc_pending.retain(|_, p| p.expires_at > now);
        state
            .oidc_pending
            .insert(pending.state_hash.clone(), pending);
        Ok(())
    }

    async fn consume_oidc_pending(
        &self,
        state_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AdminOidcPendingRecord>, AdminAuthStoreError> {
        let mut state = self.inner.write().await;
        state.oidc_pending.retain(|_, p| p.expires_at > now);
        Ok(state
            .oidc_pending
            .remove(state_hash)
            .filter(|p| p.expires_at > now))
    }
}

// ---------------------------------------------------------------- Postgres

/// PostgreSQL-backed implementation of [`AdminAuthStore`].
#[derive(Clone)]
pub struct PostgresAdminAuthStore {
    pool: Pool,
}

impl PostgresAdminAuthStore {
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool }
    }

    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        client
            .batch_execute(ADMIN_AUTH_SCHEMA_SQL)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    fn map_pg_err(err: tokio_postgres::Error) -> AdminAuthStoreError {
        if let Some(db) = err.as_db_error() {
            if db.code().code() == "23505" {
                return AdminAuthStoreError::Conflict(db.message().to_string());
            }
            if db.code().code() == "23503" {
                return AdminAuthStoreError::NotFound(db.message().to_string());
            }
        }
        AdminAuthStoreError::Backend(err.to_string())
    }

    fn user_from_row(row: &Row) -> Result<AdminUserRecord, AdminAuthStoreError> {
        let role_raw: String = row.get("role");
        Ok(AdminUserRecord {
            id: row.get("id"),
            username: row.get("username"),
            display_name: row.get("display_name"),
            role: AdminRole::parse(&role_raw)?,
            disabled: row.get("disabled"),
            password_hash: row.get("password_hash"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
    }

    fn identity_from_row(row: &Row) -> Result<AdminIdentityRecord, AdminAuthStoreError> {
        let method_raw: String = row.get("method");
        Ok(AdminIdentityRecord {
            id: row.get("id"),
            user_id: row.get("user_id"),
            method: IdentityMethod::parse(&method_raw)?,
            issuer: row.get("issuer"),
            subject: row.get("subject"),
            email: row.get("email"),
            created_at: row.get("created_at"),
        })
    }
}

#[async_trait]
impl AdminAuthStore for PostgresAdminAuthStore {
    async fn list_users(&self) -> Result<Vec<AdminUserRecord>, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT id, username, display_name, role, disabled, password_hash, created_at, updated_at
                 FROM admin_users
                 ORDER BY username ASC",
                &[],
            )
            .await
            .map_err(Self::map_pg_err)?;
        rows.iter().map(Self::user_from_row).collect()
    }

    async fn get_user_by_id(
        &self,
        id: &str,
    ) -> Result<Option<AdminUserRecord>, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT id, username, display_name, role, disabled, password_hash, created_at, updated_at
                 FROM admin_users WHERE id = $1",
                &[&id],
            )
            .await
            .map_err(Self::map_pg_err)?;
        row.as_ref().map(Self::user_from_row).transpose()
    }

    async fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<AdminUserRecord>, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT id, username, display_name, role, disabled, password_hash, created_at, updated_at
                 FROM admin_users WHERE LOWER(username) = LOWER($1)",
                &[&username],
            )
            .await
            .map_err(Self::map_pg_err)?;
        row.as_ref().map(Self::user_from_row).transpose()
    }

    async fn create_user(
        &self,
        user: AdminUserRecord,
    ) -> Result<AdminUserRecord, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let row = client
            .query_one(
                "INSERT INTO admin_users (id, username, display_name, role, disabled, password_hash, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 RETURNING id, username, display_name, role, disabled, password_hash, created_at, updated_at",
                &[
                    &user.id,
                    &user.username,
                    &user.display_name,
                    &user.role.as_str(),
                    &user.disabled,
                    &user.password_hash,
                    &user.created_at,
                    &user.updated_at,
                ],
            )
            .await
            .map_err(Self::map_pg_err)?;
        Self::user_from_row(&row)
    }

    async fn create_user_with_identity(
        &self,
        user: AdminUserRecord,
        identity: AdminIdentityRecord,
    ) -> Result<(AdminUserRecord, AdminIdentityRecord), AdminAuthStoreError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(Self::map_pg_err)?;
        let user_row = tx
            .query_one(
                "INSERT INTO admin_users (id, username, display_name, role, disabled, password_hash, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 RETURNING id, username, display_name, role, disabled, password_hash, created_at, updated_at",
                &[
                    &user.id,
                    &user.username,
                    &user.display_name,
                    &user.role.as_str(),
                    &user.disabled,
                    &user.password_hash,
                    &user.created_at,
                    &user.updated_at,
                ],
            )
            .await
            .map_err(Self::map_pg_err)?;
        let ident_row = tx
            .query_one(
                "INSERT INTO admin_identities (id, user_id, method, issuer, subject, email, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 RETURNING id, user_id, method, issuer, subject, email, created_at",
                &[
                    &identity.id,
                    &identity.user_id,
                    &identity.method.as_str(),
                    &identity.issuer,
                    &identity.subject,
                    &identity.email,
                    &identity.created_at,
                ],
            )
            .await
            .map_err(Self::map_pg_err)?;
        tx.commit().await.map_err(Self::map_pg_err)?;
        Ok((
            Self::user_from_row(&user_row)?,
            Self::identity_from_row(&ident_row)?,
        ))
    }

    async fn update_user(
        &self,
        id: &str,
        patch: UpdateAdminUserRequest,
        now: DateTime<Utc>,
    ) -> Result<AdminUserRecord, AdminAuthStoreError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(Self::map_pg_err)?;
        // Serialize admin-count checks across concurrent transactions.
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext('admin_users_last_admin_lock'))",
            &[],
        )
        .await
        .map_err(Self::map_pg_err)?;

        let row = tx
            .query_opt(
                "SELECT id, username, display_name, role, disabled, password_hash, created_at, updated_at
                 FROM admin_users WHERE id = $1 FOR UPDATE",
                &[&id],
            )
            .await
            .map_err(Self::map_pg_err)?
            .ok_or_else(|| AdminAuthStoreError::NotFound(format!("user \"{id}\" not found")))?;
        let current = Self::user_from_row(&row)?;

        let next_role = patch.role.unwrap_or(current.role);
        let next_disabled = patch.disabled.unwrap_or(current.disabled);
        let next_display_name = patch.display_name.unwrap_or(current.display_name);
        let password_changed = patch.password_hash.is_some();
        let role_changed = next_role != current.role;
        let next_password_hash = patch.password_hash.unwrap_or(current.password_hash);

        let was_active_admin = current.id != SYSTEM_ADMIN_TOKEN_USER_ID
            && current.role == AdminRole::Admin
            && !current.disabled;
        let stays_active_admin = next_role == AdminRole::Admin && !next_disabled;
        if was_active_admin && !stays_active_admin {
            let count: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM admin_users WHERE role = 'admin' AND NOT disabled AND id <> 'system:admin-token'",
                    &[],
                )
                .await
                .map_err(Self::map_pg_err)?
                .get(0);
            if count <= 1 {
                return Err(AdminAuthStoreError::LastAdmin);
            }
        }

        let updated_row = tx
            .query_one(
                "UPDATE admin_users
                 SET display_name = $2, role = $3, disabled = $4, password_hash = $5, updated_at = $6
                 WHERE id = $1
                 RETURNING id, username, display_name, role, disabled, password_hash, created_at, updated_at",
                &[
                    &id,
                    &next_display_name,
                    &next_role.as_str(),
                    &next_disabled,
                    &next_password_hash,
                    &now,
                ],
            )
            .await
            .map_err(Self::map_pg_err)?;

        if next_disabled || password_changed || role_changed {
            tx.execute("DELETE FROM admin_sessions WHERE user_id = $1", &[&id])
                .await
                .map_err(Self::map_pg_err)?;
        }

        tx.commit().await.map_err(Self::map_pg_err)?;
        Self::user_from_row(&updated_row)
    }

    async fn delete_user(&self, id: &str) -> Result<(), AdminAuthStoreError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(Self::map_pg_err)?;
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext('admin_users_last_admin_lock'))",
            &[],
        )
        .await
        .map_err(Self::map_pg_err)?;

        let row = tx
            .query_opt(
                "SELECT role, disabled FROM admin_users WHERE id = $1 FOR UPDATE",
                &[&id],
            )
            .await
            .map_err(Self::map_pg_err)?
            .ok_or_else(|| AdminAuthStoreError::NotFound(format!("user \"{id}\" not found")))?;
        let role_raw: String = row.get("role");
        let disabled: bool = row.get("disabled");
        if id != SYSTEM_ADMIN_TOKEN_USER_ID
            && AdminRole::parse(&role_raw)? == AdminRole::Admin
            && !disabled
        {
            let count: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM admin_users WHERE role = 'admin' AND NOT disabled AND id <> 'system:admin-token'",
                    &[],
                )
                .await
                .map_err(Self::map_pg_err)?
                .get(0);
            if count <= 1 {
                return Err(AdminAuthStoreError::LastAdmin);
            }
        }

        tx.execute("DELETE FROM admin_users WHERE id = $1", &[&id])
            .await
            .map_err(Self::map_pg_err)?;
        tx.commit().await.map_err(Self::map_pg_err)?;
        Ok(())
    }

    async fn list_identities_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<AdminIdentityRecord>, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT id, user_id, method, issuer, subject, email, created_at
                 FROM admin_identities
                 WHERE user_id = $1
                 ORDER BY created_at ASC",
                &[&user_id],
            )
            .await
            .map_err(Self::map_pg_err)?;
        rows.iter().map(Self::identity_from_row).collect()
    }

    async fn find_identity(
        &self,
        method: IdentityMethod,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<AdminIdentityRecord>, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT id, user_id, method, issuer, subject, email, created_at
                 FROM admin_identities
                 WHERE method = $1 AND issuer = $2 AND subject = $3",
                &[&method.as_str(), &issuer, &subject],
            )
            .await
            .map_err(Self::map_pg_err)?;
        row.as_ref().map(Self::identity_from_row).transpose()
    }

    async fn link_identity(
        &self,
        identity: AdminIdentityRecord,
    ) -> Result<AdminIdentityRecord, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let row = client
            .query_one(
                "INSERT INTO admin_identities (id, user_id, method, issuer, subject, email, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 RETURNING id, user_id, method, issuer, subject, email, created_at",
                &[
                    &identity.id,
                    &identity.user_id,
                    &identity.method.as_str(),
                    &identity.issuer,
                    &identity.subject,
                    &identity.email,
                    &identity.created_at,
                ],
            )
            .await
            .map_err(Self::map_pg_err)?;
        Self::identity_from_row(&row)
    }

    async fn unlink_identity(
        &self,
        user_id: &str,
        identity_id: &str,
    ) -> Result<(), AdminAuthStoreError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(Self::map_pg_err)?;
        let affected = tx
            .execute(
                "DELETE FROM admin_identities WHERE id = $1 AND user_id = $2",
                &[&identity_id, &user_id],
            )
            .await
            .map_err(Self::map_pg_err)?;
        if affected == 0 {
            return Err(AdminAuthStoreError::NotFound(format!(
                "identity \"{identity_id}\" not found for user \"{user_id}\""
            )));
        }
        tx.execute("DELETE FROM admin_sessions WHERE user_id = $1", &[&user_id])
            .await
            .map_err(Self::map_pg_err)?;
        tx.commit().await.map_err(Self::map_pg_err)?;
        Ok(())
    }

    async fn create_session_if(
        &self,
        session: AdminSessionRecord,
        precondition: SessionPrecondition,
    ) -> Result<(), AdminAuthStoreError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(Self::map_pg_err)?;
        match precondition {
            SessionPrecondition::None => {}
            SessionPrecondition::LocalPasswordHash(expected_hash) => {
                let row = tx
                    .query_opt(
                        "SELECT disabled, password_hash FROM admin_users WHERE id = $1 FOR SHARE",
                        &[&session.user_id],
                    )
                    .await
                    .map_err(Self::map_pg_err)?;
                let Some(row) = row else {
                    return Err(AdminAuthStoreError::Conflict(
                        "user account no longer exists".to_string(),
                    ));
                };
                let disabled: bool = row.get("disabled");
                let password_hash: Option<String> = row.get("password_hash");
                if disabled || password_hash.as_deref() != Some(expected_hash.as_str()) {
                    return Err(AdminAuthStoreError::Conflict(
                        "user credentials changed or account disabled".to_string(),
                    ));
                }
            }
            SessionPrecondition::LinkedIdentity {
                method,
                issuer,
                subject,
            } => {
                let row = tx
                    .query_opt(
                        "SELECT disabled FROM admin_users WHERE id = $1 FOR SHARE",
                        &[&session.user_id],
                    )
                    .await
                    .map_err(Self::map_pg_err)?;
                let Some(row) = row else {
                    return Err(AdminAuthStoreError::Conflict(
                        "user account no longer exists".to_string(),
                    ));
                };
                let disabled: bool = row.get("disabled");
                if disabled {
                    return Err(AdminAuthStoreError::Conflict(
                        "user account disabled".to_string(),
                    ));
                }
                let method_str = method.as_str();
                let linked = tx
                    .query_opt(
                        "SELECT 1 FROM admin_identities
                         WHERE user_id = $1 AND method = $2 AND issuer = $3 AND subject = $4
                         FOR SHARE",
                        &[&session.user_id, &method_str, &issuer, &subject],
                    )
                    .await
                    .map_err(Self::map_pg_err)?;
                if linked.is_none() {
                    return Err(AdminAuthStoreError::Conflict(
                        "user identity unlinked".to_string(),
                    ));
                }
            }
        }
        tx.execute(
            "INSERT INTO admin_sessions (token_hash, user_id, csrf_token, auth_method, created_at, expires_at, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &session.token_hash,
                &session.user_id,
                &session.csrf_token,
                &session.auth_method,
                &session.created_at,
                &session.expires_at,
                &session.last_seen_at,
            ],
        )
        .await
        .map_err(Self::map_pg_err)?;
        tx.commit().await.map_err(Self::map_pg_err)?;
        Ok(())
    }

    async fn get_active_session_with_user(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(AdminSessionRecord, AdminUserRecord)>, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "WITH touched AS (
                    UPDATE admin_sessions
                    SET last_seen_at = $2
                    WHERE token_hash = $1 AND expires_at > $2
                    RETURNING token_hash, user_id, csrf_token, auth_method, created_at, expires_at, last_seen_at
                 )
                 SELECT
                    t.token_hash, t.user_id, t.csrf_token, t.auth_method, t.created_at AS s_created_at,
                    t.expires_at, t.last_seen_at,
                    u.id, u.username, u.display_name, u.role, u.disabled, u.password_hash,
                    u.created_at AS u_created_at, u.updated_at
                 FROM touched t
                 JOIN admin_users u ON u.id = t.user_id
                 WHERE NOT u.disabled",
                &[&token_hash, &now],
            )
            .await
            .map_err(Self::map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let role_raw: String = row.get("role");
        let session = AdminSessionRecord {
            token_hash: row.get("token_hash"),
            user_id: row.get("user_id"),
            csrf_token: row.get("csrf_token"),
            auth_method: row.get("auth_method"),
            created_at: row.get("s_created_at"),
            expires_at: row.get("expires_at"),
            last_seen_at: row.get("last_seen_at"),
        };
        let user = AdminUserRecord {
            id: row.get("id"),
            username: row.get("username"),
            display_name: row.get("display_name"),
            role: AdminRole::parse(&role_raw)?,
            disabled: row.get("disabled"),
            password_hash: row.get("password_hash"),
            created_at: row.get("u_created_at"),
            updated_at: row.get("updated_at"),
        };
        Ok(Some((session, user)))
    }

    async fn delete_session(&self, token_hash: &str) -> Result<(), AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        client
            .execute(
                "DELETE FROM admin_sessions WHERE token_hash = $1",
                &[&token_hash],
            )
            .await
            .map_err(Self::map_pg_err)?;
        Ok(())
    }

    async fn delete_sessions_for_user(&self, user_id: &str) -> Result<(), AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        client
            .execute("DELETE FROM admin_sessions WHERE user_id = $1", &[&user_id])
            .await
            .map_err(Self::map_pg_err)?;
        Ok(())
    }

    async fn prune_expired_sessions(&self, now: DateTime<Utc>) -> Result<u64, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let count = client
            .execute("DELETE FROM admin_sessions WHERE expires_at <= $1", &[&now])
            .await
            .map_err(Self::map_pg_err)?;
        Ok(count)
    }

    async fn put_oidc_pending(
        &self,
        pending: AdminOidcPendingRecord,
        now: DateTime<Utc>,
    ) -> Result<(), AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let _ = client
            .execute(
                "DELETE FROM admin_oidc_pending WHERE expires_at <= $1",
                &[&now],
            )
            .await;
        client
            .execute(
                "INSERT INTO admin_oidc_pending (state_hash, provider_id, binder_hash, pkce_verifier, nonce, next_path, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &pending.state_hash,
                    &pending.provider_id,
                    &pending.binder_hash,
                    &pending.pkce_verifier,
                    &pending.nonce,
                    &pending.next_path,
                    &pending.expires_at,
                ],
            )
            .await
            .map_err(Self::map_pg_err)?;
        Ok(())
    }

    async fn consume_oidc_pending(
        &self,
        state_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<AdminOidcPendingRecord>, AdminAuthStoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| AdminAuthStoreError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "DELETE FROM admin_oidc_pending
                 WHERE state_hash = $1 AND expires_at > $2
                 RETURNING state_hash, provider_id, binder_hash, pkce_verifier, nonce, next_path, expires_at",
                &[&state_hash, &now],
            )
            .await
            .map_err(Self::map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(AdminOidcPendingRecord {
            state_hash: row.get("state_hash"),
            provider_id: row.get("provider_id"),
            binder_hash: row.get("binder_hash"),
            pkce_verifier: row.get("pkce_verifier"),
            nonce: row.get("nonce"),
            next_path: row.get("next_path"),
            expires_at: row.get("expires_at"),
        }))
    }
}
