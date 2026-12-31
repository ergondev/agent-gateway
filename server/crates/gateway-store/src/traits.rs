use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::{ModelPolicyMode, TokenHash};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// SQL schema migration bundled with the store crate.
pub const INITIAL_SCHEMA_SQL: &str = include_str!("../../../migrations/0001_initial_schema.sql");

/// Idempotent SQL migration adding `app_tokens.model_policy_mode`.
pub const MODEL_POLICY_MODE_SCHEMA_SQL: &str =
    include_str!("../../../migrations/0005_app_model_policy_mode.sql");

/// Idempotent SQL migration adding `app_tokens.default_project` and `require_explicit_project`.
pub const DEFAULT_PROJECT_SCHEMA_SQL: &str =
    include_str!("../../../migrations/0007_app_default_project.sql");

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("storage backend error: {0}")]
    Backend(String),

    #[error("storage backend unavailable: {0}")]
    Unavailable(String),

    #[error("storage conflict: {0}")]
    Conflict(String),

    #[error("invalid storage input: {0}")]
    InvalidInput(String),
}

/// Public app metadata returned by listing/admin APIs.
///
/// Intentionally contains NO plaintext tokens and NO token hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTokenMetadata {
    pub app_name: String,
    #[serde(default)]
    pub model_policy_mode: ModelPolicyMode,
    pub allowed_models: Vec<String>,
    pub daily_token_cap: Option<i64>,
    pub daily_usd_micros_cap: Option<i64>,
    #[serde(default)]
    pub default_project: Option<String>,
    #[serde(default)]
    pub require_explicit_project: bool,
    pub enabled: bool,
    pub has_previous_token: bool,
    pub previous_expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Internal auth lookup record containing token hashes for constant-time verification.
#[derive(Clone, PartialEq, Eq)]
pub struct AppTokenAuthRecord {
    pub app_name: String,
    pub current_token_hash: TokenHash,
    pub previous_token_hash: Option<TokenHash>,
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

impl fmt::Debug for AppTokenAuthRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppTokenAuthRecord")
            .field("app_name", &self.app_name)
            .field("current_token_hash", &self.current_token_hash)
            .field("previous_token_hash", &self.previous_token_hash)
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

impl AppTokenAuthRecord {
    pub fn to_metadata(&self) -> AppTokenMetadata {
        AppTokenMetadata {
            app_name: self.app_name.clone(),
            model_policy_mode: self.model_policy_mode,
            allowed_models: self.allowed_models.clone(),
            daily_token_cap: self.daily_token_cap,
            daily_usd_micros_cap: self.daily_usd_micros_cap,
            default_project: self.default_project.clone(),
            require_explicit_project: self.require_explicit_project,
            enabled: self.enabled,
            has_previous_token: self.previous_token_hash.is_some(),
            previous_expires_at: self.previous_expires_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Request parameters for creating or rotating an app token.
#[derive(Clone)]
pub struct UpsertAppTokenRequest {
    pub app_name: String,
    pub new_token_hash: TokenHash,
    pub overlap_secs: u64,
    /// When `true`, rotates an existing app's token. When `false`, existing apps receive a
    /// policy-only update and keep their current token (and any active overlap token) unchanged.
    /// Creating a new app always mints a token regardless of this flag.
    pub rotate: bool,
    /// When `true`, permits rotating an existing app even if a previous overlap token is still active.
    pub force: bool,
    pub model_policy_mode: Option<ModelPolicyMode>,
    pub allowed_models: Option<Vec<String>>,
    pub daily_token_cap: Option<Option<i64>>,
    pub daily_usd_micros_cap: Option<Option<i64>>,
    pub default_project: Option<Option<String>>,
    pub require_explicit_project: Option<bool>,
    pub enabled: Option<bool>,
    pub now: DateTime<Utc>,
}

impl fmt::Debug for UpsertAppTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpsertAppTokenRequest")
            .field("app_name", &self.app_name)
            .field("new_token_hash", &self.new_token_hash)
            .field("overlap_secs", &self.overlap_secs)
            .field("rotate", &self.rotate)
            .field("force", &self.force)
            .field("model_policy_mode", &self.model_policy_mode)
            .field("allowed_models", &self.allowed_models)
            .field("daily_token_cap", &self.daily_token_cap)
            .field("daily_usd_micros_cap", &self.daily_usd_micros_cap)
            .field("default_project", &self.default_project)
            .field("require_explicit_project", &self.require_explicit_project)
            .field("enabled", &self.enabled)
            .field("now", &self.now)
            .finish()
    }
}

/// Result of creating, updating, or rotating an app token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertAppTokenResult {
    pub created: bool,
    pub rotated: bool,
    pub metadata: AppTokenMetadata,
}

/// Pluggable store for per-app bearer token hashes and rotation metadata.
#[async_trait]
pub trait AppTokenStore: Send + Sync {
    /// Looks up the active token hashes and policy metadata for a specific app name.
    async fn get_app_auth(&self, app_name: &str) -> Result<Option<AppTokenAuthRecord>, StoreError>;

    /// Looks up an app record matching either `current_token_hash` or `previous_token_hash`.
    async fn lookup_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AppTokenAuthRecord>, StoreError>;

    /// Creates a new app token or rotates an existing app's token with an overlap window.
    async fn upsert_or_rotate_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError>;

    /// Creates a new app atomically. Returns [`StoreError::Conflict`] if the app already exists.
    async fn create_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError>;

    /// Updates or rotates an existing app atomically without creating it.
    ///
    /// Returns `Ok(None)` when the app does not exist.
    async fn update_or_rotate_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<Option<UpsertAppTokenResult>, StoreError>;

    /// Lists all registered apps (metadata only; never returns hashes or plaintext tokens).
    async fn list_apps(&self) -> Result<Vec<AppTokenMetadata>, StoreError>;

    /// Revokes and deletes an app by name. Returns `true` if the app existed.
    async fn revoke_app(&self, app_name: &str) -> Result<bool, StoreError>;
}

/// A single usage ledger event emitted by the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEvent {
    pub app_name: String,
    pub project_id: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub model: String,
    pub track: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub voice_usd_micros: i64,
    pub status_code: i32,
    pub latency_ms: i64,
    pub timestamp: DateTime<Utc>,
}

/// Filter criteria for querying usage ledger rollups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageQueryFilter {
    pub app_name: Option<String>,
    pub project_id: Option<String>,
    pub issue_id: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

/// Aggregated rollup row grouped by `(app_name, project_id, issue_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSummaryRollup {
    pub app_name: String,
    pub project_id: Option<String>,
    pub issue_id: Option<String>,
    pub request_count: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub voice_usd_micros: i64,
}

/// Pluggable store for recording and summarizing usage attribution events.
#[async_trait]
pub trait UsageLedgerStore: Send + Sync {
    /// Persists a single usage event.
    async fn record_usage(&self, event: UsageEvent) -> Result<(), StoreError>;

    /// Returns usage rollups grouped by `(app_name, project_id, issue_id)`.
    async fn query_usage_summary(
        &self,
        filter: UsageQueryFilter,
    ) -> Result<Vec<UsageSummaryRollup>, StoreError>;
}
