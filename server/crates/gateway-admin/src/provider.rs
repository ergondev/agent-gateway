//! Backend traits of the Admin API.
//!
//! [`AdminDataProvider`] gathers one backend for each concern. `gateway-server` picks the backends
//! once, at startup, and the REST and gRPC layers never know which ones they talk to.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, ModelPolicyMode, ProviderKind, Track};
use gateway_metering::{
    EfficiencyOutcomeRecord, EfficiencyQuery, EfficiencyScoresResponse, NewEfficiencyOutcome,
    PriceCatalogStatus, PriceEntry,
};
use gateway_store::AppTokenStore;
use gateway_transcripts::{
    ExternalTranscriptIngest, IngestOutcome, RawPayloadDirection, TranscriptExportItem,
    TranscriptFilter, TranscriptPage, TranscriptRecord, TranscriptStorageStats,
};
use serde::Serialize;
use utoipa::ToSchema;

use crate::error::AdminError;
use crate::events::PoolEventBus;
use crate::model::{
    schema, AccountRecord, BreakerRecord, LedgerCursor, LedgerPage, PoolRecord, Replica,
    ReplicaScope, Secret, UsageDimension, UsageFilter, UsageGroup,
};

/// Everything the Admin API reads and changes.
///
/// A `None` backend is not an error. Its endpoints answer `501 not_supported`, and its section of
/// the overview is null.
pub trait AdminDataProvider: Send + Sync + 'static {
    fn apps(&self) -> &dyn AppTokenStore;

    fn pools(&self) -> Option<&dyn PoolDirectory>;

    fn usage(&self) -> Option<&dyn UsageReader>;

    fn runaway(&self) -> Option<&dyn RunawayControl>;

    fn pricing(&self) -> Option<&dyn PricingControl> {
        None
    }

    fn transcripts(&self) -> Option<&dyn TranscriptControl> {
        None
    }

    fn efficiency(&self) -> Option<&dyn EfficiencyControl> {
        None
    }

    fn replicas(&self) -> &dyn ReplicaSource;

    fn events(&self) -> &PoolEventBus;

    /// Whether an app with this mode and pattern list may use the model.
    ///
    /// In `allowlist` mode, an empty list denies every model. In `denylist` mode, an empty list
    /// allows every model.
    fn model_allowed(
        &self,
        model_policy_mode: ModelPolicyMode,
        allowed_models: &[String],
        model: &str,
    ) -> bool {
        model_policy_mode.allows_model(allowed_models, model)
    }

    /// Whether the gateway policy allows routing to this provider (L2).
    fn provider_allowed(&self, _provider: ProviderKind) -> bool {
        true
    }
}

/// A new account that passed the credential guard.
#[derive(Debug, Clone)]
pub struct NewAccount {
    pub id: String,
    pub provider: String,
    pub track: Track,
    pub credential_kind: CredentialKind,
    pub pool_name: String,
    pub priority: i32,
    pub enabled: bool,
    /// Plaintext. Encrypt it before you store it.
    pub credential: Option<Secret>,
}

/// Changes to an account. An unset field stays as it is.
#[derive(Debug, Clone, Default)]
pub struct AccountChange {
    pub pool_name: Option<String>,
    pub priority: Option<i32>,
    pub enabled: Option<bool>,
    /// Plaintext that passed the credential guard. Encrypt it before you store it.
    pub credential: Option<Secret>,
}

#[derive(Debug, Clone)]
pub struct NewPool {
    pub name: String,
    pub provider: String,
    pub strategy: String,
    pub reserve_threshold_pct: Option<i32>,
    pub enabled: bool,
}

/// Changes to a pool. An unset field stays as it is.
#[derive(Debug, Clone, Default)]
pub struct PoolChange {
    pub strategy: Option<String>,
    /// `Some(None)` clears the threshold.
    pub reserve_threshold_pct: Option<Option<i32>>,
    pub enabled: Option<bool>,
}

/// Provider accounts and the pools that hold them. `gateway-pools` implements this.
///
/// Each change returns [`AdminError::NotFound`] when its target does not exist, and
/// [`AdminError::Conflict`] when the current state forbids it.
#[async_trait]
pub trait PoolDirectory: Send + Sync {
    async fn list_pools(&self) -> Result<Vec<PoolRecord>, AdminError>;

    async fn create_pool(&self, pool: NewPool) -> Result<(), AdminError>;

    async fn update_pool(&self, name: &str, change: PoolChange) -> Result<(), AdminError>;

    /// Refuses with a conflict while the pool still holds accounts.
    async fn delete_pool(&self, name: &str) -> Result<(), AdminError>;

    async fn list_accounts(&self) -> Result<Vec<AccountRecord>, AdminError>;

    /// Refuses a pool that does not exist or that belongs to another provider.
    async fn create_account(&self, account: NewAccount) -> Result<(), AdminError>;

    async fn update_account(&self, id: &str, change: AccountChange) -> Result<(), AdminError>;

    async fn delete_account(&self, id: &str) -> Result<(), AdminError>;

    /// Ends the cooldown of an account now. Returns `false` when there was none.
    async fn clear_cooldown(&self, id: &str) -> Result<bool, AdminError>;

    /// Runs the live selection logic without its effects: no cooldown, affinity, rotation, or
    /// counter may change.
    async fn plan_route(&self, query: &RouteQuery) -> Result<RoutePlan, AdminError>;
}

/// One request for [`PoolDirectory::plan_route`]. Names a provider, a pool, or both.
#[derive(Debug, Clone)]
pub struct RouteQuery {
    pub app_name: Option<String>,
    pub provider: Option<String>,
    pub pool_name: Option<String>,
    pub track: Option<Track>,
    pub model: String,
    pub session_id: Option<String>,
    pub now: DateTime<Utc>,
}

/// Why the selection passes over an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    PoolDisabled,
    AccountDisabled,
    CoolingDown,
    QuotaReserved,
    MissingCredentials,
    TrackMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RouteCandidate {
    pub account_id: String,
    pub pool_name: String,
    pub provider: String,
    #[schema(value_type = schema::Track)]
    pub track: Track,
    pub priority: i32,
    pub eligible: bool,
    pub selected: bool,
    pub skip_reasons: Vec<SkipReason>,
    pub cooldown_until: Option<DateTime<Utc>>,
}

/// Every account the selection looks at, in the order it tries them.
#[derive(Debug, Clone, Default)]
pub struct RoutePlan {
    pub candidates: Vec<RouteCandidate>,
    /// Why the selected account wins. Empty when none is selected.
    pub reason: String,
}

/// Read access to the usage ledger. `gateway-metering` implements this.
#[async_trait]
pub trait UsageReader: Send + Sync {
    /// Totals of the matching rows, one group for each value of `dimension`.
    ///
    /// Without a dimension the result is one group, or none when no row matches. A `day` key is
    /// the ICT date as `YYYY-MM-DD`. The order does not matter.
    async fn totals(
        &self,
        filter: &UsageFilter,
        dimension: Option<UsageDimension>,
    ) -> Result<Vec<UsageGroup>, AdminError>;

    /// Up to `limit` matching rows, newest first, that come after `after` in that order.
    async fn ledger(
        &self,
        filter: &UsageFilter,
        limit: usize,
        after: Option<LedgerCursor>,
    ) -> Result<LedgerPage, AdminError>;

    /// Daily tokens and USD micros counted toward an app's ICT daily caps, including both settled
    /// usage and active in-flight reservations. Returns `None` when the reader does not track
    /// live reservations separately from settled totals.
    async fn daily_cap_usage(
        &self,
        _app_name: &str,
        _now: DateTime<Utc>,
    ) -> Result<Option<(i64, i64)>, AdminError> {
        Ok(None)
    }
}

/// Runaway circuit breakers. `gateway-metering` implements this.
#[async_trait]
pub trait RunawayControl: Send + Sync {
    async fn list_breakers(&self) -> Result<Vec<BreakerRecord>, AdminError>;

    /// The tripped breaker that would stop a request of this app and session now, if any.
    ///
    /// Only the guard knows which requests a scope key covers, so the dry run asks it.
    async fn blocking_breaker(
        &self,
        app_name: &str,
        session_id: Option<&str>,
    ) -> Result<Option<BreakerRecord>, AdminError>;

    /// Manually trips a breaker for `duration_secs` seconds.
    async fn trip_breaker(
        &self,
        scope_key: &str,
        duration_secs: u64,
        reason: Option<&str>,
    ) -> Result<BreakerRecord, AdminError>;

    /// Clears one breaker and its counters. Returns `false` when the scope is not known.
    async fn reset_breaker(&self, scope_key: &str) -> Result<bool, AdminError>;
}

/// Live pricing catalog and on-demand upstream sync. `gateway-metering` backs this.
#[async_trait]
pub trait PricingControl: Send + Sync {
    /// Returns the active catalog status metadata and effective price entries atomically.
    fn snapshot(&self) -> (PriceCatalogStatus, Vec<PriceEntry>);

    /// Triggers an on-demand upstream catalog refresh, returning the updated status on success.
    /// Implementations must retain the last-good catalog on error.
    async fn refresh_now(&self) -> Result<PriceCatalogStatus, AdminError>;
}

/// Forever transcript storage inspection, export, and dual-track ingestion.
///
/// Intentionally exposes no delete/prune operations: transcripts are retained forever.
#[async_trait]
pub trait TranscriptControl: Send + Sync {
    async fn list(&self, filter: &TranscriptFilter) -> Result<TranscriptPage, AdminError>;

    async fn get(&self, id: &str) -> Result<Option<TranscriptRecord>, AdminError>;

    async fn get_raw_payload(
        &self,
        id: &str,
        direction: RawPayloadDirection,
    ) -> Result<Option<(Option<String>, String, Vec<u8>)>, AdminError>;

    async fn stats(&self) -> Result<TranscriptStorageStats, AdminError>;

    async fn ingest(&self, ingest: ExternalTranscriptIngest) -> Result<IngestOutcome, AdminError>;

    async fn export(
        &self,
        filter: &TranscriptFilter,
        include_raw: bool,
    ) -> Result<Vec<TranscriptExportItem>, AdminError>;

    /// Exports a single transcript record by ID for streaming NDJSON export (H6).
    async fn export_one(
        &self,
        id: &str,
        include_raw: bool,
    ) -> Result<Option<TranscriptExportItem>, AdminError>;
}

/// Weighted efficiency outcomes and score rollups. `gateway-metering` backs this.
#[async_trait]
pub trait EfficiencyControl: Send + Sync {
    /// Configured default lookback window in days for efficiency score queries.
    fn default_window_days(&self) -> u32 {
        gateway_core::DEFAULT_EFFICIENCY_WINDOW_DAYS
    }

    async fn record_outcome(
        &self,
        outcome: &NewEfficiencyOutcome,
    ) -> Result<EfficiencyOutcomeRecord, AdminError>;

    async fn scores(&self, query: &EfficiencyQuery)
        -> Result<EfficiencyScoresResponse, AdminError>;
}

/// The gateway replicas and their drain state.
#[async_trait]
pub trait ReplicaSource: Send + Sync {
    /// Whether this replica has begun to drain. Watch streams end when it has.
    fn is_draining(&self) -> bool;

    async fn list_replicas(&self) -> Result<(ReplicaScope, Vec<Replica>), AdminError>;
}
