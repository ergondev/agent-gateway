//! Storage of encrypted logins, leases and runner sessions.

mod memory;
mod postgres;

use async_trait::async_trait;
use chrono::Duration;
use gateway_core::RequestAttribution;
use serde::Serialize;

use crate::crypto::SealedLogin;
use crate::engine::Engine;
use crate::error::ClassBError;
use crate::lease::{Lease, Revoker};
use crate::route_class::CooldownOrder;

pub use memory::InMemoryClassBStore;
pub use postgres::PostgresClassBStore;

/// Idempotent SQL for the Class B tables. Run it after the initial schema.
pub const CLASS_B_SCHEMA_SQL: &str = include_str!("../../../../migrations/0003_classb_leases.sql");

/// One stored login, still encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLogin {
    pub engine: Engine,
    pub account_id: String,
    pub sealed: SealedLogin,
}

/// Request for one lease. Without `account_id` the store picks the least recently leased login.
#[derive(Debug, Clone)]
pub struct IssueRequest {
    pub lease_id: String,
    pub engine: Engine,
    pub account_id: Option<String>,
    pub holder: String,
    pub ttl: Duration,
}

/// Request to extend one lease.
#[derive(Debug, Clone)]
pub struct RenewRequest {
    pub engine: Engine,
    pub lease_id: String,
    pub holder: String,
    pub ttl: Duration,
    /// The longest time from the issue of the lease to its last expiry.
    pub max_lifetime: Option<Duration>,
    /// Replaces the stored login. Custody has already checked its source and its account.
    pub updated: Option<SealedLogin>,
}

/// Outcome of ending a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedLease {
    pub lease: Lease,
    /// True when the login sent with this call replaced the stored one. A repeat of a call that
    /// already stored it returns false.
    pub login_stored: bool,
}

/// Token counts of one runner session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionUsage {
    /// All prompt tokens, with the cached ones.
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
}

impl SessionUsage {
    /// Combines two reports count by count, for example with [`u64::max`].
    pub(crate) fn combine(self, other: Self, count: fn(u64, u64) -> u64) -> Self {
        Self {
            input_tokens: count(self.input_tokens, other.input_tokens),
            output_tokens: count(self.output_tokens, other.output_tokens),
            reasoning_tokens: count(self.reasoning_tokens, other.reasoning_tokens),
            cache_read_tokens: count(self.cache_read_tokens, other.cache_read_tokens),
            cache_write_tokens: count(self.cache_write_tokens, other.cache_write_tokens),
        }
    }
}

/// A runner session at its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    pub session_id: String,
    pub lease_id: String,
    pub engine: Engine,
    pub account_id: String,
    pub model: String,
    pub attribution: RequestAttribution,
}

/// Final state of a runner session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    Completed,
    Failed(&'static str),
    Cancelled,
    /// A runaway breaker cancelled the turn.
    Runaway,
}

impl SessionEnd {
    pub fn state(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed(_) => "failed",
            Self::Cancelled | Self::Runaway => "cancelled",
        }
    }

    pub fn error_code(self) -> Option<&'static str> {
        match self {
            Self::Failed(code) => Some(code),
            Self::Runaway => Some("runaway"),
            Self::Completed | Self::Cancelled => None,
        }
    }
}

/// Durable state shared by every gateway replica. The store owns the clock.
#[async_trait]
pub trait ClassBStore: Send + Sync {
    /// Adds a login or replaces it, and ends any cooldown. A lease that still reserves the login
    /// blocks the change unless `end_active_lease` is set.
    async fn enrol(&self, login: StoredLogin, end_active_lease: bool) -> Result<(), ClassBError>;

    /// Leases a login that is free and not cooling down.
    ///
    /// The caller can drop this future at any time. A lease that it did not receive must not stay
    /// open.
    async fn issue_lease(&self, request: IssueRequest)
        -> Result<(Lease, SealedLogin), ClassBError>;

    async fn find_lease(
        &self,
        engine: Engine,
        lease_id: &str,
    ) -> Result<Option<Lease>, ClassBError>;

    /// Reads the login of one account, still encrypted.
    async fn find_login(
        &self,
        engine: Engine,
        account_id: &str,
    ) -> Result<Option<SealedLogin>, ClassBError>;

    /// Extends a live lease and saves the holder's updated login, if any.
    async fn renew_lease(&self, request: RenewRequest) -> Result<Lease, ClassBError>;

    /// Ends a lease and saves the holder's updated login when the rules allow it.
    async fn revoke_lease(
        &self,
        engine: Engine,
        lease_id: &str,
        revoker: &Revoker,
        updated: Option<SealedLogin>,
    ) -> Result<RevokedLease, ClassBError>;

    /// Keeps a login out of new leases for a while. It never shortens a longer cooldown.
    async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError>;

    /// Logins that another master key than `active_key_id` still wraps.
    async fn logins_on_other_keys(
        &self,
        active_key_id: &str,
    ) -> Result<Vec<StoredLogin>, ClassBError>;

    /// Swaps the wrapped data key if the row did not change since `old` was read.
    async fn replace_key_wrap(
        &self,
        old: &StoredLogin,
        new: &SealedLogin,
    ) -> Result<bool, ClassBError>;

    async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError>;

    async fn finish_session(
        &self,
        session_id: &str,
        end: SessionEnd,
        usage: SessionUsage,
    ) -> Result<(), ClassBError>;
}
