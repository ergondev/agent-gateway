//! Lease records and the pure rules that decide every lease change.
//!
//! Both stores load rows under a lock, call these functions and write the result back, so the
//! in-memory tests cover the same rules that Postgres runs.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

use crate::engine::Engine;
use crate::error::ClassBError;

/// State of a lease row. An `Active` row past its expiry counts as expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LeaseState {
    Active,
    Revoked,
    Expired,
}

impl LeaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        [Self::Active, Self::Revoked, Self::Expired]
            .into_iter()
            .find(|state| state.as_str() == raw)
    }
}

/// Who ended a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EndedBy {
    Holder,
    Operator,
    /// The lease ran out and the login moved on without it.
    Expiry,
}

impl EndedBy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Holder => "holder",
            Self::Operator => "operator",
            Self::Expiry => "expiry",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        [Self::Holder, Self::Operator, Self::Expiry]
            .into_iter()
            .find(|by| by.as_str() == raw)
    }
}

/// One lease. It never holds the login itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lease {
    pub lease_id: String,
    pub engine: Engine,
    pub account_id: String,
    pub holder: String,
    pub state: LeaseState,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub ended_by: Option<EndedBy>,
}

impl Lease {
    pub fn is_live(&self, now: DateTime<Utc>) -> bool {
        self.state == LeaseState::Active && self.expires_at > now
    }

    fn end(&mut self, state: LeaseState, by: EndedBy, now: DateTime<Utc>) {
        self.state = state;
        self.ended_by = Some(by);
        self.ended_at = Some(now);
    }
}

/// Which lease, if any, a stored login currently belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseSlot {
    pub lease_id: Option<String>,
    pub leased_until: Option<DateTime<Utc>>,
}

impl LeaseSlot {
    pub fn is_free(&self, now: DateTime<Utc>) -> bool {
        self.lease_id.is_none() || self.leased_until.is_none_or(|until| until <= now)
    }

    fn belongs_to(&self, lease: &Lease) -> bool {
        self.lease_id.as_deref() == Some(lease.lease_id.as_str())
    }
}

/// The caller that wants to end a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revoker {
    Holder(String),
    Operator,
}

/// Opens a lease on a free login. The previous lease row, if any, must be ended by the caller.
pub fn issue(
    lease_id: String,
    engine: Engine,
    account_id: String,
    holder: String,
    ttl: Duration,
    now: DateTime<Utc>,
) -> Result<(Lease, LeaseSlot), ClassBError> {
    let expires_at = expiry(now, ttl)?;
    let slot = LeaseSlot {
        lease_id: Some(lease_id.clone()),
        leased_until: Some(expires_at),
    };
    let lease = Lease {
        lease_id,
        engine,
        account_id,
        holder,
        state: LeaseState::Active,
        issued_at: now,
        expires_at,
        ended_at: None,
        ended_by: None,
    };
    Ok((lease, slot))
}

/// Extends a live lease. An expired lease never comes back, because its login may have moved on.
///
/// With `max_lifetime`, no renewal moves the expiry past that time after the issue. The caller sees the
/// shorter expiry, and the lease then ends for good.
pub fn renew(
    lease: &mut Lease,
    slot: &mut LeaseSlot,
    holder: &str,
    ttl: Duration,
    max_lifetime: Option<Duration>,
    now: DateTime<Utc>,
) -> Result<(), ClassBError> {
    if lease.holder != holder {
        return Err(ClassBError::LeaseNotFound);
    }
    if lease.state == LeaseState::Revoked {
        return Err(ClassBError::LeaseRevoked);
    }
    if !lease.is_live(now) || !slot.belongs_to(lease) {
        return Err(ClassBError::LeaseExpired);
    }
    // A late, shorter renewal must not cut a longer one that already succeeded.
    let mut expires_at = expiry(now, ttl)?;
    if let Some(end) = max_lifetime.and_then(|limit| lease.issued_at.checked_add_signed(limit)) {
        expires_at = expires_at.min(end);
    }
    lease.expires_at = lease.expires_at.max(expires_at);
    slot.leased_until = Some(lease.expires_at);
    Ok(())
}

/// Ends a lease and says whether the holder's updated login may replace the stored one.
///
/// A holder may hand its login back after expiry while no other lease took the login. The CLI may
/// have rotated the refresh token, and losing that token would lock the account out.
///
/// An operator revoke refuses any later login. It also keeps the stored login reserved until the old
/// expiry, because the former holder may still run its CLI. A new enrolment frees it at once.
pub fn revoke(
    lease: &mut Lease,
    slot: &mut LeaseSlot,
    revoker: &Revoker,
    now: DateTime<Utc>,
) -> Result<bool, ClassBError> {
    if let Revoker::Holder(holder) = revoker {
        if lease.holder != *holder {
            return Err(ClassBError::LeaseNotFound);
        }
    }
    if lease.state != LeaseState::Active || !slot.belongs_to(lease) {
        return Ok(false);
    }
    let by = match revoker {
        Revoker::Holder(_) => EndedBy::Holder,
        Revoker::Operator => EndedBy::Operator,
    };
    lease.end(LeaseState::Revoked, by, now);
    if by == EndedBy::Holder {
        *slot = LeaseSlot::default();
    }
    Ok(by == EndedBy::Holder)
}

/// Closes a lease whose login moves to another lease or to a new enrolment.
pub fn supersede(lease: &mut Lease, now: DateTime<Utc>) {
    if lease.state == LeaseState::Active {
        lease.end(LeaseState::Expired, EndedBy::Expiry, now);
    }
}

fn expiry(now: DateTime<Utc>, ttl: Duration) -> Result<DateTime<Utc>, ClassBError> {
    if ttl <= Duration::zero() {
        return Err(ClassBError::InvalidRequest(
            "ttl_secs must be positive".to_string(),
        ));
    }
    now.checked_add_signed(ttl)
        .ok_or_else(|| ClassBError::InvalidRequest("ttl_secs is too large".to_string()))
}
