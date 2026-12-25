use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::{ProviderKind, RequestAttribution, Track};
use gateway_store::StoreError;
use serde::Serialize;

use crate::day::IctDay;
use crate::policy::{Caps, Charge};
use crate::report::{LedgerCursor, LedgerRow, UsageFilter, UsageQuery, UsageRollup};
use crate::runaway::Scope;
use crate::usage::{Modality, Usage};

/// Who a turn is for, and what serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    pub app_id: String,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: ProviderKind,
    /// The name of the provider account, never its credential.
    pub account_id: Option<String>,
    pub model: String,
    pub modality: Modality,
    pub track: Track,
}

impl Attribution {
    pub fn new(
        request: RequestAttribution,
        provider: ProviderKind,
        model: impl Into<String>,
        modality: Modality,
        track: Track,
    ) -> Self {
        Self {
            app_id: request.app_name,
            project: request.project,
            issue_id: request.issue,
            agent_id: request.agent,
            session_id: request.session,
            provider,
            account_id: None,
            model: model.into(),
            modality,
            track,
        }
    }

    pub fn scope(&self) -> Scope {
        Scope {
            app_id: self.app_id.clone(),
            session_id: self.session_id.clone(),
            agent_id: self.agent_id.clone(),
        }
    }

    pub(crate) fn track_name(&self) -> &'static str {
        match self.track {
            Track::DirectHttp => "direct_http",
            Track::OAuthOfficialSdkCli => "oauth_official_sdk_cli",
        }
    }
}

/// A turn that asks for room under the daily caps.
#[derive(Debug, Clone)]
pub struct NewTurn {
    pub attribution: Attribution,
    pub admitted_at: DateTime<Utc>,
    pub reserved: Charge,
}

/// The end of a turn.
#[derive(Debug, Clone)]
pub struct Receipt {
    pub settled_at: DateTime<Utc>,
    /// What served the turn in the end. A failover can change it after the admission.
    pub provider: ProviderKind,
    pub account_id: Option<String>,
    pub model: String,
    pub usage: Usage,
    /// `None` when the cost is not known.
    pub cost_usd_micros: Option<i64>,
    /// The use or the price is not known, so the turn paid its reservation, or its known cost when that is more.
    pub estimated: bool,
    /// What the turn adds to the settled totals of its day.
    pub charge: Charge,
    pub status_code: Option<u16>,
}

/// The use of one app on one ICT day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DailyUsage {
    pub settled: Charge,
    /// The reservations of turns that have not settled. They count toward the caps.
    pub reserved: Charge,
}

impl DailyUsage {
    pub fn total(&self) -> Charge {
        self.settled.plus(self.reserved)
    }
}

/// The usage ledger and the daily totals. Each change is one atomic step, also between replicas.
#[async_trait]
pub trait LedgerStore: Send + Sync {
    /// Adds the turn to the ledger and to its ICT day, and returns its id. Returns `None` when a cap has no room.
    async fn reserve(&self, turn: &NewTurn, caps: &Caps) -> Result<Option<i64>, StoreError>;

    /// Raises the reservation of a turn. Returns `false` when a cap has no room for it, or when the turn has settled.
    ///
    /// A reservation never becomes smaller, and it stays as it was when the answer is `false`.
    async fn raise(&self, id: i64, reserved: Charge, caps: &Caps) -> Result<bool, StoreError>;

    /// Replaces the reservation with the real use. Returns `false` when the turn has settled before.
    ///
    /// The use counts toward the ICT day of the admission. It can go over a cap, because the money is spent.
    async fn settle(&self, id: i64, receipt: &Receipt) -> Result<bool, StoreError>;

    async fn daily_usage(&self, app_id: &str, day: IctDay) -> Result<DailyUsage, StoreError>;

    /// The totals of each group, in the order of the bucket and the group.
    async fn rollup(&self, query: &UsageQuery) -> Result<Vec<UsageRollup>, StoreError>;

    /// Up to `limit` rows, newest first, that come after the cursor.
    async fn rows(
        &self,
        filter: &UsageFilter,
        after: Option<LedgerCursor>,
        limit: u32,
    ) -> Result<Vec<LedgerRow>, StoreError>;
}
