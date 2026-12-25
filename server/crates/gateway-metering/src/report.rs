use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::day::IctDay;
use crate::usage::Usage;

/// An attribution field of the ledger. A report can filter and group by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    AppId,
    Project,
    IssueId,
    AgentId,
    SessionId,
    Provider,
    AccountId,
    Model,
    Modality,
    Track,
}

impl Dimension {
    /// The column of `usage_ledger_v2`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppId => "app_id",
            Self::Project => "project",
            Self::IssueId => "issue_id",
            Self::AgentId => "agent_id",
            Self::SessionId => "session_id",
            Self::Provider => "provider",
            Self::AccountId => "account_id",
            Self::Model => "model",
            Self::Modality => "modality",
            Self::Track => "track",
        }
    }

    pub fn value(self, row: &LedgerRow) -> Option<&str> {
        match self {
            Self::AppId => Some(&row.app_id),
            Self::Project => row.project.as_deref(),
            Self::IssueId => row.issue_id.as_deref(),
            Self::AgentId => row.agent_id.as_deref(),
            Self::SessionId => row.session_id.as_deref(),
            Self::Provider => Some(&row.provider),
            Self::AccountId => row.account_id.as_deref(),
            Self::Model => Some(&row.model),
            Self::Modality => Some(&row.modality),
            Self::Track => Some(&row.track),
        }
    }
}

/// A time bucket. Both kinds follow Indochina Time, so the days match the daily caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeBucket {
    Hour,
    Day,
}

impl TimeBucket {
    pub(crate) fn start(self, at: DateTime<Utc>) -> DateTime<Utc> {
        match self {
            // The offset of ICT is a whole number of hours, so its hours start with the UTC hours.
            Self::Hour => {
                let secs = at.timestamp();
                DateTime::from_timestamp(secs - secs.rem_euclid(3600), 0).unwrap_or(at)
            }
            Self::Day => IctDay::of(at).start(),
        }
    }
}

/// Selects ledger rows by their admission time and their attribution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UsageFilter {
    /// Inclusive.
    pub since: Option<DateTime<Utc>>,
    /// Exclusive, so that two adjacent reports never count a turn twice.
    pub until: Option<DateTime<Utc>>,
    /// The value that each named field must have.
    pub matches: BTreeMap<Dimension, String>,
}

impl UsageFilter {
    pub(crate) fn accepts(&self, row: &LedgerRow) -> bool {
        self.since.is_none_or(|since| row.admitted_at >= since)
            && self.until.is_none_or(|until| row.admitted_at < until)
            && self
                .matches
                .iter()
                .all(|(field, value)| field.value(row) == Some(value))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UsageQuery {
    pub filter: UsageFilter,
    /// Without a field and a bucket, the result is one total.
    pub group_by: BTreeSet<Dimension>,
    pub bucket: Option<TimeBucket>,
}

/// The totals of one group. A group without turns does not appear.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageRollup {
    pub bucket_start: Option<DateTime<Utc>>,
    /// The value of each field in `group_by`. It is null for turns that do not have the field.
    pub group: BTreeMap<Dimension, Option<String>>,
    pub turns: i64,
    /// Turns that have not settled. Their use is not in the totals.
    pub open_turns: i64,
    /// Settled turns of which a part of the cost is not known, so `cost_usd_micros` can be too low.
    pub unpriced_turns: i64,
    /// Settled turns that paid an estimate, because their use or a price is not known.
    pub estimated_turns: i64,
    pub usage: Usage,
    pub cost_usd_micros: i64,
    /// The tokens that counted toward a daily cap.
    pub charged_tokens: i64,
}

impl UsageRollup {
    pub(crate) fn add(&mut self, row: &LedgerRow) {
        self.turns += 1;
        if row.settled_at.is_none() {
            self.open_turns += 1;
            return;
        }
        self.unpriced_turns += i64::from(row.unpriced);
        self.estimated_turns += i64::from(row.estimated);
        self.usage = self.usage.plus(row.usage);
        self.cost_usd_micros = self
            .cost_usd_micros
            .saturating_add(row.cost_usd_micros.unwrap_or(0));
        self.charged_tokens = self.charged_tokens.saturating_add(row.charged_tokens);
    }

    pub(crate) fn sort_key(&self) -> (Option<DateTime<Utc>>, &BTreeMap<Dimension, Option<String>>) {
        (self.bucket_start, &self.group)
    }
}

/// One turn in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerRow {
    pub id: i64,
    pub admitted_at: DateTime<Utc>,
    /// The day whose caps the turn counts toward, also when it ends on the next day.
    pub ict_day: IctDay,
    /// Null while the turn runs. It stays null when the replica stops before the turn settles.
    pub settled_at: Option<DateTime<Utc>>,
    pub app_id: String,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub account_id: Option<String>,
    pub model: String,
    pub modality: String,
    pub track: String,
    pub usage: Usage,
    /// The part of the cost that is known. Null when the turn has not settled, or when nothing is known.
    pub cost_usd_micros: Option<i64>,
    /// The tokens that counted toward the daily cap: the reservation when the use is not known.
    pub charged_tokens: i64,
    /// A part of the cost is not known, so `cost_usd_micros` can be too low.
    pub unpriced: bool,
    /// The turn paid its reservation, or its known use when that is more, because its use or a price is not known.
    pub estimated: bool,
    pub reserved_usd_micros: i64,
    pub reserved_tokens: i64,
    pub status_code: Option<i32>,
}

/// A position in the ledger, newest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LedgerCursor {
    pub admitted_at: DateTime<Utc>,
    pub id: i64,
}

impl From<&LedgerRow> for LedgerCursor {
    fn from(row: &LedgerRow) -> Self {
        Self {
            admitted_at: row.admitted_at,
            id: row.id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_follow_ict() {
        let at = "2026-12-24T18:59:59.5Z".parse().unwrap();
        let start = |bucket: TimeBucket| bucket.start(at).to_rfc3339();
        assert_eq!(start(TimeBucket::Hour), "2026-12-24T18:00:00+00:00");
        // 18:59 UTC is 01:59 ICT on 25 December.
        assert_eq!(start(TimeBucket::Day), "2026-12-24T17:00:00+00:00");
    }

    #[test]
    fn a_query_has_a_plain_json_form() {
        let query: UsageQuery = serde_json::from_str(
            r#"{
                "filter": {"since": "2026-12-24T17:00:00Z", "matches": {"app_id": "billing"}},
                "group_by": ["issue_id", "model"],
                "bucket": "day"
            }"#,
        )
        .unwrap();
        assert_eq!(query.filter.matches[&Dimension::AppId], "billing");
        assert_eq!(query.bucket, Some(TimeBucket::Day));
        for field in &query.group_by {
            let json = serde_json::to_value(field).unwrap();
            assert_eq!(json, field.as_str());
        }
        assert!(serde_json::from_str::<UsageQuery>(r#"{"group_by": ["token"]}"#).is_err());
        assert!(serde_json::from_str::<UsageQuery>(r#"{"groupby": []}"#).is_err());
    }
}
