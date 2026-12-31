//! Data types of the Admin API. Their JSON form is the REST contract.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Days, FixedOffset, NaiveDate, NaiveTime, TimeZone, Utc};
use gateway_core::{redact_secrets, CredentialKind, ModelPolicyMode, Track};
use gateway_store::AppTokenMetadata;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::AdminError;

/// Quota use, in percent, at which an account counts as used up when its pool sets no threshold.
const FULL_QUOTA_PCT: i32 = 100;

/// OpenAPI names for the enums of `gateway-core`, which does not depend on `utoipa`.
pub(crate) mod schema {
    use utoipa::ToSchema;

    /// How traffic reaches the provider. OAuth accounts only work through official SDKs and CLIs.
    #[derive(ToSchema)]
    #[schema(as = Track, rename_all = "snake_case")]
    #[allow(dead_code)]
    pub enum Track {
        DirectHttp,
        #[schema(rename = "oauth_official_sdk_cli")]
        OAuthOfficialSdkCli,
    }

    #[derive(ToSchema)]
    #[schema(as = CredentialKind, rename_all = "snake_case")]
    #[allow(dead_code)]
    pub enum CredentialKind {
        ApiKey,
        Local,
        AiCloudSso,
        #[schema(rename = "oauth")]
        OAuth,
        None,
    }

    /// How an app's model pattern list is interpreted.
    #[derive(ToSchema)]
    #[schema(as = ModelPolicyMode, rename_all = "snake_case")]
    #[allow(dead_code)]
    pub enum ModelPolicyMode {
        Allowlist,
        Denylist,
    }
}

/// A secret from a request body. `Debug` never shows it and nothing serializes it.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The plaintext. Encrypt it before you store it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(\"[REDACTED]\")")
    }
}

// ---------------------------------------------------------------- Accounts

/// Who holds the credential, and what it may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthClass {
    /// The gateway holds a paid API key.
    ClassA,
    /// The gateway holds a vendor login and leases it to official SDKs and CLIs.
    ClassB,
    /// An AI-scoped cloud login, such as Bedrock or Vertex AI.
    CloudSso,
    /// A local or self-hosted endpoint.
    Local,
}

impl AuthClass {
    fn of(track: Track, kind: CredentialKind) -> Self {
        match (track, kind) {
            (Track::OAuthOfficialSdkCli, _) | (_, CredentialKind::OAuth) => Self::ClassB,
            (_, CredentialKind::ApiKey) => Self::ClassA,
            (_, CredentialKind::AiCloudSso) => Self::CloudSso,
            (_, CredentialKind::Local | CredentialKind::None) => Self::Local,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Available,
    CoolingDown,
    /// Quota use has reached the reserve threshold of the pool.
    Reserved,
    MissingCredentials,
    Disabled,
}

/// Use of one provider quota window, such as a 5-hour or a weekly limit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct QuotaWindow {
    #[schema(example = "5h")]
    pub name: String,
    /// Quota used, in percent.
    pub used_pct: f64,
    pub resets_at: Option<DateTime<Utc>>,
}

/// Facts that a pool backend stores about one provider account. Holds no credentials.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AccountRecord {
    pub id: String,
    #[schema(example = "anthropic")]
    pub provider: String,
    #[schema(value_type = schema::Track)]
    pub track: Track,
    #[schema(value_type = schema::CredentialKind)]
    pub credential_kind: CredentialKind,
    pub pool_name: String,
    /// Lower numbers are tried first.
    pub priority: i32,
    pub enabled: bool,
    pub has_credentials: bool,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub cooldown_reason: Option<String>,
    pub quota_windows: Vec<QuotaWindow>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One provider account with its live status. Never includes credentials.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct Account {
    #[serde(flatten)]
    pub record: AccountRecord,
    pub auth_class: AuthClass,
    pub status: AccountStatus,
    /// When an account that is out of use returns, if that is known.
    #[serde(skip)]
    pub(crate) back_at: Option<DateTime<Utc>>,
}

impl Account {
    pub(crate) fn new(
        mut record: AccountRecord,
        reserve_threshold_pct: Option<i32>,
        now: DateTime<Utc>,
    ) -> Self {
        if record.cooldown_until.is_none_or(|until| until <= now) {
            record.cooldown_until = None;
            record.cooldown_reason = None;
        }
        // Provider error text can quote the request, so it can hold a credential.
        record.cooldown_reason = record.cooldown_reason.map(|r| redact_secrets(&r, &[]));

        let threshold = f64::from(reserve_threshold_pct.unwrap_or(FULL_QUOTA_PCT));
        let used_up: Vec<Option<DateTime<Utc>>> = record
            .quota_windows
            .iter()
            .filter(|w| w.used_pct >= threshold && w.resets_at.is_none_or(|at| at > now))
            .map(|w| w.resets_at)
            .collect();
        // Cloud logins can come from the workload identity, and local endpoints may need none.
        let needs_credentials = matches!(
            record.credential_kind,
            CredentialKind::ApiKey | CredentialKind::OAuth
        );

        let status = if !record.enabled {
            AccountStatus::Disabled
        } else if needs_credentials && !record.has_credentials {
            AccountStatus::MissingCredentials
        } else if record.cooldown_until.is_some() {
            AccountStatus::CoolingDown
        } else if !used_up.is_empty() {
            AccountStatus::Reserved
        } else {
            AccountStatus::Available
        };
        let back_at = match status {
            // Every block must end first. One unknown end makes the result unknown.
            AccountStatus::CoolingDown | AccountStatus::Reserved => used_up
                .into_iter()
                .collect::<Option<Vec<_>>>()
                .and_then(|resets| resets.into_iter().chain(record.cooldown_until).max()),
            _ => None,
        };

        Self {
            auth_class: AuthClass::of(record.track, record.credential_kind),
            status,
            back_at,
            record,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct AccountCounts {
    pub total: u32,
    pub available: u32,
    pub cooling_down: u32,
    pub reserved: u32,
    pub missing_credentials: u32,
    pub disabled: u32,
}

impl AccountCounts {
    pub(crate) fn of<'a>(accounts: impl IntoIterator<Item = &'a Account>) -> Self {
        let mut counts = Self::default();
        for account in accounts {
            counts.total += 1;
            *match account.status {
                AccountStatus::Available => &mut counts.available,
                AccountStatus::CoolingDown => &mut counts.cooling_down,
                AccountStatus::Reserved => &mut counts.reserved,
                AccountStatus::MissingCredentials => &mut counts.missing_credentials,
                AccountStatus::Disabled => &mut counts.disabled,
            } += 1;
        }
        counts
    }
}

// ---------------------------------------------------------------- Pools

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PoolStatus {
    /// Every enabled account is available.
    Healthy,
    /// Some enabled accounts are out of use.
    Degraded,
    /// No account is available.
    Exhausted,
    /// The pool has no accounts.
    Empty,
    Disabled,
}

/// Facts that a pool backend stores about one pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct PoolRecord {
    pub name: String,
    #[schema(example = "anthropic")]
    pub provider: String,
    #[schema(example = "priority")]
    pub strategy: String,
    /// Quota use, in percent, at which an account is held in reserve. Null means 100.
    pub reserve_threshold_pct: Option<i32>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One account pool with its live health.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct Pool {
    #[serde(flatten)]
    pub record: PoolRecord,
    pub status: PoolStatus,
    pub accounts: AccountCounts,
    /// When an exhausted pool next gets an account back, if that is known.
    pub next_available_at: Option<DateTime<Utc>>,
}

impl Pool {
    /// `accounts` may hold accounts of other pools.
    pub(crate) fn new(record: PoolRecord, accounts: &[Account]) -> Self {
        let members = || {
            accounts
                .iter()
                .filter(|a| a.record.pool_name == record.name)
        };
        let counts = AccountCounts::of(members());
        let status = if !record.enabled {
            PoolStatus::Disabled
        } else if counts.total == 0 {
            PoolStatus::Empty
        } else if counts.available == 0 {
            PoolStatus::Exhausted
        } else if counts.available + counts.disabled == counts.total {
            PoolStatus::Healthy
        } else {
            PoolStatus::Degraded
        };
        let next_available_at = match status {
            PoolStatus::Exhausted => members().filter_map(|a| a.back_at).min(),
            _ => None,
        };
        Self {
            status,
            accounts: counts,
            next_available_at,
            record,
        }
    }
}

// ---------------------------------------------------------------- Apps

/// One app with its policy. Never includes tokens or token hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct App {
    pub app_name: String,
    /// How `allowed_models` is interpreted (`allowlist` or `denylist`).
    #[schema(value_type = schema::ModelPolicyMode)]
    pub model_policy_mode: ModelPolicyMode,
    /// Model patterns (exact or trailing `*`). In `allowlist` mode, empty denies all models; in
    /// `denylist` mode, empty allows all models.
    pub allowed_models: Vec<String>,
    /// Tokens for each ICT day. Null means no cap.
    pub daily_token_cap: Option<i64>,
    /// Spend for each ICT day, in millionths of a US dollar. Null means no cap.
    pub daily_usd_micros_cap: Option<i64>,
    /// Default project used when `x-gateway-project` is absent. Null falls back to `app_name`.
    pub default_project: Option<String>,
    /// When true, requests without `x-gateway-project` are rejected with 400 Bad Request.
    pub require_explicit_project: bool,
    pub enabled: bool,
    pub has_previous_token: bool,
    /// End of the overlap window in which the previous token still works.
    pub previous_expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl App {
    pub(crate) fn is_rotating(&self, now: DateTime<Utc>) -> bool {
        self.has_previous_token && self.previous_expires_at.is_some_and(|at| at > now)
    }
}

impl From<AppTokenMetadata> for App {
    fn from(meta: AppTokenMetadata) -> Self {
        Self {
            app_name: meta.app_name,
            model_policy_mode: meta.model_policy_mode,
            allowed_models: meta.allowed_models,
            daily_token_cap: meta.daily_token_cap,
            daily_usd_micros_cap: meta.daily_usd_micros_cap,
            default_project: meta.default_project,
            require_explicit_project: meta.require_explicit_project,
            enabled: meta.enabled,
            has_previous_token: meta.has_previous_token,
            previous_expires_at: meta.previous_expires_at,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
        }
    }
}

// ---------------------------------------------------------------- Usage

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct UsageTotals {
    pub requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub reasoning_tokens: i64,
    /// Settled turns charged an estimate because actual usage or pricing was unavailable.
    pub estimated_turns: i64,
    /// Total tokens charged toward daily caps (includes input, output, cache writes, reasoning,
    /// audio, and estimated reservations).
    pub total_tokens: i64,
    /// Cost in millionths of a US dollar.
    pub cost_usd_micros: i64,
}

impl UsageTotals {
    pub(crate) fn add(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cached_tokens = self.cached_tokens.saturating_add(other.cached_tokens);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(other.reasoning_tokens);
        self.estimated_turns = self.estimated_turns.saturating_add(other.estimated_turns);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
        self.cost_usd_micros = self.cost_usd_micros.saturating_add(other.cost_usd_micros);
    }
}

/// What a usage breakdown groups by. `day` is the calendar day in ICT (UTC+07:00).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UsageDimension {
    App,
    Project,
    Issue,
    Agent,
    Provider,
    Model,
    Account,
    Modality,
    Day,
}

/// Which ledger rows count. An unset field matches every row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageFilter {
    pub app: Option<String>,
    pub project: Option<String>,
    pub issue: Option<String>,
    pub agent: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub account: Option<String>,
    pub modality: Option<String>,
    /// Inclusive start.
    pub since: Option<DateTime<Utc>>,
    /// Exclusive end.
    pub until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct UsageGroup {
    /// Null for usage without a value for this dimension.
    pub key: Option<String>,
    pub totals: UsageTotals,
}

/// One request in the usage ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct LedgerRow {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub app_name: String,
    pub project_id: Option<String>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub model: String,
    pub account_id: Option<String>,
    pub track: String,
    #[schema(example = "text")]
    pub modality: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub cost_usd_micros: i64,
    pub status_code: i32,
    pub latency_ms: i64,
}

/// Position in the ledger, newest first. Its text form is the opaque page cursor.
///
/// The time comes first because imported history has new ids and old times.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LedgerCursor {
    pub occurred_at: DateTime<Utc>,
    pub id: i64,
}

impl fmt::Display for LedgerCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}",
            self.occurred_at.timestamp(),
            self.occurred_at.timestamp_subsec_nanos(),
            self.id
        )
    }
}

impl FromStr for LedgerCursor {
    type Err = AdminError;

    fn from_str(raw: &str) -> Result<Self, AdminError> {
        let parse = || {
            let mut parts = raw.split('.');
            let secs = parts.next()?.parse().ok()?;
            let nanos = parts.next()?.parse().ok()?;
            let id = parts.next()?.parse().ok()?;
            let occurred_at = DateTime::from_timestamp(secs, nanos)?;
            parts.next().is_none().then_some(Self { occurred_at, id })
        };
        parse().ok_or_else(|| AdminError::invalid("the page cursor is not valid"))
    }
}

/// One page of ledger rows, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerPage {
    pub rows: Vec<LedgerRow>,
    /// Set when more rows follow.
    pub next: Option<LedgerCursor>,
}

// ---------------------------------------------------------------- Runaway breakers

/// Facts that a metering backend stores about one runaway breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BreakerRecord {
    /// What the breaker guards, for example one session of one app.
    pub scope_key: String,
    pub app_name: Option<String>,
    pub tripped_until: Option<DateTime<Utc>>,
    pub reason: Option<String>,
    pub window_start: DateTime<Utc>,
    pub request_count: i64,
    pub token_count: i64,
    pub error_streak: i64,
    pub updated_at: DateTime<Utc>,
}

/// One runaway breaker with its live state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Breaker {
    #[serde(flatten)]
    pub record: BreakerRecord,
    pub tripped: bool,
}

impl Breaker {
    pub(crate) fn new(mut record: BreakerRecord, now: DateTime<Utc>) -> Self {
        record.reason = record.reason.map(|r| redact_secrets(&r, &[]));
        Self {
            tripped: record.tripped_until.is_some_and(|until| until > now),
            record,
        }
    }
}

// ---------------------------------------------------------------- Overview

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GatewayStatus {
    Ok,
    Degraded,
    Draining,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Replica {
    pub id: String,
    /// One of `serving`, `draining_readiness`, `draining_inflight`, and `stopped`.
    #[schema(example = "serving")]
    pub phase: String,
    pub ready: bool,
    pub inflight_requests: u64,
    pub version: String,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaScope {
    /// Only the replica that answered.
    Local,
    /// Every replica in the cluster.
    Cluster,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReplicaSummary {
    pub scope: ReplicaScope,
    pub total: u32,
    pub serving: u32,
    pub draining: u32,
    pub items: Vec<Replica>,
}

impl ReplicaSummary {
    pub(crate) fn new(scope: ReplicaScope, items: Vec<Replica>) -> Self {
        let count = |phase: fn(&str) -> bool| {
            items.iter().filter(|replica| phase(&replica.phase)).count() as u32
        };
        Self {
            scope,
            total: items.len() as u32,
            serving: count(|phase| phase == "serving"),
            draining: count(|phase| phase.starts_with("draining")),
            items,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct PoolTotals {
    pub total: u32,
    pub healthy: u32,
    pub degraded: u32,
    pub exhausted: u32,
    pub empty: u32,
    pub disabled: u32,
}

impl PoolTotals {
    pub(crate) fn of(pools: &[Pool]) -> Self {
        let mut totals = Self::default();
        for pool in pools {
            totals.total += 1;
            *match pool.status {
                PoolStatus::Healthy => &mut totals.healthy,
                PoolStatus::Degraded => &mut totals.degraded,
                PoolStatus::Exhausted => &mut totals.exhausted,
                PoolStatus::Empty => &mut totals.empty,
                PoolStatus::Disabled => &mut totals.disabled,
            } += 1;
        }
        totals
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct AppTotals {
    pub total: u32,
    pub enabled: u32,
    /// Apps whose previous token is still valid.
    pub rotating: u32,
}

/// Usage since midnight ICT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DailyUsage {
    /// Calendar date in ICT (UTC+07:00).
    pub ict_date: NaiveDate,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub totals: UsageTotals,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct RunawayTotals {
    pub tracked: u32,
    pub tripped: u32,
}

/// Gateway health and headline totals.
///
/// A section is null when its backend is not configured or did not answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Overview {
    pub status: GatewayStatus,
    /// Why the status is not `ok`.
    pub status_reasons: Vec<String>,
    pub version: String,
    pub generated_at: DateTime<Utc>,
    pub replicas: Option<ReplicaSummary>,
    pub accounts: Option<AccountCounts>,
    pub pools: Option<PoolTotals>,
    pub apps: Option<AppTotals>,
    pub today: Option<DailyUsage>,
    pub runaway: Option<RunawayTotals>,
}

// ---------------------------------------------------------------- ICT days

fn ict() -> FixedOffset {
    FixedOffset::east_opt(7 * 3600).expect("UTC+07:00 is a valid offset")
}

/// Calendar date in ICT at the given time.
pub fn ict_date(at: DateTime<Utc>) -> NaiveDate {
    at.with_timezone(&ict()).date_naive()
}

/// Start (inclusive) and end (exclusive) of a calendar day in ICT.
pub fn ict_day_window(date: NaiveDate) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = ict()
        .from_local_datetime(&date.and_time(NaiveTime::MIN))
        .single()
        .expect("a fixed offset maps each local time to one instant")
        .with_timezone(&Utc);
    let end = start
        .checked_add_days(Days::new(1))
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    fn now() -> DateTime<Utc> {
        at("2026-03-01T12:00:00Z")
    }

    fn record() -> AccountRecord {
        AccountRecord {
            id: "a".to_string(),
            provider: "anthropic".to_string(),
            track: Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            pool_name: "main".to_string(),
            priority: 0,
            enabled: true,
            has_credentials: true,
            cooldown_until: None,
            cooldown_reason: None,
            quota_windows: Vec::new(),
            last_used_at: None,
            created_at: now(),
            updated_at: now(),
        }
    }

    fn window(used_pct: f64, resets_at: Option<DateTime<Utc>>) -> QuotaWindow {
        QuotaWindow {
            name: "day".to_string(),
            used_pct,
            resets_at,
        }
    }

    #[test]
    fn an_ict_day_starts_at_17_utc() {
        assert_eq!(
            ict_date(at("2026-02-28T16:59:59Z")).to_string(),
            "2026-02-28"
        );
        assert_eq!(
            ict_date(at("2026-02-28T17:00:00Z")).to_string(),
            "2026-03-01"
        );
        let window = ict_day_window("2026-03-01".parse().unwrap());
        assert_eq!(
            window,
            (at("2026-02-28T17:00:00Z"), at("2026-03-01T17:00:00Z"))
        );
    }

    #[test]
    fn a_page_cursor_survives_its_text_form() {
        for text in ["2026-03-01T12:00:00.123456789Z", "1969-12-31T23:59:59.5Z"] {
            let cursor = LedgerCursor {
                occurred_at: at(text),
                id: 42,
            };
            assert_eq!(cursor.to_string().parse::<LedgerCursor>().unwrap(), cursor);
        }
        for text in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "a.b.c",
            "1.-2.3",
            "99999999999999999.0.1",
        ] {
            assert!(text.parse::<LedgerCursor>().is_err(), "{text}");
        }
    }

    #[test]
    fn quota_use_holds_an_account_in_reserve_until_the_window_resets() {
        let (past, future) = (now() - TimeDelta::hours(1), now() + TimeDelta::hours(1));
        let cases = [
            (79.9, Some(future), Some(80), AccountStatus::Available),
            (80.0, Some(future), Some(80), AccountStatus::Reserved),
            (80.0, None, Some(80), AccountStatus::Reserved),
            (99.0, Some(future), None, AccountStatus::Available),
            (100.0, Some(future), None, AccountStatus::Reserved),
            (100.0, Some(past), Some(80), AccountStatus::Available),
        ];
        for (used, resets_at, threshold, expected) in cases {
            let account = AccountRecord {
                quota_windows: vec![window(used, resets_at)],
                ..record()
            };
            let account = Account::new(account, threshold, now());
            assert_eq!(
                account.status, expected,
                "{used}% {resets_at:?} {threshold:?}"
            );
        }
    }

    #[test]
    fn an_account_returns_when_its_last_block_ends() {
        let soon = now() + TimeDelta::minutes(5);
        let later = now() + TimeDelta::hours(2);
        let blocked = |windows| {
            let account = AccountRecord {
                cooldown_until: Some(soon),
                quota_windows: windows,
                ..record()
            };
            Account::new(account, None, now()).back_at
        };
        assert_eq!(blocked(vec![]), Some(soon));
        assert_eq!(blocked(vec![window(100.0, Some(later))]), Some(later));
        assert_eq!(blocked(vec![window(100.0, None)]), None, "nobody knows");
    }

    #[test]
    fn a_cooldown_that_is_over_leaves_no_trace() {
        let account = AccountRecord {
            cooldown_until: Some(now()),
            cooldown_reason: Some("429".to_string()),
            ..record()
        };
        let account = Account::new(account, None, now());
        assert_eq!(account.status, AccountStatus::Available);
        assert_eq!(
            (
                account.record.cooldown_until,
                account.record.cooldown_reason
            ),
            (None, None)
        );
    }

    #[test]
    fn only_keys_and_logins_need_stored_credentials() {
        use CredentialKind::{AiCloudSso, ApiKey, Local, None, OAuth};
        for (kind, status) in [
            (ApiKey, AccountStatus::MissingCredentials),
            (OAuth, AccountStatus::MissingCredentials),
            (AiCloudSso, AccountStatus::Available),
            (Local, AccountStatus::Available),
            (None, AccountStatus::Available),
        ] {
            let account = AccountRecord {
                credential_kind: kind,
                has_credentials: false,
                ..record()
            };
            assert_eq!(
                Account::new(account, Option::None, now()).status,
                status,
                "{kind:?}"
            );
        }
    }
}
