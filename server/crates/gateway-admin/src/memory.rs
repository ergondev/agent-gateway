//! In-memory backends for tests, local development, and gateways without a database.
//!
//! They keep state in one process, so replicas do not share it and a restart clears it.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::DrainController;
use gateway_store::{AppTokenStore, InMemoryStore};

use crate::error::AdminError;
use crate::events::{PoolEvent, PoolEventBus, PoolEventKind};
use crate::model::{
    ict_date, Account, AccountRecord, AccountStatus, BreakerRecord, LedgerCursor, LedgerPage,
    LedgerRow, PoolRecord, QuotaWindow, UsageDimension, UsageFilter, UsageGroup, UsageTotals,
};
use crate::provider::{
    AccountChange, AdminDataProvider, NewAccount, NewPool, PoolChange, PoolDirectory,
    ReplicaSource, RouteCandidate, RoutePlan, RouteQuery, RunawayControl, SkipReason, UsageReader,
};
use crate::store::{merge_groups, LocalReplica};

/// Selection strategies that [`MemoryPools`] knows.
const STRATEGIES: [&str; 3] = ["priority", "least_used", "round_robin"];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`AdminDataProvider`] that keeps everything in memory.
///
/// The backends are public so that tests and demos can add traffic: cooldowns, quota use, ledger
/// rows, and tripped breakers.
pub struct InMemoryAdminProvider {
    pub apps: Arc<InMemoryStore>,
    pub pools: Arc<MemoryPools>,
    pub usage: Arc<MemoryUsage>,
    pub runaway: Arc<MemoryRunaway>,
    replica: LocalReplica,
    events: PoolEventBus,
}

impl InMemoryAdminProvider {
    pub fn new(replica_id: impl Into<String>, drain: DrainController) -> Self {
        let events = PoolEventBus::default();
        Self {
            apps: Arc::new(InMemoryStore::new()),
            pools: Arc::new(MemoryPools::new(events.clone())),
            usage: Arc::default(),
            runaway: Arc::new(MemoryRunaway::new(events.clone())),
            replica: LocalReplica::new(replica_id, drain),
            events,
        }
    }
}

impl AdminDataProvider for InMemoryAdminProvider {
    fn apps(&self) -> &dyn AppTokenStore {
        self.apps.as_ref()
    }

    fn pools(&self) -> Option<&dyn PoolDirectory> {
        Some(self.pools.as_ref())
    }

    fn usage(&self) -> Option<&dyn UsageReader> {
        Some(self.usage.as_ref())
    }

    fn runaway(&self) -> Option<&dyn RunawayControl> {
        Some(self.runaway.as_ref())
    }

    fn replicas(&self) -> &dyn ReplicaSource {
        &self.replica
    }

    fn events(&self) -> &PoolEventBus {
        &self.events
    }
}

#[derive(Default)]
struct Directory {
    pools: BTreeMap<String, PoolRecord>,
    accounts: BTreeMap<String, AccountRecord>,
}

impl Directory {
    fn pool(&mut self, name: &str) -> Result<&mut PoolRecord, AdminError> {
        self.pools
            .get_mut(name)
            .ok_or_else(|| AdminError::NotFound(format!("pool \"{name}\" not found")))
    }

    fn account(&mut self, id: &str) -> Result<&mut AccountRecord, AdminError> {
        self.accounts
            .get_mut(id)
            .ok_or_else(|| AdminError::NotFound(format!("account \"{id}\" not found")))
    }

    fn check_membership(&self, provider: &str, pool_name: &str) -> Result<(), AdminError> {
        match self.pools.get(pool_name) {
            None => Err(AdminError::invalid_code(
                "unknown_pool",
                format!("pool \"{pool_name}\" does not exist"),
            )),
            Some(pool) if pool.provider != provider => Err(AdminError::invalid_code(
                "provider_mismatch",
                format!(
                    "pool \"{pool_name}\" holds {} accounts, not {provider} accounts",
                    pool.provider
                ),
            )),
            Some(_) => Ok(()),
        }
    }
}

/// [`PoolDirectory`] in memory.
///
/// It checks credentials for presence and then drops them, so it can never leak one. It also cannot
/// serve provider traffic.
pub struct MemoryPools {
    directory: Mutex<Directory>,
    events: PoolEventBus,
}

impl MemoryPools {
    pub fn new(events: PoolEventBus) -> Self {
        Self {
            directory: Mutex::default(),
            events,
        }
    }

    /// Takes an account out of use until the given time, as live traffic does after a 429.
    pub fn start_cooldown(
        &self,
        id: &str,
        until: DateTime<Utc>,
        reason: &str,
    ) -> Result<(), AdminError> {
        let pool_name = {
            let mut directory = lock(&self.directory);
            let account = directory.account(id)?;
            account.cooldown_until = Some(until);
            account.cooldown_reason = Some(reason.to_string());
            account.pool_name.clone()
        };
        self.events.publish(
            PoolEvent::new(PoolEventKind::CooldownStarted, reason)
                .pool(pool_name)
                .account(id)
                .until(until),
        );
        Ok(())
    }

    /// Records the quota use and the time of the last request, as live traffic does.
    pub fn record_use(
        &self,
        id: &str,
        at: DateTime<Utc>,
        quota_windows: Vec<QuotaWindow>,
    ) -> Result<(), AdminError> {
        let mut directory = lock(&self.directory);
        let account = directory.account(id)?;
        account.last_used_at = Some(at);
        account.quota_windows = quota_windows;
        Ok(())
    }
}

fn check_strategy(strategy: &str) -> Result<(), AdminError> {
    if STRATEGIES.contains(&strategy) {
        Ok(())
    } else {
        Err(AdminError::invalid(format!(
            "unknown strategy \"{strategy}\"; use one of: {}",
            STRATEGIES.join(", ")
        )))
    }
}

#[async_trait]
impl PoolDirectory for MemoryPools {
    async fn list_pools(&self) -> Result<Vec<PoolRecord>, AdminError> {
        Ok(lock(&self.directory).pools.values().cloned().collect())
    }

    async fn create_pool(&self, pool: NewPool) -> Result<(), AdminError> {
        check_strategy(&pool.strategy)?;
        let mut directory = lock(&self.directory);
        if directory.pools.contains_key(&pool.name) {
            return Err(AdminError::Conflict(format!(
                "pool \"{}\" already exists",
                pool.name
            )));
        }
        let now = Utc::now();
        directory.pools.insert(
            pool.name.clone(),
            PoolRecord {
                name: pool.name,
                provider: pool.provider,
                strategy: pool.strategy,
                reserve_threshold_pct: pool.reserve_threshold_pct,
                enabled: pool.enabled,
                created_at: now,
                updated_at: now,
            },
        );
        Ok(())
    }

    async fn update_pool(&self, name: &str, change: PoolChange) -> Result<(), AdminError> {
        if let Some(strategy) = &change.strategy {
            check_strategy(strategy)?;
        }
        let mut directory = lock(&self.directory);
        let pool = directory.pool(name)?;
        if let Some(strategy) = change.strategy {
            pool.strategy = strategy;
        }
        if let Some(threshold) = change.reserve_threshold_pct {
            pool.reserve_threshold_pct = threshold;
        }
        if let Some(enabled) = change.enabled {
            pool.enabled = enabled;
        }
        pool.updated_at = Utc::now();
        Ok(())
    }

    async fn delete_pool(&self, name: &str) -> Result<(), AdminError> {
        let mut directory = lock(&self.directory);
        directory.pool(name)?;
        let members = directory
            .accounts
            .values()
            .filter(|account| account.pool_name == name)
            .count();
        if members > 0 {
            return Err(AdminError::Conflict(format!(
                "pool \"{name}\" still holds accounts ({members}); move or delete them first"
            )));
        }
        directory.pools.remove(name);
        Ok(())
    }

    async fn list_accounts(&self) -> Result<Vec<AccountRecord>, AdminError> {
        Ok(lock(&self.directory).accounts.values().cloned().collect())
    }

    async fn create_account(&self, account: NewAccount) -> Result<(), AdminError> {
        let mut directory = lock(&self.directory);
        if directory.accounts.contains_key(&account.id) {
            return Err(AdminError::Conflict(format!(
                "account \"{}\" already exists",
                account.id
            )));
        }
        directory.check_membership(&account.provider, &account.pool_name)?;
        let now = Utc::now();
        directory.accounts.insert(
            account.id.clone(),
            AccountRecord {
                id: account.id,
                provider: account.provider,
                track: account.track,
                credential_kind: account.credential_kind,
                pool_name: account.pool_name,
                priority: account.priority,
                enabled: account.enabled,
                has_credentials: account.credential.is_some(),
                cooldown_until: None,
                cooldown_reason: None,
                quota_windows: Vec::new(),
                last_used_at: None,
                created_at: now,
                updated_at: now,
            },
        );
        Ok(())
    }

    async fn update_account(&self, id: &str, change: AccountChange) -> Result<(), AdminError> {
        let mut directory = lock(&self.directory);
        if let Some(pool_name) = &change.pool_name {
            let provider = directory.account(id)?.provider.clone();
            directory.check_membership(&provider, pool_name)?;
        }
        let account = directory.account(id)?;
        if let Some(pool_name) = change.pool_name {
            account.pool_name = pool_name;
        }
        if let Some(priority) = change.priority {
            account.priority = priority;
        }
        if let Some(enabled) = change.enabled {
            account.enabled = enabled;
        }
        account.has_credentials |= change.credential.is_some();
        account.updated_at = Utc::now();
        Ok(())
    }

    async fn delete_account(&self, id: &str) -> Result<(), AdminError> {
        let mut directory = lock(&self.directory);
        directory.account(id)?;
        directory.accounts.remove(id);
        Ok(())
    }

    async fn clear_cooldown(&self, id: &str) -> Result<bool, AdminError> {
        let mut directory = lock(&self.directory);
        let account = directory.account(id)?;
        account.cooldown_reason = None;
        Ok(account
            .cooldown_until
            .take()
            .is_some_and(|until| until > Utc::now()))
    }

    async fn plan_route(&self, query: &RouteQuery) -> Result<RoutePlan, AdminError> {
        let directory = lock(&self.directory);
        let matches = |wanted: &Option<String>, actual: &str| {
            wanted.as_deref().is_none_or(|wanted| wanted == actual)
        };

        let mut ranked: Vec<(&PoolRecord, Account, Vec<SkipReason>)> = directory
            .accounts
            .values()
            .filter_map(|record| {
                let pool = directory.pools.get(&record.pool_name)?;
                if !matches(&query.provider, &record.provider)
                    || !matches(&query.pool_name, &record.pool_name)
                {
                    return None;
                }
                let account = Account::new(record.clone(), pool.reserve_threshold_pct, query.now);
                let mut skip = Vec::new();
                if !pool.enabled {
                    skip.push(SkipReason::PoolDisabled);
                }
                if query.track.is_some_and(|track| track != record.track) {
                    skip.push(SkipReason::TrackMismatch);
                }
                match account.status {
                    AccountStatus::Available => {}
                    AccountStatus::CoolingDown => skip.push(SkipReason::CoolingDown),
                    AccountStatus::Reserved => skip.push(SkipReason::QuotaReserved),
                    AccountStatus::MissingCredentials => skip.push(SkipReason::MissingCredentials),
                    AccountStatus::Disabled => skip.push(SkipReason::AccountDisabled),
                }
                Some((pool, account, skip))
            })
            .collect();

        // Pools stay together, in name order. Each pool ranks its own accounts.
        ranked.sort_by(|(pool_a, a, _), (pool_b, b, _)| {
            let by_strategy = match pool_a.strategy.as_str() {
                "least_used" => peak_use(a).total_cmp(&peak_use(b)),
                "round_robin" => a.record.last_used_at.cmp(&b.record.last_used_at),
                _ => std::cmp::Ordering::Equal,
            };
            pool_a
                .name
                .cmp(&pool_b.name)
                .then(by_strategy)
                .then(a.record.priority.cmp(&b.record.priority))
                .then(a.record.id.cmp(&b.record.id))
        });

        let winner = ranked.iter().position(|(_, _, skip)| skip.is_empty());
        let reason = winner.map_or_else(String::new, |index| {
            let (pool, account, _) = &ranked[index];
            match pool.strategy.as_str() {
                "least_used" => format!("least quota used in pool \"{}\"", pool.name),
                "round_robin" => format!("next in rotation in pool \"{}\"", pool.name),
                _ => format!(
                    "first available account by priority ({}) in pool \"{}\"",
                    account.record.priority, pool.name
                ),
            }
        });
        let candidates = ranked
            .into_iter()
            .enumerate()
            .map(|(index, (_, account, skip_reasons))| RouteCandidate {
                eligible: skip_reasons.is_empty(),
                selected: winner == Some(index),
                skip_reasons,
                account_id: account.record.id,
                pool_name: account.record.pool_name,
                provider: account.record.provider,
                track: account.record.track,
                priority: account.record.priority,
                cooldown_until: account.record.cooldown_until,
            })
            .collect();
        Ok(RoutePlan { candidates, reason })
    }
}

fn peak_use(account: &Account) -> f64 {
    account
        .record
        .quota_windows
        .iter()
        .map(|window| window.used_pct)
        .fold(0.0, f64::max)
}

/// [`UsageReader`] in memory.
#[derive(Default)]
pub struct MemoryUsage {
    rows: Mutex<Vec<LedgerRow>>,
}

impl MemoryUsage {
    /// Adds a row and gives it the next id.
    pub fn record(&self, mut row: LedgerRow) {
        let mut rows = lock(&self.rows);
        row.id = rows.len() as i64 + 1;
        rows.push(row);
    }
}

fn row_matches(filter: &UsageFilter, row: &LedgerRow) -> bool {
    fn same(wanted: &Option<String>, actual: Option<&str>) -> bool {
        wanted.is_none() || wanted.as_deref() == actual
    }
    same(&filter.app, Some(&row.app_name))
        && same(&filter.project, row.project_id.as_deref())
        && same(&filter.issue, row.issue_id.as_deref())
        && same(&filter.agent, row.agent_id.as_deref())
        && same(&filter.provider, Some(&row.provider))
        && same(&filter.model, Some(&row.model))
        && same(&filter.account, row.account_id.as_deref())
        && same(&filter.modality, Some(&row.modality))
        && filter.since.is_none_or(|since| row.occurred_at >= since)
        && filter.until.is_none_or(|until| row.occurred_at < until)
}

#[async_trait]
impl UsageReader for MemoryUsage {
    async fn totals(
        &self,
        filter: &UsageFilter,
        dimension: Option<UsageDimension>,
    ) -> Result<Vec<UsageGroup>, AdminError> {
        let key = |row: &LedgerRow| match dimension {
            None => None,
            Some(UsageDimension::App) => Some(row.app_name.clone()),
            Some(UsageDimension::Project) => row.project_id.clone(),
            Some(UsageDimension::Issue) => row.issue_id.clone(),
            Some(UsageDimension::Agent) => row.agent_id.clone(),
            Some(UsageDimension::Provider) => Some(row.provider.clone()),
            Some(UsageDimension::Model) => Some(row.model.clone()),
            Some(UsageDimension::Account) => row.account_id.clone(),
            Some(UsageDimension::Modality) => Some(row.modality.clone()),
            Some(UsageDimension::Day) => Some(ict_date(row.occurred_at).to_string()),
        };
        let rows = lock(&self.rows);
        Ok(merge_groups(
            rows.iter()
                .filter(|row| row_matches(filter, row))
                .map(|row| {
                    let totals = UsageTotals {
                        requests: 1,
                        input_tokens: row.input_tokens,
                        output_tokens: row.output_tokens,
                        cached_tokens: row.cached_tokens,
                        total_tokens: row.input_tokens.saturating_add(row.output_tokens),
                        cost_usd_micros: row.cost_usd_micros,
                        ..UsageTotals::default()
                    };
                    (key(row), totals)
                }),
        ))
    }

    async fn ledger(
        &self,
        filter: &UsageFilter,
        limit: usize,
        after: Option<LedgerCursor>,
    ) -> Result<LedgerPage, AdminError> {
        let position = |row: &LedgerRow| LedgerCursor {
            occurred_at: row.occurred_at,
            id: row.id,
        };
        let mut rows: Vec<LedgerRow> = lock(&self.rows)
            .iter()
            .filter(|row| row_matches(filter, row))
            .filter(|row| after.is_none_or(|after| position(row) < after))
            .cloned()
            .collect();
        rows.sort_by_key(|row| Reverse(position(row)));
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = rows.last().filter(|_| more).map(position);
        Ok(LedgerPage { rows, next })
    }
}

/// [`RunawayControl`] in memory.
///
/// The scope key `app:<name>` covers every request of an app. `app:<name>/session:<id>` covers one
/// session of it.
pub struct MemoryRunaway {
    breakers: Mutex<BTreeMap<String, BreakerRecord>>,
    events: PoolEventBus,
}

impl MemoryRunaway {
    pub fn new(events: PoolEventBus) -> Self {
        Self {
            breakers: Mutex::default(),
            events,
        }
    }

    /// Stores the state of a breaker, as live traffic does. Announces a breaker that is tripped.
    pub fn record(&self, breaker: BreakerRecord) {
        let tripped = breaker
            .tripped_until
            .filter(|until| *until > breaker.updated_at);
        let reason = breaker.reason.clone().unwrap_or_default();
        let scope_key = breaker.scope_key.clone();
        // Store before the event goes out, so a watch that starts in between still sees the trip.
        lock(&self.breakers).insert(scope_key.clone(), breaker);
        if let Some(until) = tripped {
            self.events.publish(
                PoolEvent::new(PoolEventKind::RunawayTripped, reason)
                    .scope(scope_key)
                    .until(until),
            );
        }
    }
}

#[async_trait]
impl RunawayControl for MemoryRunaway {
    async fn list_breakers(&self) -> Result<Vec<BreakerRecord>, AdminError> {
        Ok(lock(&self.breakers).values().cloned().collect())
    }

    async fn blocking_breaker(
        &self,
        app_name: &str,
        session_id: Option<&str>,
    ) -> Result<Option<BreakerRecord>, AdminError> {
        let app = format!("app:{app_name}");
        let session = session_id.map(|id| format!("{app}/session:{id}"));
        let breakers = lock(&self.breakers);
        let now = Utc::now();
        Ok([Some(app), session]
            .into_iter()
            .flatten()
            .filter_map(|scope_key| breakers.get(&scope_key))
            .find(|breaker| breaker.tripped_until.is_some_and(|until| until > now))
            .cloned())
    }

    async fn trip_breaker(
        &self,
        scope_key: &str,
        duration_secs: u64,
        reason: Option<&str>,
    ) -> Result<BreakerRecord, AdminError> {
        let now = Utc::now();
        let until = now + chrono::TimeDelta::seconds(i64::try_from(duration_secs).unwrap_or(300));
        let app_name = scope_key
            .strip_prefix("app:")
            .map(|rest| rest.split('/').next().unwrap_or(rest).to_string())
            .or_else(|| Some(scope_key.split('~').next().unwrap_or(scope_key).to_string()));
        let record = BreakerRecord {
            scope_key: scope_key.to_string(),
            app_name,
            tripped_until: Some(until),
            reason: Some(
                reason
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .unwrap_or("tripped by an admin")
                    .to_string(),
            ),
            window_start: now,
            request_count: 0,
            token_count: 0,
            error_streak: 0,
            updated_at: now,
        };
        lock(&self.breakers).insert(scope_key.to_string(), record.clone());
        Ok(record)
    }

    async fn reset_breaker(&self, scope_key: &str) -> Result<bool, AdminError> {
        Ok(lock(&self.breakers).remove(scope_key).is_some())
    }
}
