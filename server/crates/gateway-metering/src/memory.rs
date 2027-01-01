use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_store::StoreError;

use crate::day::IctDay;
use crate::efficiency::{
    EfficiencyOutcomeFilter, EfficiencyOutcomeRecord, EfficiencyOutcomeStore, NewEfficiencyOutcome,
    INVALID_LEDGER_ID_MESSAGE,
};
use crate::ledger::{DailyUsage, LedgerStore, NewTurn, Receipt};
use crate::lock;
use crate::policy::{Caps, Charge};
use crate::report::{LedgerCursor, LedgerRow, UsageFilter, UsageQuery, UsageRollup};
use crate::runaway::{
    Circuit, Event, Figures, RunawayLimits, RunawayStore, Scope, ScopeFilter, ScopeState,
    StoredScope,
};
use crate::usage::Usage;

/// Keeps the ledger and the runaway state in memory, for tests and for local development.
///
/// Replicas do not share it, and it loses everything when the process ends.
#[derive(Default)]
pub struct InMemoryMeteringStore {
    ledger: Mutex<Ledger>,
    scopes: Mutex<BTreeMap<String, ExpiringScope>>,
    outcomes: Mutex<Vec<EfficiencyOutcomeRecord>>,
}

#[derive(Default)]
struct Ledger {
    /// The id of a row is its position plus one.
    rows: Vec<LedgerRow>,
    days: HashMap<(String, IctDay), DailyUsage>,
}

struct ExpiringScope {
    stored: StoredScope,
    expires_at: DateTime<Utc>,
}

impl InMemoryMeteringStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Ledger {
    /// The row of a turn that has not settled, with the totals of its day.
    fn open_turn(&mut self, id: i64) -> Option<(&mut LedgerRow, &mut DailyUsage)> {
        let index = usize::try_from(id.checked_sub(1)?).ok()?;
        let row = self
            .rows
            .get_mut(index)
            .filter(|row| row.settled_at.is_none())?;
        let day = self
            .days
            .entry((row.app_id.clone(), row.ict_day))
            .or_default();
        Some((row, day))
    }
}

fn reserved(row: &LedgerRow) -> Charge {
    Charge {
        usd_micros: row.reserved_usd_micros,
        tokens: row.reserved_tokens,
    }
}

#[async_trait]
impl LedgerStore for InMemoryMeteringStore {
    async fn reserve(&self, turn: &NewTurn, caps: &Caps) -> Result<Option<i64>, StoreError> {
        let mut ledger = lock(&self.ledger);
        let attribution = &turn.attribution;
        let ict_day = IctDay::of(turn.admitted_at);
        let day = ledger
            .days
            .entry((attribution.app_id.clone(), ict_day))
            .or_default();
        if caps.refuse_turn(day.total(), turn.reserved).is_some() {
            return Ok(None);
        }
        day.reserved = day.reserved.plus(turn.reserved);
        let id = ledger.rows.len() as i64 + 1;
        ledger.rows.push(LedgerRow {
            id,
            admitted_at: turn.admitted_at,
            ict_day,
            settled_at: None,
            app_id: attribution.app_id.clone(),
            project: attribution.project.clone(),
            issue_id: attribution.issue_id.clone(),
            agent_id: attribution.agent_id.clone(),
            session_id: attribution.session_id.clone(),
            provider: attribution.provider.as_str().to_string(),
            account_id: attribution.account_id.clone(),
            model: attribution.model.clone(),
            modality: attribution.modality.as_str().to_string(),
            track: attribution.track_name().to_string(),
            usage: Usage::default(),
            cost_usd_micros: None,
            charged_tokens: 0,
            unpriced: false,
            estimated: false,
            reserved_usd_micros: turn.reserved.usd_micros,
            reserved_tokens: turn.reserved.tokens,
            status_code: None,
        });
        Ok(Some(id))
    }

    async fn raise(
        &self,
        _app_id: &str,
        id: i64,
        to: Charge,
        caps: &Caps,
    ) -> Result<bool, StoreError> {
        let mut ledger = lock(&self.ledger);
        let Some((row, day)) = ledger.open_turn(id) else {
            return Ok(false);
        };
        let more = to.above(reserved(row));
        if caps.refuse_more(day.total(), more).is_some() {
            return Ok(false);
        }
        day.reserved = day.reserved.plus(more);
        row.reserved_usd_micros += more.usd_micros;
        row.reserved_tokens += more.tokens;
        Ok(true)
    }

    async fn settle(&self, _app_id: &str, id: i64, receipt: &Receipt) -> Result<bool, StoreError> {
        let mut ledger = lock(&self.ledger);
        let Some(index) = usize::try_from(id - 1).ok() else {
            return Ok(false);
        };
        let Some(row) = ledger.rows.get_mut(index) else {
            return Ok(false);
        };
        let was_open = row.settled_at.is_none();
        let is_reaped_placeholder = !was_open
            && row.estimated
            && row.status_code.is_none()
            && row.usage == Usage::default()
            && (!receipt.estimated || receipt.status_code.is_some());
        if !was_open && !is_reaped_placeholder {
            return Ok(false);
        }
        let day_key = (row.app_id.clone(), row.ict_day);
        let reserved_charge = reserved(row);
        let old_settled = Charge {
            usd_micros: row.cost_usd_micros.unwrap_or(0),
            tokens: row.charged_tokens,
        };
        row.settled_at = Some(receipt.settled_at);
        row.provider = receipt.provider.as_str().to_string();
        row.account_id.clone_from(&receipt.account_id);
        row.model.clone_from(&receipt.model);
        // A sum has the limits of a column in Postgres.
        row.usage = Usage::default().plus(receipt.usage);
        row.cost_usd_micros = receipt.cost_usd_micros;
        row.charged_tokens = receipt.charged_tokens;
        row.unpriced = receipt.unpriced;
        row.estimated = receipt.estimated;
        row.status_code = receipt.status_code.map(i32::from);

        let day = ledger.days.entry(day_key).or_default();
        if was_open {
            day.reserved = day.reserved.above(reserved_charge);
            day.settled = day.settled.plus(receipt.charge());
        } else {
            day.settled = day.settled.above(old_settled).plus(receipt.charge());
        }
        Ok(true)
    }

    async fn daily_usage(&self, app_id: &str, day: IctDay) -> Result<DailyUsage, StoreError> {
        let ledger = lock(&self.ledger);
        let usage = ledger.days.get(&(app_id.to_string(), day)).copied();
        Ok(usage.unwrap_or_default())
    }

    async fn rollup(&self, query: &UsageQuery) -> Result<Vec<UsageRollup>, StoreError> {
        let ledger = lock(&self.ledger);
        let mut groups = BTreeMap::new();
        for row in ledger.rows.iter().filter(|row| query.filter.accepts(row)) {
            let bucket_start = query.bucket.map(|bucket| bucket.start(row.admitted_at));
            let group: BTreeMap<_, _> = query
                .group_by
                .iter()
                .map(|field| (*field, field.value(row).map(str::to_string)))
                .collect();
            groups
                .entry((bucket_start, group.clone()))
                .or_insert_with(|| UsageRollup {
                    bucket_start,
                    group,
                    ..UsageRollup::default()
                })
                .add(row);
        }
        Ok(groups.into_values().collect())
    }

    async fn rows(
        &self,
        filter: &UsageFilter,
        after: Option<LedgerCursor>,
        limit: u32,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        let ledger = lock(&self.ledger);
        let mut rows: Vec<_> = ledger
            .rows
            .iter()
            .filter(|row| filter.accepts(row))
            .filter(|row| after.is_none_or(|after| LedgerCursor::from(*row) < after))
            .cloned()
            .collect();
        rows.sort_by_key(|row| Reverse(LedgerCursor::from(row)));
        rows.truncate(limit as usize);
        Ok(rows)
    }

    async fn reap_abandoned(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        Ok(self.reap_abandoned_rows(older_than, now).await?.len() as u64)
    }

    async fn reap_abandoned_rows(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        let mut ledger = lock(&self.ledger);
        let mut reaped = Vec::new();
        let Ledger { rows, days, .. } = &mut *ledger;
        for row in rows.iter_mut() {
            if row.settled_at.is_none() && row.admitted_at < older_than {
                let charge = reserved(row);
                let day_key = (row.app_id.clone(), row.ict_day);
                let day = days.entry(day_key).or_default();
                day.reserved = day.reserved.above(charge);
                day.settled = day.settled.plus(charge);
                row.settled_at = Some(now);
                row.estimated = true;
                row.cost_usd_micros = Some(row.reserved_usd_micros);
                row.charged_tokens = row.reserved_tokens;
                row.status_code = None;
                reaped.push(row.clone());
            }
        }
        Ok(reaped)
    }
}

impl InMemoryMeteringStore {
    fn find(&self, mut wanted: impl FnMut(&StoredScope) -> bool) -> Vec<StoredScope> {
        lock(&self.scopes)
            .values()
            .map(|expiring| &expiring.stored)
            .filter(|stored| wanted(stored))
            .cloned()
            .collect()
    }
}

#[async_trait]
impl RunawayStore for InMemoryMeteringStore {
    async fn apply(
        &self,
        scope: &Scope,
        event: &Event,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Option<Circuit>, StoreError> {
        let mut scopes = lock(&self.scopes);
        let key = scope.key();
        let old = scopes.get(&key).map(|old| old.stored.state.clone());
        let old = old.unwrap_or_default();
        let mut state = old.clone();
        let circuit = state.apply(event, limits, now);
        if state != old {
            let expires_at = state.expires_at(limits, now);
            let stored = StoredScope {
                scope: scope.clone(),
                state,
                updated_at: now,
            };
            scopes.insert(key, ExpiringScope { stored, expires_at });
        }
        Ok(circuit)
    }

    async fn covering(
        &self,
        scope: &Scope,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        Ok(self.find(|stored| {
            let state = &stored.state;
            stored.scope.covers(scope)
                && (state.open_circuit(now).is_some() || state.is_exempt(now))
        }))
    }

    async fn session_figures(
        &self,
        sessions: &[Scope],
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<(Scope, Figures)>, StoreError> {
        let add_up = |session: &Scope| {
            let agents = self.find(|stored| stored.scope.session().as_ref() == Some(session));
            (session.clone(), Figures::of_session(agents, limits, now))
        };
        Ok(sessions.iter().map(add_up).collect())
    }

    async fn stopped(
        &self,
        keys: &[String],
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        Ok(self.find(|stored| {
            keys.contains(&stored.scope.key()) && stored.state.open_circuit(now).is_some()
        }))
    }

    async fn reset(
        &self,
        scope: &Scope,
        exempt_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut scopes = lock(&self.scopes);
        let before = scopes.len();
        scopes.retain(|_, expiring| !scope.covers(&expiring.stored.scope));
        let known = scopes.len() < before;
        if let Some(expires_at) = exempt_until {
            let stored = StoredScope {
                scope: scope.clone(),
                state: ScopeState::exempt(expires_at),
                updated_at: now,
            };
            scopes.insert(scope.key(), ExpiringScope { stored, expires_at });
        }
        Ok(known)
    }

    async fn scopes(
        &self,
        filter: &ScopeFilter,
        after: Option<&str>,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        let mut scopes = self.find(|stored| {
            after.is_none_or(|after| stored.scope.key().as_str() > after)
                && filter
                    .app_id
                    .as_ref()
                    .is_none_or(|app_id| stored.scope.app_id == *app_id)
                && (!filter.stopped || stored.state.open_circuit(now).is_some())
        });
        scopes.truncate(limit as usize);
        Ok(scopes)
    }

    async fn prune(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        lock(&self.scopes).retain(|_, expiring| expiring.expires_at > now);
        Ok(())
    }
}

#[async_trait]
impl EfficiencyOutcomeStore for InMemoryMeteringStore {
    async fn record_outcome(
        &self,
        outcome: &NewEfficiencyOutcome,
    ) -> Result<EfficiencyOutcomeRecord, StoreError> {
        let normalized = outcome
            .validate_and_normalize()
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;

        // Lock ledger before outcomes to keep lock order consistent and verify ledger_id + app_id
        // atomically with zero existence oracle.
        let ledger = lock(&self.ledger);
        if let Some(ledger_id) = normalized.ledger_id {
            let index = usize::try_from(ledger_id.checked_sub(1).unwrap_or(usize::MAX as i64))
                .ok()
                .and_then(|i| ledger.rows.get(i));
            match index {
                Some(row) if row.app_id == normalized.app_id => {}
                _ => return Err(StoreError::InvalidInput(INVALID_LEDGER_ID_MESSAGE.into())),
            }
        }
        drop(ledger);

        let mut outcomes = lock(&self.outcomes);
        if let Some(ledger_id) = normalized.ledger_id {
            if let Some(existing) = outcomes.iter_mut().find(|r| r.ledger_id == Some(ledger_id)) {
                existing.app_id = normalized.app_id;
                existing.project = normalized.project;
                existing.issue_id = normalized.issue_id;
                existing.session_id = normalized.session_id;
                existing.provider = normalized.provider;
                existing.model = normalized.model;
                existing.task_type = normalized.task_type;
                existing.outcome = normalized.outcome;
                existing.verification_score = normalized.verification_score;
                existing.rework_count = normalized.rework_count;
                existing.recorded_at = normalized.recorded_at;
                return Ok(existing.clone());
            }
        }
        let id = outcomes.len() as i64 + 1;
        let record = EfficiencyOutcomeRecord {
            id,
            ledger_id: normalized.ledger_id,
            app_id: normalized.app_id,
            project: normalized.project,
            issue_id: normalized.issue_id,
            session_id: normalized.session_id,
            provider: normalized.provider,
            model: normalized.model,
            task_type: normalized.task_type,
            outcome: normalized.outcome,
            verification_score: normalized.verification_score,
            rework_count: normalized.rework_count,
            recorded_at: normalized.recorded_at,
        };
        outcomes.push(record.clone());
        Ok(record)
    }

    async fn list_outcomes(
        &self,
        filter: &EfficiencyOutcomeFilter,
        limit: u32,
    ) -> Result<Vec<EfficiencyOutcomeRecord>, StoreError> {
        let outcomes = lock(&self.outcomes);
        let mut rows: Vec<EfficiencyOutcomeRecord> = outcomes
            .iter()
            .filter(|row| filter.accepts(row))
            .cloned()
            .collect();
        rows.sort_by(|a, b| {
            b.recorded_at
                .cmp(&a.recorded_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        rows.truncate(limit as usize);
        Ok(rows)
    }
}
