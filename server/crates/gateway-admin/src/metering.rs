//! `gateway-metering` adapters for the Admin API's [`UsageReader`] and [`RunawayControl`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{TimeDelta, Utc};
use gateway_core::{EfficiencyConfig, MetricsRegistry};
use gateway_metering::{
    compute_efficiency_scores, CircuitBreaker, Dimension, EfficiencyOutcomeFilter,
    EfficiencyOutcomeRecord, EfficiencyOutcomeStore, EfficiencyQuery, EfficiencyScoresResponse,
    LedgerCursor as MeteringCursor, LedgerStore, MeteringError, NewEfficiencyOutcome, Refusal,
    Scope, ScopeFilter, ScopeStatus, TimeBucket, UsageFilter as MeteringFilter, UsageQuery,
    MAX_EFFICIENCY_LEDGER_ROWS, MAX_EFFICIENCY_OUTCOME_ROWS,
};

use crate::error::AdminError;
use crate::model::{
    ict_date, BreakerRecord, LedgerCursor, LedgerPage, LedgerRow, UsageDimension, UsageFilter,
    UsageGroup, UsageTotals,
};
use crate::provider::{EfficiencyControl, RunawayControl, UsageReader};

/// [`UsageReader`] backed by `gateway-metering`'s [`LedgerStore`] (Postgres or in-memory).
///
/// In production, back this with a dedicated small report pool so admin queries cannot contend
/// with live admission traffic.
pub struct MeteringUsage {
    store: Arc<dyn LedgerStore>,
}

impl MeteringUsage {
    pub fn new(store: Arc<dyn LedgerStore>) -> Self {
        Self { store }
    }
}

fn to_metering_filter(filter: &UsageFilter) -> MeteringFilter {
    let mut matches = BTreeMap::new();
    let pairs: [(Dimension, &Option<String>); 8] = [
        (Dimension::AppId, &filter.app),
        (Dimension::Project, &filter.project),
        (Dimension::IssueId, &filter.issue),
        (Dimension::AgentId, &filter.agent),
        (Dimension::Provider, &filter.provider),
        (Dimension::AccountId, &filter.account),
        (Dimension::Model, &filter.model),
        (Dimension::Modality, &filter.modality),
    ];
    for (dimension, value) in pairs {
        if let Some(value) = value {
            matches.insert(dimension, value.clone());
        }
    }
    MeteringFilter {
        since: filter.since,
        until: filter.until,
        matches,
    }
}

fn to_metering_dimension(dimension: UsageDimension) -> Option<Dimension> {
    match dimension {
        UsageDimension::App => Some(Dimension::AppId),
        UsageDimension::Project => Some(Dimension::Project),
        UsageDimension::Issue => Some(Dimension::IssueId),
        UsageDimension::Agent => Some(Dimension::AgentId),
        UsageDimension::Provider => Some(Dimension::Provider),
        UsageDimension::Model => Some(Dimension::Model),
        UsageDimension::Account => Some(Dimension::AccountId),
        UsageDimension::Modality => Some(Dimension::Modality),
        UsageDimension::Day => None,
    }
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[async_trait]
impl UsageReader for MeteringUsage {
    async fn totals(
        &self,
        filter: &UsageFilter,
        dimension: Option<UsageDimension>,
    ) -> Result<Vec<UsageGroup>, AdminError> {
        let mut group_by = BTreeSet::new();
        let mut bucket = None;
        match dimension {
            None => {}
            Some(UsageDimension::Day) => bucket = Some(TimeBucket::Day),
            Some(dim) => {
                if let Some(field) = to_metering_dimension(dim) {
                    group_by.insert(field);
                }
            }
        }
        let query = UsageQuery {
            filter: to_metering_filter(filter),
            group_by,
            bucket,
        };
        let rollups = self.store.rollup(&query).await?;
        let groups = rollups
            .into_iter()
            .map(|rollup| {
                let key = match dimension {
                    None => None,
                    Some(UsageDimension::Day) => {
                        rollup.bucket_start.map(|at| ict_date(at).to_string())
                    }
                    Some(dim) => to_metering_dimension(dim)
                        .and_then(|field| rollup.group.get(&field).cloned().flatten()),
                };
                let input_tokens = u64_to_i64(rollup.usage.input_tokens);
                let output_tokens = u64_to_i64(rollup.usage.output_tokens);
                let cached_tokens = u64_to_i64(rollup.usage.cache_read_tokens);
                let reasoning_tokens = u64_to_i64(rollup.usage.reasoning_tokens);
                UsageGroup {
                    key,
                    totals: UsageTotals {
                        requests: rollup.turns,
                        input_tokens,
                        output_tokens,
                        cached_tokens,
                        reasoning_tokens,
                        estimated_turns: rollup.estimated_turns,
                        total_tokens: rollup.charged_tokens,
                        cost_usd_micros: rollup.cost_usd_micros,
                    },
                }
            })
            .collect();
        Ok(groups)
    }

    async fn ledger(
        &self,
        filter: &UsageFilter,
        limit: usize,
        after: Option<LedgerCursor>,
    ) -> Result<LedgerPage, AdminError> {
        let metering_filter = to_metering_filter(filter);
        let after = after.map(|cursor| MeteringCursor {
            admitted_at: cursor.occurred_at,
            id: cursor.id,
        });
        let fetch = u32::try_from(limit.saturating_add(1)).unwrap_or(u32::MAX);
        let mut fetched = self.store.rows(&metering_filter, after, fetch).await?;
        let has_more = fetched.len() > limit;
        if has_more {
            fetched.truncate(limit);
        }
        let rows: Vec<LedgerRow> = fetched
            .into_iter()
            .map(|row| {
                let latency_ms = row
                    .settled_at
                    .map(|settled| (settled - row.admitted_at).num_milliseconds().max(0))
                    .unwrap_or(0);
                LedgerRow {
                    id: row.id,
                    occurred_at: row.admitted_at,
                    app_name: row.app_id,
                    project_id: row.project,
                    issue_id: row.issue_id,
                    agent_id: row.agent_id,
                    session_id: row.session_id,
                    provider: row.provider,
                    model: row.model,
                    account_id: row.account_id,
                    track: row.track,
                    modality: row.modality,
                    input_tokens: u64_to_i64(row.usage.input_tokens),
                    output_tokens: u64_to_i64(row.usage.output_tokens),
                    cached_tokens: u64_to_i64(row.usage.cache_read_tokens),
                    cost_usd_micros: row.cost_usd_micros.unwrap_or(0),
                    status_code: row.status_code.unwrap_or(0),
                    latency_ms,
                }
            })
            .collect();
        let next = if has_more {
            rows.last().map(|row| LedgerCursor {
                occurred_at: row.occurred_at,
                id: row.id,
            })
        } else {
            None
        };
        Ok(LedgerPage { rows, next })
    }

    async fn daily_cap_usage(
        &self,
        app_name: &str,
        now: chrono::DateTime<Utc>,
    ) -> Result<Option<(i64, i64)>, AdminError> {
        let daily = self
            .store
            .daily_usage(app_name, gateway_metering::IctDay::of(now))
            .await?;
        let total = daily.total();
        Ok(Some((total.tokens, total.usd_micros)))
    }
}

/// [`RunawayControl`] backed by `gateway-metering`'s [`CircuitBreaker`].
pub struct MeteringRunaway {
    breaker: CircuitBreaker,
}

impl MeteringRunaway {
    pub fn new(breaker: CircuitBreaker) -> Self {
        Self { breaker }
    }
}

const MAX_BREAKER_LIST: u32 = 500;

fn status_to_record(status: ScopeStatus) -> BreakerRecord {
    let (tripped_until, reason) = match status.circuit {
        Some(circuit) => (Some(circuit.open_until), Some(circuit.to_string())),
        None => (None, None),
    };
    BreakerRecord {
        scope_key: status.scope_key,
        app_name: Some(status.scope.app_id),
        tripped_until,
        reason,
        window_start: status.window_start,
        request_count: u64_to_i64(status.figures.turns),
        token_count: u64_to_i64(status.figures.tokens),
        error_streak: u64_to_i64(status.figures.failed_turns),
        updated_at: status.updated_at,
    }
}

#[async_trait]
impl RunawayControl for MeteringRunaway {
    async fn list_breakers(&self) -> Result<Vec<BreakerRecord>, AdminError> {
        let now = Utc::now();
        // Prioritize tripped (`stopped: true`) breakers first so callers cannot push open
        // breakers off the list by creating >500 idle session names.
        let tripped = self
            .breaker
            .scopes(
                &ScopeFilter {
                    app_id: None,
                    stopped: true,
                },
                None,
                MAX_BREAKER_LIST,
                now,
            )
            .await?;
        let limit = MAX_BREAKER_LIST as usize;
        let mut records: Vec<BreakerRecord> = tripped.into_iter().map(status_to_record).collect();
        if records.len() < limit {
            let mut seen: std::collections::HashSet<String> =
                records.iter().map(|r| r.scope_key.clone()).collect();
            let all = self
                .breaker
                .scopes(&ScopeFilter::default(), None, MAX_BREAKER_LIST, now)
                .await?;
            for status in all {
                if records.len() >= limit {
                    break;
                }
                let record = status_to_record(status);
                if seen.insert(record.scope_key.clone()) {
                    records.push(record);
                }
            }
        }
        Ok(records)
    }

    async fn blocking_breaker(
        &self,
        app_name: &str,
        session_id: Option<&str>,
    ) -> Result<Option<BreakerRecord>, AdminError> {
        let now = Utc::now();
        let scope = Scope {
            app_id: app_name.to_string(),
            session_id: session_id.map(str::to_string),
            agent_id: None,
        };
        match self.breaker.check(&scope, now).await {
            Ok(()) => Ok(None),
            Err(MeteringError::Refused(refusal)) => match *refusal {
                Refusal::RunawayCircuitOpen {
                    scope: open_scope,
                    circuit,
                } => Ok(Some(BreakerRecord {
                    scope_key: open_scope.key(),
                    app_name: Some(open_scope.app_id),
                    tripped_until: Some(circuit.open_until),
                    reason: Some(circuit.to_string()),
                    window_start: circuit.opened_at,
                    request_count: 0,
                    token_count: 0,
                    error_streak: 0,
                    updated_at: circuit.opened_at,
                })),
                _ => Ok(None),
            },
            Err(MeteringError::Store(err)) => Err(AdminError::from(err)),
        }
    }

    async fn trip_breaker(
        &self,
        scope_key: &str,
        duration_secs: u64,
        reason: Option<&str>,
    ) -> Result<BreakerRecord, AdminError> {
        let scope = Scope::from_key(scope_key).ok_or_else(|| {
            AdminError::invalid(
                "scope_key must be app, app~session, app~~agent, or app~session~agent",
            )
        })?;
        let now = Utc::now();
        let open_until = now + TimeDelta::seconds(i64::try_from(duration_secs).unwrap_or(300));
        self.breaker
            .trip_with_reason(&scope, Some(open_until), reason.map(str::to_string), now)
            .await?;
        let display_reason = reason
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| "an administrator stopped it".to_string());
        Ok(BreakerRecord {
            scope_key: scope.key(),
            app_name: Some(scope.app_id),
            tripped_until: Some(open_until),
            reason: Some(display_reason),
            window_start: now,
            request_count: 0,
            token_count: 0,
            error_streak: 0,
            updated_at: now,
        })
    }

    async fn reset_breaker(&self, scope_key: &str) -> Result<bool, AdminError> {
        let Some(scope) = Scope::from_key(scope_key) else {
            return Ok(false);
        };
        let now = Utc::now();
        Ok(self.breaker.reset(&scope, None, now).await?)
    }
}

/// [`EfficiencyControl`] backed by `gateway-metering`'s [`LedgerStore`] and [`EfficiencyOutcomeStore`].
pub struct MeteringEfficiency {
    ledger: Arc<dyn LedgerStore>,
    outcomes: Arc<dyn EfficiencyOutcomeStore>,
    config: EfficiencyConfig,
    metrics: Option<Arc<MetricsRegistry>>,
}

impl MeteringEfficiency {
    pub fn new(
        ledger: Arc<dyn LedgerStore>,
        outcomes: Arc<dyn EfficiencyOutcomeStore>,
        config: EfficiencyConfig,
    ) -> Self {
        Self {
            ledger,
            outcomes,
            config,
            metrics: None,
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<MetricsRegistry>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn config(&self) -> &EfficiencyConfig {
        &self.config
    }
}

#[async_trait]
impl EfficiencyControl for MeteringEfficiency {
    fn default_window_days(&self) -> u32 {
        self.config.default_window_days
    }

    async fn record_outcome(
        &self,
        outcome: &NewEfficiencyOutcome,
    ) -> Result<EfficiencyOutcomeRecord, AdminError> {
        let normalized = outcome
            .validate_and_normalize()
            .map_err(|err| AdminError::invalid(err.to_string()))?;
        let record = self.outcomes.record_outcome(&normalized).await?;
        if let Some(metrics) = &self.metrics {
            metrics.record_efficiency_outcome(record.outcome.as_str());
        }
        Ok(record)
    }

    async fn scores(
        &self,
        query: &EfficiencyQuery,
    ) -> Result<EfficiencyScoresResponse, AdminError> {
        if query.since >= query.until {
            return Err(AdminError::invalid(
                "the start time (since) must be before the end time (until)",
            ));
        }
        let mut matches = BTreeMap::new();
        if let Some(app_id) = &query.app_id {
            matches.insert(Dimension::AppId, app_id.clone());
        }
        if let Some(provider) = &query.provider {
            matches.insert(Dimension::Provider, provider.clone());
        }
        if let Some(model) = &query.model {
            matches.insert(Dimension::Model, model.clone());
        }
        if let Some(project) = &query.project {
            matches.insert(Dimension::Project, project.clone());
        }
        let ledger_filter = MeteringFilter {
            since: Some(query.since),
            until: Some(query.until),
            matches,
        };
        let outcome_filter = EfficiencyOutcomeFilter {
            since: Some(query.since),
            until: Some(query.until),
            app_id: query.app_id.clone(),
            provider: query.provider.clone(),
            model: query.model.clone(),
            project: query.project.clone(),
            task_type: query.task_type.clone(),
        };
        let ledger_rows = self
            .ledger
            .rows(&ledger_filter, None, MAX_EFFICIENCY_LEDGER_ROWS)
            .await?;
        let outcomes = self
            .outcomes
            .list_outcomes(&outcome_filter, MAX_EFFICIENCY_OUTCOME_ROWS)
            .await?;
        let query_owned = query.clone();
        let config_owned = self.config;
        tokio::task::spawn_blocking(move || {
            compute_efficiency_scores(&ledger_rows, &outcomes, &query_owned, &config_owned)
        })
        .await
        .map_err(|err| AdminError::Backend(format!("efficiency score computation failed: {err}")))
    }
}
