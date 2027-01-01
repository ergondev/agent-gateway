use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, Utc};
use gateway_core::{DrainController, DrainPhase, ModelPolicyMode, ProviderKind};
use gateway_store::{AppTokenStore, UsageLedgerStore, UsageQueryFilter};

use crate::error::AdminError;
use crate::events::PoolEventBus;
use crate::model::{
    ict_date, ict_day_window, LedgerCursor, LedgerPage, Replica, ReplicaScope, UsageDimension,
    UsageFilter, UsageGroup, UsageTotals,
};
use crate::provider::{
    AdminDataProvider, EfficiencyControl, PoolDirectory, PricingControl, ReplicaSource,
    RunawayControl, TranscriptControl, UsageReader,
};

/// The production [`AdminDataProvider`]: apps and usage come from `gateway-store`.
///
/// Pools, runaway breakers, and full usage detail plug in from their own crates. Each one publishes
/// to the event bus that it shares with the provider. The in-memory backends stand in for them here.
///
/// ```
/// # use std::{sync::Arc, time::Duration};
/// # use gateway_admin::{LocalReplica, MemoryPools, MemoryRunaway, MemoryUsage, PoolEventBus, StoreAdminProvider};
/// # use gateway_core::DrainController;
/// # use gateway_store::InMemoryStore;
/// # let (app_store, usage_store) = (Arc::new(InMemoryStore::new()), Arc::new(InMemoryStore::new()));
/// # let replica = LocalReplica::new("pod-1", DrainController::new(Duration::ZERO, Duration::ZERO, 1));
/// let events = PoolEventBus::default();
/// let provider = StoreAdminProvider::new(app_store, usage_store, replica)
///     .with_events(events.clone())
///     .with_pools(Arc::new(MemoryPools::new(events.clone())))
///     .with_usage(Arc::new(MemoryUsage::default()))
///     .with_runaway(Arc::new(MemoryRunaway::new(events)));
/// ```
pub struct StoreAdminProvider {
    apps: Arc<dyn AppTokenStore>,
    usage: Arc<dyn UsageReader>,
    pools: Option<Arc<dyn PoolDirectory>>,
    runaway: Option<Arc<dyn RunawayControl>>,
    pricing: Option<Arc<dyn PricingControl>>,
    transcripts: Option<Arc<dyn TranscriptControl>>,
    efficiency: Option<Arc<dyn EfficiencyControl>>,
    replicas: Arc<dyn ReplicaSource>,
    events: PoolEventBus,
    allowed_providers: Vec<ProviderKind>,
    deny_by_default_models: bool,
}

impl StoreAdminProvider {
    pub fn new(
        apps: Arc<dyn AppTokenStore>,
        usage: Arc<dyn UsageLedgerStore>,
        replicas: impl ReplicaSource + 'static,
    ) -> Self {
        Self {
            apps,
            usage: Arc::new(StoreUsage::new(usage)),
            pools: None,
            runaway: None,
            pricing: None,
            transcripts: None,
            efficiency: None,
            replicas: Arc::new(replicas),
            events: PoolEventBus::default(),
            allowed_providers: Vec::new(),
            deny_by_default_models: false,
        }
    }

    /// Applies the same gateway-wide L2 (`allowed_providers`) and L3 (`deny_by_default`) policy
    /// settings used by live proxy traffic so admin dry-run never diverges (M1).
    pub fn with_policy_defaults(
        mut self,
        allowed_providers: Vec<ProviderKind>,
        deny_by_default_models: bool,
    ) -> Self {
        self.allowed_providers = allowed_providers;
        self.deny_by_default_models = deny_by_default_models;
        self
    }

    pub fn with_pools(mut self, pools: Arc<dyn PoolDirectory>) -> Self {
        self.pools = Some(pools);
        self
    }

    /// Replaces the default usage reader, which only knows what [`UsageLedgerStore`] offers.
    pub fn with_usage(mut self, usage: Arc<dyn UsageReader>) -> Self {
        self.usage = usage;
        self
    }

    pub fn with_runaway(mut self, runaway: Arc<dyn RunawayControl>) -> Self {
        self.runaway = Some(runaway);
        self
    }

    pub fn with_pricing(mut self, pricing: Arc<dyn PricingControl>) -> Self {
        self.pricing = Some(pricing);
        self
    }

    pub fn with_transcripts(mut self, transcripts: Arc<dyn TranscriptControl>) -> Self {
        self.transcripts = Some(transcripts);
        self
    }

    pub fn with_efficiency(mut self, efficiency: Arc<dyn EfficiencyControl>) -> Self {
        self.efficiency = Some(efficiency);
        self
    }

    /// Shares the bus that the pool and metering backends publish to.
    pub fn with_events(mut self, events: PoolEventBus) -> Self {
        self.events = events;
        self
    }
}

impl AdminDataProvider for StoreAdminProvider {
    fn apps(&self) -> &dyn AppTokenStore {
        self.apps.as_ref()
    }

    fn pools(&self) -> Option<&dyn PoolDirectory> {
        self.pools.as_deref()
    }

    fn usage(&self) -> Option<&dyn UsageReader> {
        Some(self.usage.as_ref())
    }

    fn runaway(&self) -> Option<&dyn RunawayControl> {
        self.runaway.as_deref()
    }

    fn pricing(&self) -> Option<&dyn PricingControl> {
        self.pricing.as_deref()
    }

    fn transcripts(&self) -> Option<&dyn TranscriptControl> {
        self.transcripts.as_deref()
    }

    fn efficiency(&self) -> Option<&dyn EfficiencyControl> {
        self.efficiency.as_deref()
    }

    fn replicas(&self) -> &dyn ReplicaSource {
        self.replicas.as_ref()
    }

    fn events(&self) -> &PoolEventBus {
        &self.events
    }

    fn model_allowed(
        &self,
        model_policy_mode: ModelPolicyMode,
        allowed_models: &[String],
        model: &str,
    ) -> bool {
        gateway_metering::AppPolicy {
            model_policy_mode,
            allowed_models: allowed_models.to_vec(),
            allowed_providers: self.allowed_providers.clone(),
            deny_by_default: self.deny_by_default_models,
            ..Default::default()
        }
        .allows_model(model)
    }

    fn provider_allowed(&self, provider: ProviderKind) -> bool {
        gateway_metering::AppPolicy {
            allowed_providers: self.allowed_providers.clone(),
            deny_by_default: self.deny_by_default_models,
            ..Default::default()
        }
        .allows_provider(provider)
    }
}

/// Days that one `day` breakdown may cover, because [`StoreUsage`] runs one query for each day.
const MAX_DAY_QUERIES: i64 = 366;

/// [`UsageReader`] over the rollups of [`UsageLedgerStore`].
///
/// The store sums usage by app, project, and issue only. Every other breakdown, every other
/// filter, and the ledger rows need a metering backend, so they answer `not_supported`.
///
/// The store prices voice only, so the cost here leaves out text tokens.
pub struct StoreUsage {
    store: Arc<dyn UsageLedgerStore>,
}

impl StoreUsage {
    pub fn new(store: Arc<dyn UsageLedgerStore>) -> Self {
        Self { store }
    }

    async fn rollups(
        &self,
        filter: &UsageFilter,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
        key: fn(&gateway_store::UsageSummaryRollup) -> Option<String>,
    ) -> Result<Vec<UsageGroup>, AdminError> {
        // The store includes its end time and the Admin API does not.
        let inclusive_until = match until {
            Some(at) => match at
                .checked_sub_signed(Duration::nanoseconds(1))
                .filter(|prev| prev.year() >= 1)
            {
                Some(prev) => Some(prev),
                None => return Ok(Vec::new()),
            },
            None => None,
        };
        let rows = self
            .store
            .query_usage_summary(UsageQueryFilter {
                app_name: filter.app.clone(),
                project_id: filter.project.clone(),
                issue_id: filter.issue.clone(),
                since,
                until: inclusive_until,
            })
            .await?;
        Ok(merge_groups(rows.iter().map(|row| {
            let totals = UsageTotals {
                requests: row.request_count,
                input_tokens: row.input_tokens,
                output_tokens: row.output_tokens,
                cached_tokens: row.cached_tokens,
                total_tokens: row.input_tokens.saturating_add(row.output_tokens),
                cost_usd_micros: row.voice_usd_micros,
                ..UsageTotals::default()
            };
            (key(row), totals)
        })))
    }
}

/// Adds up rows that share a key.
pub(crate) fn merge_groups(
    rows: impl Iterator<Item = (Option<String>, UsageTotals)>,
) -> Vec<UsageGroup> {
    let mut groups = std::collections::BTreeMap::<Option<String>, UsageTotals>::new();
    for (key, totals) in rows {
        groups.entry(key).or_default().add(&totals);
    }
    groups
        .into_iter()
        .map(|(key, totals)| UsageGroup { key, totals })
        .collect()
}

#[async_trait]
impl UsageReader for StoreUsage {
    async fn totals(
        &self,
        filter: &UsageFilter,
        dimension: Option<UsageDimension>,
    ) -> Result<Vec<UsageGroup>, AdminError> {
        let UsageFilter {
            agent,
            provider,
            model,
            account,
            modality,
            since,
            until,
            ..
        } = filter;
        if [agent, provider, model, account, modality]
            .iter()
            .any(|field| field.is_some())
        {
            return Err(AdminError::NotSupported(
                "this usage store filters by app, project, issue, and time only".to_string(),
            ));
        }

        let key: fn(&gateway_store::UsageSummaryRollup) -> Option<String> = match dimension {
            None => |_| None,
            Some(UsageDimension::App) => |row| Some(row.app_name.clone()),
            Some(UsageDimension::Project) => |row| row.project_id.clone(),
            Some(UsageDimension::Issue) => |row| row.issue_id.clone(),
            Some(UsageDimension::Day) => {
                let Some(since) = *since else {
                    return Err(AdminError::invalid(
                        "a breakdown by day needs a start time (since)",
                    ));
                };
                let until = until.unwrap_or_else(Utc::now);
                let first = ict_date(since);
                if (ict_date(until) - first).num_days() >= MAX_DAY_QUERIES {
                    return Err(AdminError::invalid(format!(
                        "a breakdown by day covers at most {MAX_DAY_QUERIES} days"
                    )));
                }
                let mut groups = Vec::new();
                let mut date = first;
                loop {
                    let (start, end) = ict_day_window(date);
                    if start >= until {
                        return Ok(groups);
                    }
                    let day = self
                        .rollups(filter, Some(start.max(since)), Some(end.min(until)), |_| {
                            None
                        })
                        .await?;
                    groups.extend(day.into_iter().map(|group| UsageGroup {
                        key: Some(date.to_string()),
                        ..group
                    }));
                    let Some(next) = date.succ_opt() else {
                        return Ok(groups);
                    };
                    date = next;
                }
            }
            Some(_) => {
                return Err(AdminError::NotSupported(
                    "this usage store groups by app, project, issue, and day only".to_string(),
                ));
            }
        };
        self.rollups(filter, *since, *until, key).await
    }

    async fn ledger(
        &self,
        _filter: &UsageFilter,
        _limit: usize,
        _after: Option<LedgerCursor>,
    ) -> Result<LedgerPage, AdminError> {
        Err(AdminError::NotSupported(
            "this usage store keeps totals only and cannot list single requests".to_string(),
        ))
    }
}

/// [`ReplicaSource`] for a gateway without a replica registry: it only sees itself.
pub struct LocalReplica {
    id: String,
    drain: DrainController,
    started_at: DateTime<Utc>,
}

impl LocalReplica {
    pub fn new(id: impl Into<String>, drain: DrainController) -> Self {
        Self {
            id: id.into(),
            drain,
            started_at: Utc::now(),
        }
    }
}

#[async_trait]
impl ReplicaSource for LocalReplica {
    fn is_draining(&self) -> bool {
        self.drain.phase() != DrainPhase::Serving
    }

    async fn list_replicas(&self) -> Result<(ReplicaScope, Vec<Replica>), AdminError> {
        let phase = self.drain.phase();
        let replica = Replica {
            id: self.id.clone(),
            phase: phase.as_str().to_string(),
            ready: phase.is_ready(),
            inflight_requests: self.drain.inflight_count(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: self.started_at,
        };
        Ok((ReplicaScope::Local, vec![replica]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_store::{InMemoryStore, UsageEvent};

    async fn usage_with(rows: &[(&str, i64)]) -> StoreUsage {
        let store = InMemoryStore::new();
        for (at, cost) in rows {
            let event = UsageEvent {
                app_name: "bot".to_string(),
                project_id: None,
                issue_id: None,
                agent_id: None,
                session_id: None,
                provider: "anthropic".to_string(),
                model: "m".to_string(),
                track: "direct_http".to_string(),
                input_tokens: 1,
                output_tokens: 1,
                cached_tokens: 0,
                voice_usd_micros: *cost,
                status_code: 200,
                latency_ms: 1,
                timestamp: at.parse().unwrap(),
            };
            store.record_usage(event).await.unwrap();
        }
        StoreUsage::new(Arc::new(store))
    }

    fn between(since: &str, until: &str) -> UsageFilter {
        UsageFilter {
            since: Some(since.parse().unwrap()),
            until: Some(until.parse().unwrap()),
            ..UsageFilter::default()
        }
    }

    async fn costs(usage: &StoreUsage, filter: &UsageFilter) -> Vec<(String, i64)> {
        let groups = usage
            .totals(filter, Some(UsageDimension::Day))
            .await
            .unwrap();
        let cost = |group: UsageGroup| (group.key.unwrap(), group.totals.cost_usd_micros);
        groups.into_iter().map(cost).collect()
    }

    #[tokio::test]
    async fn days_follow_ict_and_count_each_row_once() {
        let usage = usage_with(&[
            ("2026-03-01T16:59:59.999999Z", 1),
            ("2026-03-01T17:00:00Z", 10),
            ("2026-03-02T16:59:59Z", 100),
            ("2026-03-02T17:00:00Z", 1000),
        ])
        .await;
        let days = |days: &[(&str, i64)]| -> Vec<(String, i64)> {
            days.iter()
                .map(|(day, cost)| (day.to_string(), *cost))
                .collect()
        };
        let all = between("2026-03-01T00:00:00Z", "2026-03-04T00:00:00Z");
        let expected = [("2026-03-01", 1), ("2026-03-02", 110), ("2026-03-03", 1000)];
        assert_eq!(costs(&usage, &all).await, days(&expected));
        let one = between("2026-03-01T17:00:00Z", "2026-03-02T17:00:00Z");
        assert_eq!(costs(&usage, &one).await, days(&[("2026-03-02", 110)]));
        let part = between("2026-03-01T17:00:00.000001Z", "2026-03-02T16:59:59Z");
        assert_eq!(costs(&usage, &part).await, days(&[]));
    }

    #[tokio::test]
    async fn a_day_breakdown_has_limits() {
        let usage = usage_with(&[]).await;
        let day = Some(UsageDimension::Day);
        for filter in [
            UsageFilter::default(),
            between("2020-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ] {
            let result = usage.totals(&filter, day).await;
            assert!(
                matches!(result, Err(AdminError::Invalid { .. })),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn extreme_rfc3339_dates_do_not_panic() {
        let usage = usage_with(&[("9999-12-31T23:00:00Z", 42)]).await;
        // Upper bound spanning 9999-12-31 (ICT wraps into year 10000).
        let upper = between("9999-12-30T00:00:00Z", "9999-12-31T23:59:59Z");
        let groups = usage
            .totals(&upper, Some(UsageDimension::Day))
            .await
            .expect("upper bound must not panic");
        assert!(
            groups.iter().any(|g| g.totals.cost_usd_micros == 42),
            "{groups:?}"
        );

        // Lower bound at 0001-01-01T00:00:00Z must not underflow into year 0.
        let lower = UsageFilter {
            until: Some("0001-01-01T00:00:00Z".parse().unwrap()),
            ..UsageFilter::default()
        };
        let empty = usage
            .totals(&lower, None)
            .await
            .expect("lower bound must not panic");
        assert!(empty.is_empty(), "{empty:?}");
    }
}
