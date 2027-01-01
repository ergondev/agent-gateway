//! Weighted efficiency score combining quality, cost, and speed metrics for `agent-router`.
//!
//! All scores are deterministic, finite, and bounded in `[0.0, 1.0]`.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use chrono::{DateTime, Datelike, TimeDelta, Utc};
use gateway_core::{
    sanitize_attribution_value, validate_app_name, EfficiencyConfig, EfficiencyWeights,
    MAX_ATTRIBUTION_LEN,
};
use gateway_store::StoreError;
use serde::{Deserialize, Serialize};

use crate::report::LedgerRow;

/// Maximum length for `task_type` and `provider`/`model` identifiers on efficiency outcomes.
pub const MAX_EFFICIENCY_FIELD_LEN: usize = MAX_ATTRIBUTION_LEN;
/// Maximum allowed `rework_count` to guard against pathological counters.
pub const MAX_REWORK_COUNT: i32 = 10_000;
/// Maximum ledger rows scanned when computing efficiency rollups in one query.
pub const MAX_EFFICIENCY_LEDGER_ROWS: u32 = 50_000;
/// Maximum outcome rows returned when computing efficiency rollups in one query.
pub const MAX_EFFICIENCY_OUTCOME_ROWS: u32 = 50_000;
/// Maximum time span allowed for a single efficiency scores query (90 days).
pub const MAX_EFFICIENCY_WINDOW_DAYS: i64 = 90;
/// Default maximum number of score groups returned in one response.
pub const DEFAULT_EFFICIENCY_LIMIT: usize = 200;
/// Hard cap on the number of score groups returned in one response.
pub const MAX_EFFICIENCY_LIMIT: usize = 1_000;
/// Maximum allowed future skew for `recorded_at` (5 minutes).
pub const MAX_RECORDED_AT_FUTURE_SECS: i64 = 300;
/// Maximum allowed age for `recorded_at` (365 days).
pub const MAX_RECORDED_AT_PAST_DAYS: i64 = 365;
/// Generic error message returned for both missing and cross-app `ledger_id` references
/// to prevent an existence oracle.
pub const INVALID_LEDGER_ID_MESSAGE: &str = "invalid ledger_id";

/// Verification or quality outcome attached to a turn, session, issue, or provider/model pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    Passed,
    Failed,
    Partial,
    Aborted,
}

impl VerificationOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Partial => "partial",
            Self::Aborted => "aborted",
        }
    }

    /// Default quality score when no explicit `verification_score` is supplied.
    pub fn default_score(self) -> f64 {
        match self {
            Self::Passed => 1.0,
            Self::Partial => 0.5,
            Self::Failed | Self::Aborted => 0.0,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "passed" => Some(Self::Passed),
            "failed" => Some(Self::Failed),
            "partial" => Some(Self::Partial),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Source of the `quality_score` reported for a rollup group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualitySource {
    Verification,
    SettlementFallback,
    Mixed,
}

impl QualitySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verification => "verification",
            Self::SettlementFallback => "settlement_fallback",
            Self::Mixed => "mixed",
        }
    }
}

/// Dimensions by which efficiency scores can be grouped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EfficiencyGroupBy {
    Provider,
    Model,
    Project,
    App,
    TaskType,
}

impl EfficiencyGroupBy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Model => "model",
            Self::Project => "project",
            Self::App => "app",
            Self::TaskType => "task_type",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "provider" => Some(Self::Provider),
            "model" => Some(Self::Model),
            "project" => Some(Self::Project),
            "app" | "app_id" => Some(Self::App),
            "task_type" => Some(Self::TaskType),
            _ => None,
        }
    }
}

/// Validation error for an efficiency outcome submission or query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfficiencyValidationError {
    pub field: &'static str,
    pub message: String,
}

impl EfficiencyValidationError {
    fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for EfficiencyValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for EfficiencyValidationError {}

/// A new verification/quality outcome to persist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewEfficiencyOutcome {
    pub ledger_id: Option<i64>,
    pub app_id: String,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub model: String,
    pub task_type: Option<String>,
    pub outcome: VerificationOutcome,
    pub verification_score: Option<f64>,
    pub rework_count: i32,
    pub recorded_at: DateTime<Utc>,
}

impl NewEfficiencyOutcome {
    /// Validates and normalizes identifiers, score bounds (`0.0..=1.0`, no NaN/Inf),
    /// non-negative counters, and `recorded_at` bounds relative to `Utc::now()`.
    pub fn validate_and_normalize(&self) -> Result<Self, EfficiencyValidationError> {
        self.validate_and_normalize_at(Utc::now())
    }

    /// Validates and normalizes fields using an explicit reference timestamp.
    pub fn validate_and_normalize_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Self, EfficiencyValidationError> {
        let app_id = validate_app_name(&self.app_id)
            .map_err(|err| EfficiencyValidationError::new("app_id", err.to_string()))?
            .to_string();
        let provider = normalize_required_ident("provider", &self.provider)?;
        let model = normalize_model_name(&self.model)?;
        let project = normalize_optional_ident("project", self.project.as_deref())?;
        let issue_id = normalize_optional_ident("issue_id", self.issue_id.as_deref())?;
        let session_id = normalize_optional_ident("session_id", self.session_id.as_deref())?;
        let task_type = normalize_optional_ident("task_type", self.task_type.as_deref())?;
        if let Some(ledger_id) = self.ledger_id {
            if ledger_id <= 0 {
                return Err(EfficiencyValidationError::new(
                    "ledger_id",
                    "must be a positive integer",
                ));
            }
        }
        if let Some(score) = self.verification_score {
            if !score.is_finite() || !(0.0..=1.0).contains(&score) {
                return Err(EfficiencyValidationError::new(
                    "verification_score",
                    "must be finite and within 0.0..=1.0",
                ));
            }
        }
        if self.rework_count < 0 || self.rework_count > MAX_REWORK_COUNT {
            return Err(EfficiencyValidationError::new(
                "rework_count",
                format!("must be between 0 and {MAX_REWORK_COUNT}"),
            ));
        }
        if !(1..=9999).contains(&self.recorded_at.year()) {
            return Err(EfficiencyValidationError::new(
                "recorded_at",
                "must be in the years 0001 to 9999",
            ));
        }
        let max_future = now + TimeDelta::seconds(MAX_RECORDED_AT_FUTURE_SECS);
        let max_past = now - TimeDelta::days(MAX_RECORDED_AT_PAST_DAYS);
        if self.recorded_at > max_future {
            return Err(EfficiencyValidationError::new(
                "recorded_at",
                format!(
                    "must not be more than {MAX_RECORDED_AT_FUTURE_SECS} seconds in the future"
                ),
            ));
        }
        if self.recorded_at < max_past {
            return Err(EfficiencyValidationError::new(
                "recorded_at",
                format!("must not be older than {MAX_RECORDED_AT_PAST_DAYS} days"),
            ));
        }
        Ok(Self {
            ledger_id: self.ledger_id,
            app_id,
            project,
            issue_id,
            session_id,
            provider,
            model,
            task_type,
            outcome: self.outcome,
            verification_score: self.verification_score,
            rework_count: self.rework_count,
            recorded_at: self.recorded_at,
        })
    }

    /// Validates identifiers, score bounds (`0.0..=1.0`, no NaN/Inf), non-negative counters,
    /// and `recorded_at` bounds.
    pub fn validate(&self) -> Result<(), EfficiencyValidationError> {
        self.validate_and_normalize().map(|_| ())
    }
}

/// Persisted verification/quality outcome row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EfficiencyOutcomeRecord {
    pub id: i64,
    pub ledger_id: Option<i64>,
    pub app_id: String,
    pub project: Option<String>,
    pub issue_id: Option<String>,
    pub session_id: Option<String>,
    pub provider: String,
    pub model: String,
    pub task_type: Option<String>,
    pub outcome: VerificationOutcome,
    pub verification_score: Option<f64>,
    pub rework_count: i32,
    pub recorded_at: DateTime<Utc>,
}

/// Filter for reading persisted efficiency outcomes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EfficiencyOutcomeFilter {
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub app_id: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub project: Option<String>,
    pub task_type: Option<String>,
}

impl EfficiencyOutcomeFilter {
    pub fn accepts(&self, row: &EfficiencyOutcomeRecord) -> bool {
        self.since.is_none_or(|since| row.recorded_at >= since)
            && self.until.is_none_or(|until| row.recorded_at < until)
            && self.app_id.as_deref().is_none_or(|v| row.app_id == v)
            && self.provider.as_deref().is_none_or(|v| row.provider == v)
            && self.model.as_deref().is_none_or(|v| row.model == v)
            && self
                .project
                .as_deref()
                .is_none_or(|v| row.project.as_deref() == Some(v))
            && self
                .task_type
                .as_deref()
                .is_none_or(|v| row.task_type.as_deref() == Some(v))
    }
}

/// Storage trait for `efficiency_outcomes` (Postgres and in-memory parity).
#[async_trait]
pub trait EfficiencyOutcomeStore: Send + Sync {
    async fn record_outcome(
        &self,
        outcome: &NewEfficiencyOutcome,
    ) -> Result<EfficiencyOutcomeRecord, StoreError>;

    async fn list_outcomes(
        &self,
        filter: &EfficiencyOutcomeFilter,
        limit: u32,
    ) -> Result<Vec<EfficiencyOutcomeRecord>, StoreError>;
}

/// Time window returned in efficiency score responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfficiencyWindow {
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
}

/// Resolves and validates a `since`/`until` time window for efficiency score queries.
///
/// Enforces RFC 3339 years `1..=9999` (preventing calendar arithmetic panics), `since < until`,
/// and a maximum span of [`MAX_EFFICIENCY_WINDOW_DAYS`] days.
pub fn resolve_efficiency_window(
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    default_window_days: u32,
) -> Result<EfficiencyWindow, EfficiencyValidationError> {
    if [since, until]
        .iter()
        .flatten()
        .any(|at| !(1..=9999).contains(&at.year()))
    {
        return Err(EfficiencyValidationError::new(
            "window",
            "since and until must be in the years 0001 to 9999",
        ));
    }
    let resolved_until = until.unwrap_or(now);
    let default_days = i64::from(default_window_days.max(1)).min(MAX_EFFICIENCY_WINDOW_DAYS);
    let resolved_since = since.unwrap_or_else(|| resolved_until - TimeDelta::days(default_days));
    if resolved_since >= resolved_until {
        return Err(EfficiencyValidationError::new(
            "window",
            "the start time (since) must be before the end time (until)",
        ));
    }
    if resolved_until - resolved_since > TimeDelta::days(MAX_EFFICIENCY_WINDOW_DAYS) {
        return Err(EfficiencyValidationError::new(
            "window",
            format!("the efficiency time range cannot exceed {MAX_EFFICIENCY_WINDOW_DAYS} days"),
        ));
    }
    Ok(EfficiencyWindow {
        since: resolved_since,
        until: resolved_until,
    })
}

/// Parameters controlling rollup grouping and filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfficiencyQuery {
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub group_by: BTreeSet<EfficiencyGroupBy>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub project: Option<String>,
    pub app_id: Option<String>,
    pub task_type: Option<String>,
    pub min_samples: usize,
    pub limit: usize,
}

impl EfficiencyQuery {
    pub fn default_window(now: DateTime<Utc>, default_window_days: u32) -> EfficiencyWindow {
        let days = i64::from(default_window_days.max(1)).min(MAX_EFFICIENCY_WINDOW_DAYS);
        EfficiencyWindow {
            since: now - TimeDelta::days(days),
            until: now,
        }
    }

    pub fn default_group_by() -> BTreeSet<EfficiencyGroupBy> {
        let mut set = BTreeSet::new();
        set.insert(EfficiencyGroupBy::Provider);
        set.insert(EfficiencyGroupBy::Model);
        set
    }
}

/// Per-group weighted efficiency score rollup.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EfficiencyScoreRow {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub project: Option<String>,
    pub app: Option<String>,
    pub task_type: Option<String>,
    pub efficiency_score: Option<f64>,
    /// Aligned with `ergondev/agent-router`'s `ShadowEventV1.reward_score` contract in `[0.0, 1.0]`.
    pub reward_score: Option<f64>,
    pub quality_score: f64,
    pub cost_score: Option<f64>,
    pub speed_score: Option<f64>,
    pub quality_source: QualitySource,
    pub sample_count: usize,
    pub ledger_samples: usize,
    pub outcome_samples: usize,
    pub priced_samples: usize,
    pub latency_samples: usize,
    pub avg_cost_usd_micros: Option<f64>,
    pub p50_latency_ms: Option<f64>,
    pub p95_latency_ms: Option<f64>,
    pub avg_charged_tokens: f64,
    pub success_rate: f64,
    pub verification_pass_rate: Option<f64>,
}

/// Full JSON response payload for `GET /v1/efficiency/scores` and `GET /v1/admin/efficiency/scores`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EfficiencyScoresResponse {
    pub window: EfficiencyWindow,
    pub weights: EfficiencyWeights,
    pub truncated: bool,
    pub scores: Vec<EfficiencyScoreRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GroupKey {
    provider: Option<String>,
    model: Option<String>,
    project: Option<String>,
    app: Option<String>,
    task_type: Option<String>,
}

#[derive(Default)]
struct GroupAccumulator {
    settled_turns: usize,
    successful_turns: usize,
    priced_turns: usize,
    total_cost_usd_micros: f64,
    total_charged_tokens: f64,
    latencies_ms: Vec<f64>,
    outcomes: Vec<(f64, bool)>,
}

/// Computes normalized inverse score `1.0 / (1.0 + value / reference)` bounded in `[0.0, 1.0]`.
pub fn inverse_normalized_score(value: f64, reference: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        return 1.0;
    }
    if !reference.is_finite() || reference <= 0.0 {
        return 0.0;
    }
    (1.0 / (1.0 + value / reference)).clamp(0.0, 1.0)
}

/// Computes quality score for one recorded verification outcome with rework penalty.
pub fn outcome_quality_score(outcome: &EfficiencyOutcomeRecord, rework_penalty: f64) -> f64 {
    let base = outcome
        .verification_score
        .unwrap_or_else(|| outcome.outcome.default_score());
    let safe_base = if base.is_finite() {
        base.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let penalty_rate = if rework_penalty.is_finite() {
        rework_penalty.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let penalty = f64::from(outcome.rework_count.max(0)) * penalty_rate;
    (safe_base - penalty).clamp(0.0, 1.0)
}

/// Computes percentile using nearest-rank interpolation over a non-empty sorted slice.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p * (sorted.len() as f64 - 1.0)).round() as usize).min(sorted.len() - 1);
    sorted[idx]
}

fn build_group_key_from_ledger(
    row: &LedgerRow,
    group_by: &BTreeSet<EfficiencyGroupBy>,
) -> GroupKey {
    GroupKey {
        provider: group_by
            .contains(&EfficiencyGroupBy::Provider)
            .then(|| row.provider.clone()),
        model: group_by
            .contains(&EfficiencyGroupBy::Model)
            .then(|| row.model.clone()),
        project: group_by
            .contains(&EfficiencyGroupBy::Project)
            .then(|| row.project.clone())
            .flatten(),
        app: group_by
            .contains(&EfficiencyGroupBy::App)
            .then(|| row.app_id.clone()),
        task_type: None,
    }
}

fn build_group_key_from_outcome(
    row: &EfficiencyOutcomeRecord,
    group_by: &BTreeSet<EfficiencyGroupBy>,
) -> GroupKey {
    GroupKey {
        provider: group_by
            .contains(&EfficiencyGroupBy::Provider)
            .then(|| row.provider.clone()),
        model: group_by
            .contains(&EfficiencyGroupBy::Model)
            .then(|| row.model.clone()),
        project: group_by
            .contains(&EfficiencyGroupBy::Project)
            .then(|| row.project.clone())
            .flatten(),
        app: group_by
            .contains(&EfficiencyGroupBy::App)
            .then(|| row.app_id.clone()),
        task_type: group_by
            .contains(&EfficiencyGroupBy::TaskType)
            .then(|| row.task_type.clone())
            .flatten(),
    }
}

/// Computes weighted efficiency scores across settled ledger rows and verification outcomes.
///
/// The returned list is sorted by `efficiency_score` descending (with `None` ranked after scored
/// groups and deterministic tie-breaking on sample count and group key).
pub fn compute_efficiency_scores(
    ledger_rows: &[LedgerRow],
    outcomes: &[EfficiencyOutcomeRecord],
    query: &EfficiencyQuery,
    config: &EfficiencyConfig,
) -> EfficiencyScoresResponse {
    let mut truncated = ledger_rows.len() >= MAX_EFFICIENCY_LEDGER_ROWS as usize
        || outcomes.len() >= MAX_EFFICIENCY_OUTCOME_ROWS as usize;

    let mut groups: BTreeMap<GroupKey, GroupAccumulator> = BTreeMap::new();
    let ledger_by_id: BTreeMap<i64, &LedgerRow> = ledger_rows
        .iter()
        .filter(|row| row.settled_at.is_some())
        .map(|row| (row.id, row))
        .collect();

    // Build ledger_id -> task_type whenever we either group by or filter on task_type.
    // Always verify matching app_id so outcomes cannot cross-attribute another app's ledger row.
    let need_task_type =
        query.group_by.contains(&EfficiencyGroupBy::TaskType) || query.task_type.is_some();
    let mut ledger_task_type: BTreeMap<i64, String> = BTreeMap::new();
    if need_task_type {
        for outcome in outcomes {
            if let (Some(lid), Some(tt)) = (outcome.ledger_id, outcome.task_type.as_deref()) {
                if let Some(row) = ledger_by_id.get(&lid) {
                    if row.app_id == outcome.app_id {
                        ledger_task_type
                            .entry(lid)
                            .or_insert_with(|| tt.to_string());
                    }
                }
            }
        }
    }

    for row in ledger_rows {
        let Some(settled_at) = row.settled_at else {
            continue;
        };
        if row.admitted_at < query.since || row.admitted_at >= query.until {
            continue;
        }
        if query.provider.as_deref().is_some_and(|v| row.provider != v) {
            continue;
        }
        if query.model.as_deref().is_some_and(|v| row.model != v) {
            continue;
        }
        if query
            .project
            .as_deref()
            .is_some_and(|v| row.project.as_deref() != Some(v))
        {
            continue;
        }
        if query.app_id.as_deref().is_some_and(|v| row.app_id != v) {
            continue;
        }

        let row_task_type = if need_task_type {
            ledger_task_type.get(&row.id).cloned()
        } else {
            None
        };
        if query
            .task_type
            .as_deref()
            .is_some_and(|v| row_task_type.as_deref() != Some(v))
        {
            continue;
        }

        let mut key = build_group_key_from_ledger(row, &query.group_by);
        if query.group_by.contains(&EfficiencyGroupBy::TaskType) {
            key.task_type = row_task_type;
        }

        let acc = groups.entry(key).or_default();
        acc.settled_turns += 1;
        if row
            .status_code
            .is_some_and(|code| (200..300).contains(&code))
        {
            acc.successful_turns += 1;
        }
        if !row.unpriced {
            if let Some(cost) = row.cost_usd_micros {
                acc.priced_turns += 1;
                acc.total_cost_usd_micros += cost.max(0) as f64;
            }
        }
        acc.total_charged_tokens += row.charged_tokens.max(0) as f64;
        let latency_ms = (settled_at - row.admitted_at).num_milliseconds().max(0) as f64;
        acc.latencies_ms.push(latency_ms);
    }

    for outcome in outcomes {
        if outcome.recorded_at < query.since || outcome.recorded_at >= query.until {
            continue;
        }
        if query
            .provider
            .as_deref()
            .is_some_and(|v| outcome.provider != v)
        {
            continue;
        }
        if query.model.as_deref().is_some_and(|v| outcome.model != v) {
            continue;
        }
        if query
            .project
            .as_deref()
            .is_some_and(|v| outcome.project.as_deref() != Some(v))
        {
            continue;
        }
        if query.app_id.as_deref().is_some_and(|v| outcome.app_id != v) {
            continue;
        }
        if query
            .task_type
            .as_deref()
            .is_some_and(|v| outcome.task_type.as_deref() != Some(v))
        {
            continue;
        }

        let mut key = build_group_key_from_outcome(outcome, &query.group_by);
        // Prefer linked ledger row's final provider/model when present and app_id matches (handles failovers).
        if let Some(lid) = outcome.ledger_id {
            if let Some(row) = ledger_by_id.get(&lid) {
                if row.app_id != outcome.app_id {
                    continue;
                }
                if query.group_by.contains(&EfficiencyGroupBy::Provider) {
                    key.provider = Some(row.provider.clone());
                }
                if query.group_by.contains(&EfficiencyGroupBy::Model) {
                    key.model = Some(row.model.clone());
                }
            }
        }
        let acc = groups.entry(key).or_default();
        let score = outcome_quality_score(outcome, config.rework_penalty);
        let passed = outcome.outcome == VerificationOutcome::Passed;
        acc.outcomes.push((score, passed));
    }

    let ref_cost = config.reference_cost_usd_micros as f64;
    let ref_latency = config.reference_latency_ms as f64;
    let weights = config.weights;

    let mut scores = Vec::new();
    for (key, mut acc) in groups {
        let ledger_samples = acc.settled_turns;
        let outcome_samples = acc.outcomes.len();
        let sample_count = ledger_samples.max(outcome_samples);
        // Filter min_samples on actual metered turns, never self-reported outcomes alone.
        if ledger_samples < query.min_samples {
            continue;
        }

        let avg_cost_usd_micros =
            (acc.priced_turns > 0).then_some(acc.total_cost_usd_micros / acc.priced_turns as f64);
        let avg_charged_tokens = if ledger_samples > 0 {
            acc.total_charged_tokens / ledger_samples as f64
        } else {
            0.0
        };
        acc.latencies_ms
            .sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let latency_samples = acc.latencies_ms.len();
        let p50_latency_ms = (latency_samples > 0).then(|| percentile(&acc.latencies_ms, 0.50));
        let p95_latency_ms = (latency_samples > 0).then(|| percentile(&acc.latencies_ms, 0.95));

        let success_rate = if ledger_samples > 0 {
            (acc.successful_turns as f64 / ledger_samples as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };

        let verification_pass_rate = if outcome_samples > 0 {
            let passed = acc.outcomes.iter().filter(|(_, p)| *p).count();
            Some((passed as f64 / outcome_samples as f64).clamp(0.0, 1.0))
        } else {
            None
        };

        let (quality_score, quality_source) = if outcome_samples == 0 {
            (success_rate, QualitySource::SettlementFallback)
        } else if ledger_samples == 0 || outcome_samples >= ledger_samples {
            let mean = acc.outcomes.iter().map(|(s, _)| *s).sum::<f64>() / outcome_samples as f64;
            (mean.clamp(0.0, 1.0), QualitySource::Verification)
        } else {
            // Mix explicit verification outcomes with settlement fallback for uncovered turns.
            let verified_sum = acc.outcomes.iter().map(|(s, _)| *s).sum::<f64>();
            let uncovered = ledger_samples - outcome_samples;
            let blended = (verified_sum + uncovered as f64 * success_rate) / ledger_samples as f64;
            (blended.clamp(0.0, 1.0), QualitySource::Mixed)
        };

        let cost_score =
            avg_cost_usd_micros.map(|avg_cost| inverse_normalized_score(avg_cost, ref_cost));
        let speed_score =
            p50_latency_ms.map(|p50_ms| inverse_normalized_score(p50_ms, ref_latency));

        // Never default missing cost/speed telemetry to 1.0. Groups with zero metered ledger
        // turns have no efficiency_score at all; otherwise re-normalize only available weights.
        let efficiency_score = if ledger_samples == 0 {
            None
        } else {
            let mut weight_sum = weights.quality;
            let mut weighted_total = weights.quality * quality_score;
            if let Some(cs) = cost_score {
                weight_sum += weights.cost;
                weighted_total += weights.cost * cs;
            }
            if let Some(ss) = speed_score {
                weight_sum += weights.speed;
                weighted_total += weights.speed * ss;
            }
            (weight_sum > 0.0).then(|| (weighted_total / weight_sum).clamp(0.0, 1.0))
        };

        scores.push(EfficiencyScoreRow {
            provider: key.provider,
            model: key.model,
            project: key.project,
            app: key.app,
            task_type: key.task_type,
            efficiency_score,
            reward_score: efficiency_score,
            quality_score,
            cost_score,
            speed_score,
            quality_source,
            sample_count,
            ledger_samples,
            outcome_samples,
            priced_samples: acc.priced_turns,
            latency_samples,
            avg_cost_usd_micros,
            p50_latency_ms,
            p95_latency_ms,
            avg_charged_tokens,
            success_rate,
            verification_pass_rate,
        });
    }

    scores.sort_by(|a, b| {
        match (a.efficiency_score, b.efficiency_score) {
            (Some(sa), Some(sb)) => sb
                .partial_cmp(&sa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.ledger_samples.cmp(&a.ledger_samples))
                .then_with(|| b.sample_count.cmp(&a.sample_count)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => b
                .ledger_samples
                .cmp(&a.ledger_samples)
                .then_with(|| b.sample_count.cmp(&a.sample_count)),
        }
        .then_with(|| a.provider.cmp(&b.provider))
        .then_with(|| a.model.cmp(&b.model))
        .then_with(|| a.project.cmp(&b.project))
        .then_with(|| a.app.cmp(&b.app))
        .then_with(|| a.task_type.cmp(&b.task_type))
    });

    let effective_limit = if query.limit == 0 {
        DEFAULT_EFFICIENCY_LIMIT
    } else {
        query.limit.min(MAX_EFFICIENCY_LIMIT)
    };
    if scores.len() > effective_limit {
        truncated = true;
        scores.truncate(effective_limit);
    }

    EfficiencyScoresResponse {
        window: EfficiencyWindow {
            since: query.since,
            until: query.until,
        },
        weights,
        truncated,
        scores,
    }
}

fn normalize_model_name(value: &str) -> Result<String, EfficiencyValidationError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(EfficiencyValidationError::new("model", "must not be empty"));
    }
    if !crate::policy::is_model_name(trimmed) {
        return Err(EfficiencyValidationError::new(
            "model",
            "contains disallowed characters or invalid format",
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_required_ident(
    field: &'static str,
    value: &str,
) -> Result<String, EfficiencyValidationError> {
    sanitize_attribution_value(field, value)
        .map_err(|err| EfficiencyValidationError::new(field, err.to_string()))?
        .ok_or_else(|| EfficiencyValidationError::new(field, "must not be empty"))
}

fn normalize_optional_ident(
    field: &'static str,
    value: Option<&str>,
) -> Result<Option<String>, EfficiencyValidationError> {
    match value {
        Some(raw) => sanitize_attribution_value(field, raw)
            .map_err(|err| EfficiencyValidationError::new(field, err.to_string())),
        None => Ok(None),
    }
}
