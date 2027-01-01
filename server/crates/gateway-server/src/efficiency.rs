//! App-authenticated HTTP routes for recording verification outcomes and querying weighted
//! efficiency scores (`/v1/efficiency/outcomes` and `/v1/efficiency/scores`).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, Weak};

use axum::extract::{DefaultBodyLimit, Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use gateway_core::RequestAttribution;
use gateway_metering::{
    compute_efficiency_scores, resolve_efficiency_window, EfficiencyGroupBy,
    EfficiencyOutcomeFilter, EfficiencyQuery, NewEfficiencyOutcome, UsageFilter,
    VerificationOutcome, DEFAULT_EFFICIENCY_LIMIT, MAX_EFFICIENCY_LEDGER_ROWS,
    MAX_EFFICIENCY_LIMIT, MAX_EFFICIENCY_OUTCOME_ROWS,
};
use gateway_store::StoreError;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{AppState, AuthenticatedApp};

/// Body size limit for `POST /v1/efficiency/outcomes` (16 KiB).
const EFFICIENCY_OUTCOME_MAX_BODY_BYTES: usize = 16 * 1024;
/// Maximum total concurrent app-authenticated efficiency DB operations (both outcome writes and
/// score reads). Kept strictly below the 4-connection report pool so app traffic can never starve
/// Admin API reports.
const EFFICIENCY_GLOBAL_MAX_CONCURRENT: usize = 2;
/// Maximum concurrent efficiency DB operations per app so a single noisy app cannot exhaust the
/// global budget and trigger 429s for other apps.
const EFFICIENCY_PER_APP_MAX_CONCURRENT: usize = 1;

#[derive(Clone)]
struct EfficiencyConcurrencyLimit {
    global: Arc<Semaphore>,
    per_app: Arc<Mutex<HashMap<String, Weak<Semaphore>>>>,
}

impl EfficiencyConcurrencyLimit {
    fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(EFFICIENCY_GLOBAL_MAX_CONCURRENT)),
            per_app: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn try_acquire(&self, app_name: &str) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let app_sem = {
            let mut map = self.per_app.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() > 256 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            if let Some(existing) = map.get(app_name).and_then(Weak::upgrade) {
                existing
            } else {
                let sem = Arc::new(Semaphore::new(EFFICIENCY_PER_APP_MAX_CONCURRENT));
                map.insert(app_name.to_string(), Arc::downgrade(&sem));
                sem
            }
        };
        let app_permit = app_sem.try_acquire_owned().ok()?;
        let global_permit = self.global.clone().try_acquire_owned().ok()?;
        Some((app_permit, global_permit))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordOutcomeBody {
    #[serde(default)]
    ledger_id: Option<i64>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    issue_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    provider: String,
    model: String,
    #[serde(default)]
    task_type: Option<String>,
    outcome: String,
    #[serde(default)]
    verification_score: Option<f64>,
    #[serde(default)]
    rework_count: i32,
    #[serde(default)]
    recorded_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EfficiencyScoresParams {
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    group_by: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    project: Option<String>,
    task_type: Option<String>,
    min_samples: Option<usize>,
    limit: Option<usize>,
}

pub fn efficiency_router() -> Router<AppState> {
    let limiter = EfficiencyConcurrencyLimit::new();
    Router::new()
        .route(
            "/v1/efficiency/outcomes",
            post(record_outcome).layer(DefaultBodyLimit::max(EFFICIENCY_OUTCOME_MAX_BODY_BYTES)),
        )
        .route("/v1/efficiency/scores", get(get_scores))
        .layer(Extension(limiter))
}

fn error_response(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "error": code,
            "message": message.into(),
        })),
    )
        .into_response()
}

fn store_error_response(err: StoreError, fallback_msg: &'static str) -> Response {
    match err {
        StoreError::InvalidInput(msg) => {
            error_response(StatusCode::BAD_REQUEST, "invalid_input", msg)
        }
        StoreError::Conflict(msg) => error_response(StatusCode::CONFLICT, "conflict", msg),
        StoreError::Unavailable(msg) => {
            tracing::warn!(error = %msg, "{fallback_msg}: storage backend unavailable");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "storage backend is temporarily unavailable",
            )
        }
        StoreError::Backend(msg) => {
            tracing::warn!(error = %msg, "{fallback_msg}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                fallback_msg,
            )
        }
    }
}

async fn record_outcome(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    Extension(attribution): Extension<RequestAttribution>,
    Extension(limiter): Extension<EfficiencyConcurrencyLimit>,
    Json(body): Json<RecordOutcomeBody>,
) -> Response {
    let Some(outcome) = VerificationOutcome::parse(&body.outcome) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_outcome",
            format!(
                "invalid outcome \"{}\" (expected passed, failed, partial, or aborted)",
                body.outcome
            ),
        );
    };
    let app_name = app.app_name;
    let raw_outcome = NewEfficiencyOutcome {
        ledger_id: body.ledger_id,
        app_id: app_name.clone(),
        project: body.project.or(attribution.project),
        issue_id: body.issue_id.or(attribution.issue),
        session_id: body.session_id.or(attribution.session),
        provider: body.provider,
        model: body.model,
        task_type: body.task_type,
        outcome,
        verification_score: body.verification_score,
        rework_count: body.rework_count,
        recorded_at: body.recorded_at.unwrap_or_else(Utc::now),
    };
    let new_outcome = match raw_outcome.validate_and_normalize() {
        Ok(normalized) => normalized,
        Err(err) => {
            return error_response(StatusCode::BAD_REQUEST, "invalid_request", err.to_string());
        }
    };
    let Some(permits) = limiter.try_acquire(&app_name) else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many concurrent efficiency requests; retry shortly",
        );
    };
    // Hold permits inside a spawned task so client disconnects cannot release them before the DB
    // call completes.
    match tokio::spawn(async move {
        let _permits = permits;
        match state.outcome_store.record_outcome(&new_outcome).await {
            Ok(record) => {
                state
                    .metrics
                    .record_efficiency_outcome(record.outcome.as_str());
                (StatusCode::CREATED, Json(record)).into_response()
            }
            Err(err) => store_error_response(err, "failed to record efficiency outcome"),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            tracing::error!(error = %err, "efficiency outcome write task failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "failed to record efficiency outcome",
            )
        }
    }
}

async fn get_scores(
    State(state): State<AppState>,
    Extension(app): Extension<AuthenticatedApp>,
    Extension(limiter): Extension<EfficiencyConcurrencyLimit>,
    Query(params): Query<EfficiencyScoresParams>,
) -> Response {
    let now = Utc::now();
    let window_days = state.config.efficiency.default_window_days;
    let window = match resolve_efficiency_window(params.since, params.until, now, window_days) {
        Ok(window) => window,
        Err(err) => {
            return error_response(StatusCode::BAD_REQUEST, "invalid_window", err.message);
        }
    };
    let group_by = match params.group_by.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let mut set = BTreeSet::new();
            for part in raw.split(',') {
                let Some(dim) = EfficiencyGroupBy::parse(part) else {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_group_by",
                        format!(
                            "invalid group_by dimension \"{part}\" (expected provider, model, project, app, or task_type)"
                        ),
                    );
                };
                set.insert(dim);
            }
            set
        }
        _ => EfficiencyQuery::default_group_by(),
    };
    let limit = params
        .limit
        .unwrap_or(DEFAULT_EFFICIENCY_LIMIT)
        .clamp(1, MAX_EFFICIENCY_LIMIT);
    let app_name = app.app_name;
    let query = EfficiencyQuery {
        since: window.since,
        until: window.until,
        group_by,
        provider: params.provider,
        model: params.model,
        project: params.project,
        app_id: Some(app_name.clone()),
        task_type: params.task_type,
        min_samples: params.min_samples.unwrap_or(0),
        limit,
    };

    let Some(permits) = limiter.try_acquire(&app_name) else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many concurrent efficiency score queries; retry shortly",
        );
    };

    let mut matches = std::collections::BTreeMap::new();
    if let Some(app_id) = &query.app_id {
        matches.insert(gateway_metering::Dimension::AppId, app_id.clone());
    }
    if let Some(provider) = &query.provider {
        matches.insert(gateway_metering::Dimension::Provider, provider.clone());
    }
    if let Some(model) = &query.model {
        matches.insert(gateway_metering::Dimension::Model, model.clone());
    }
    if let Some(project) = &query.project {
        matches.insert(gateway_metering::Dimension::Project, project.clone());
    }
    let ledger_filter = UsageFilter {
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

    // Hold permits inside a spawned task so client disconnects cannot release them before the
    // in-flight DB queries and computation finish.
    match tokio::spawn(async move {
        let _permits = permits;
        let ledger_rows = match state
            .report_ledger
            .rows(&ledger_filter, None, MAX_EFFICIENCY_LEDGER_ROWS)
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                return store_error_response(
                    err,
                    "failed to load ledger rows for efficiency scores",
                );
            }
        };
        let outcomes = match state
            .outcome_store
            .list_outcomes(&outcome_filter, MAX_EFFICIENCY_OUTCOME_ROWS)
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                return store_error_response(err, "failed to load outcomes for efficiency scores");
            }
        };
        let efficiency_config = state.config.efficiency;
        match tokio::task::spawn_blocking(move || {
            compute_efficiency_scores(&ledger_rows, &outcomes, &query, &efficiency_config)
        })
        .await
        {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => {
                tracing::error!(error = %err, "efficiency score computation task failed");
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "compute_error",
                    "failed to compute efficiency scores",
                )
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            tracing::error!(error = %err, "efficiency score request task failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "compute_error",
                "failed to compute efficiency scores",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrency_limiter_enforces_per_app_and_global_bounds() {
        let limiter = EfficiencyConcurrencyLimit::new();
        const { assert!(EFFICIENCY_GLOBAL_MAX_CONCURRENT < 4) };

        // App A takes its single per-app permit.
        let permit_a = limiter.try_acquire("app-a").expect("app-a first permit");
        // App A cannot take a second permit (per-app cap = 1) and therefore cannot starve app B.
        assert!(limiter.try_acquire("app-a").is_none());

        // App B can still acquire a permit while App A holds its slot.
        let permit_b = limiter.try_acquire("app-b").expect("app-b first permit");

        // Global cap (2) is now saturated, so App C gets rate-limited while 2 pool connections
        // remain free for Admin API reports.
        assert!(limiter.try_acquire("app-c").is_none());

        // Releasing App A's permit allows App C to proceed.
        drop(permit_a);
        let _permit_c = limiter.try_acquire("app-c").expect("app-c after release");
        drop(permit_b);
    }
}
