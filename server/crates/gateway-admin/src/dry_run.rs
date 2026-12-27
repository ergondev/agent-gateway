//! Explains how the gateway would route a request, without a provider call or a state change.

use chrono::{DateTime, Utc};
use gateway_core::{is_retired_provider, ModelPolicyMode, Track};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::AdminError;
use crate::model::{schema, App};
use crate::provider::{RouteCandidate, RoutePlan, RouteQuery};
use crate::service::{parse_provider, AdminService};

/// The request to explain. Needs a model, and a provider or a pool.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DryRunRequest {
    /// App that would send the request. Without it the app checks are skipped.
    pub app_name: Option<String>,
    #[schema(example = "anthropic")]
    pub provider: Option<String>,
    #[schema(example = "claude-sonnet-5-6")]
    pub model: String,
    pub pool_name: Option<String>,
    #[schema(value_type = Option<schema::Track>)]
    pub track: Option<Track>,
    /// Session whose affinity counts in the selection.
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RouteOutcome {
    Routable,
    /// A policy check refuses the request.
    Rejected,
    /// Policy allows the request, but no account can take it now.
    NoCapacity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckStatus {
    Pass,
    Fail,
    /// The check does not apply, or this gateway cannot run it.
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct RouteCheck {
    #[schema(example = "model_allowlist")]
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct SelectedRoute {
    pub account_id: String,
    pub pool_name: String,
    pub provider: String,
    #[schema(value_type = schema::Track)]
    pub track: Track,
    /// Why this account wins.
    pub reason: String,
}

/// What the gateway would do with the request.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct RouteInspection {
    pub outcome: RouteOutcome,
    pub summary: String,
    /// The account that would take the request. Null unless the outcome is `routable`.
    pub selected: Option<SelectedRoute>,
    pub checks: Vec<RouteCheck>,
    /// Every account that was looked at, in the order the gateway tries them.
    pub candidates: Vec<RouteCandidate>,
    pub evaluated_at: DateTime<Utc>,
}

#[derive(Default)]
struct Checks(Vec<RouteCheck>);

impl Checks {
    fn add(&mut self, name: &'static str, status: CheckStatus, detail: impl Into<String>) {
        self.0.push(RouteCheck {
            name,
            status,
            detail: detail.into(),
        });
    }

    fn add_result(&mut self, name: &'static str, result: Result<String, String>) {
        match result {
            Ok(detail) => self.add(name, CheckStatus::Pass, detail),
            Err(detail) => self.add(name, CheckStatus::Fail, detail),
        }
    }

    fn first_failure(&self) -> Option<&RouteCheck> {
        self.0
            .iter()
            .find(|check| check.status == CheckStatus::Fail)
    }
}

/// Empty text from a form means "not set".
fn set(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl AdminService {
    pub(crate) async fn inspect_route(
        &self,
        request: DryRunRequest,
    ) -> Result<RouteInspection, AdminError> {
        let model = request.model.trim().to_string();
        let provider = set(request.provider);
        let pool_name = set(request.pool_name);
        if model.is_empty() {
            return Err(AdminError::invalid("model must not be empty"));
        }
        if provider.is_none() && pool_name.is_none() {
            return Err(AdminError::invalid("name a provider, a pool, or both"));
        }
        let session_id = set(request.session_id);
        let backend = self.pools()?;
        let now = Utc::now();
        let mut checks = Checks::default();

        let app_name = set(request.app_name);
        self.check_app(
            &mut checks,
            app_name.clone(),
            &model,
            session_id.as_deref(),
            now,
        )
        .await?;

        // Resolve the pool first: it tells the provider when the caller names only a pool.
        let pool = match &pool_name {
            Some(name) => {
                let pools = backend.list_pools().await?;
                let pool = pools.into_iter().find(|pool| &pool.name == name);
                checks.add_result(
                    "pool",
                    match &pool {
                        None => Err(format!("pool \"{name}\" does not exist")),
                        Some(pool) if !pool.enabled => Err(format!("pool \"{name}\" is disabled")),
                        Some(_) => Ok(format!("pool \"{name}\" is enabled")),
                    },
                );
                pool
            }
            None => {
                checks.add(
                    "pool",
                    CheckStatus::Skipped,
                    "no pool named: every pool counts",
                );
                None
            }
        };
        let provider = provider.or_else(|| pool.as_ref().map(|pool| pool.provider.clone()));
        let provider = provider.map(|raw| {
            let kind = parse_provider(&raw).map_err(|err| err.to_string())?;
            if is_retired_provider(&model) {
                return Err(format!("model \"{model}\" belongs to a retired provider"));
            }
            if !self.provider.provider_allowed(kind) {
                return Err(format!(
                    "provider \"{}\" is not allowed by gateway policy",
                    kind.as_str()
                ));
            }
            match &pool {
                Some(pool) if pool.provider != kind.as_str() => Err(format!(
                    "pool \"{}\" serves {}, not {}",
                    pool.name,
                    pool.provider,
                    kind.as_str()
                )),
                _ => Ok(kind.as_str().to_string()),
            }
        });
        if let Some(provider) = &provider {
            checks.add_result(
                "provider",
                provider
                    .clone()
                    .map(|name| format!("{name} is a supported provider")),
            );
        }

        let plan = match provider {
            Some(Ok(provider)) => {
                backend
                    .plan_route(&RouteQuery {
                        app_name,
                        provider: Some(provider),
                        pool_name,
                        track: request.track,
                        model,
                        session_id,
                        now,
                    })
                    .await?
            }
            _ => RoutePlan::default(),
        };
        Ok(conclude(checks, plan, now))
    }

    /// Runs the checks that need an app: it exists, its models, its breakers, and its daily caps.
    async fn check_app(
        &self,
        checks: &mut Checks,
        app_name: Option<String>,
        model: &str,
        session_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), AdminError> {
        let app = match &app_name {
            None => Err((CheckStatus::Skipped, "no app named".to_string())),
            Some(name) => match self.get_app(name).await {
                Ok(app) if app.enabled => Ok(app),
                Ok(_) => Err((CheckStatus::Fail, format!("app \"{name}\" is disabled"))),
                Err(AdminError::NotFound(message)) => Err((CheckStatus::Fail, message)),
                Err(err) => return Err(err),
            },
        };
        let app = match app {
            Ok(app) => app,
            Err((status, detail)) => {
                checks.add("app", status, detail);
                for name in ["model_allowlist", "runaway_guard", "daily_caps"] {
                    checks.add(name, CheckStatus::Skipped, "needs an app that is enabled");
                }
                return Ok(());
            }
        };
        checks.add(
            "app",
            CheckStatus::Pass,
            format!("app \"{}\" is enabled", app.app_name),
        );

        let allowed =
            self.provider
                .model_allowed(app.model_policy_mode, &app.allowed_models, model);
        checks.add_result(
            "model_allowlist",
            match (app.model_policy_mode, allowed, app.allowed_models.is_empty()) {
                (ModelPolicyMode::Allowlist, true, _) => Ok(format!(
                    "model \"{model}\" is matched by the allowlist"
                )),
                (ModelPolicyMode::Allowlist, false, true) => Err(
                    "the app is in allowlist mode with no models assigned, so every model is denied"
                        .to_string(),
                ),
                (ModelPolicyMode::Allowlist, false, false) => Err(format!(
                    "model \"{model}\" is not on the allowlist: {}",
                    app.allowed_models.join(", ")
                )),
                (ModelPolicyMode::Denylist, true, true) => Ok(
                    "the app is in denylist mode with no blocked models, so every model is allowed"
                        .to_string(),
                ),
                (ModelPolicyMode::Denylist, true, false) => Ok(format!(
                    "model \"{model}\" is allowed (not blocked by denylist)"
                )),
                (ModelPolicyMode::Denylist, false, _) => Err(format!(
                    "model \"{model}\" is blocked by the denylist: {}",
                    app.allowed_models.join(", ")
                )),
            },
        );
        self.check_breakers(checks, &app, session_id).await?;
        self.check_caps(checks, &app, now).await
    }

    async fn check_breakers(
        &self,
        checks: &mut Checks,
        app: &App,
        session_id: Option<&str>,
    ) -> Result<(), AdminError> {
        const NAME: &str = "runaway_guard";
        let blocking = match self.runaway() {
            Ok(guard) => guard.blocking_breaker(&app.app_name, session_id).await,
            Err(err) => Err(err),
        };
        let blocking = match blocking {
            Ok(blocking) => blocking,
            Err(AdminError::NotSupported(message)) => {
                checks.add(NAME, CheckStatus::Skipped, message);
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        checks.add_result(
            NAME,
            match blocking {
                Some(breaker) => Err(format!(
                    "the breaker for \"{}\" is tripped",
                    breaker.scope_key
                )),
                None => Ok("no tripped breaker covers this request".to_string()),
            },
        );
        Ok(())
    }

    async fn check_caps(
        &self,
        checks: &mut Checks,
        app: &App,
        now: DateTime<Utc>,
    ) -> Result<(), AdminError> {
        const NAME: &str = "daily_caps";
        if app.daily_token_cap.is_none() && app.daily_usd_micros_cap.is_none() {
            checks.add(NAME, CheckStatus::Pass, "the app has no daily caps");
            return Ok(());
        }
        let (used_tokens, used_usd_micros) = match self.usage() {
            Ok(usage) => match usage.daily_cap_usage(&app.app_name, now).await? {
                Some(pair) => pair,
                None => {
                    let today = self.usage_today(Some(&app.app_name), now).await?;
                    (today.totals.total_tokens, today.totals.cost_usd_micros)
                }
            },
            Err(AdminError::NotSupported(message)) => {
                checks.add(NAME, CheckStatus::Skipped, message);
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let reached = |used: i64, cap: Option<i64>| cap.is_some_and(|cap| used >= cap);
        checks.add_result(
            NAME,
            if reached(used_tokens, app.daily_token_cap) {
                Err(format!(
                    "the app used {} tokens today and reached its cap",
                    used_tokens
                ))
            } else if reached(used_usd_micros, app.daily_usd_micros_cap) {
                Err("the app reached its daily spend cap".to_string())
            } else {
                Ok("today's use is below the caps of the app".to_string())
            },
        );
        Ok(())
    }
}

fn conclude(mut checks: Checks, plan: RoutePlan, now: DateTime<Utc>) -> RouteInspection {
    let RoutePlan {
        mut candidates,
        reason,
    } = plan;
    let refused = checks.first_failure().map(|check| check.detail.clone());
    if refused.is_some() {
        // The selection ran only to show the accounts. Nothing would be sent.
        for candidate in &mut candidates {
            candidate.selected = false;
        }
    }

    let eligible = candidates.iter().filter(|c| c.eligible).count();
    let total = candidates.len();
    let capacity = match (eligible, total) {
        (_, 0) => "no account matches the request".to_string(),
        (0, _) => format!("none of the {total} matching accounts can take the request"),
        _ => format!("{eligible} of {total} matching accounts can take the request"),
    };
    let status = if eligible > 0 {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    };
    checks.add("accounts", status, capacity.clone());

    let selected = candidates
        .iter()
        .find(|candidate| candidate.selected)
        .map(|candidate| SelectedRoute {
            account_id: candidate.account_id.clone(),
            pool_name: candidate.pool_name.clone(),
            provider: candidate.provider.clone(),
            track: candidate.track,
            reason,
        });
    let (outcome, summary) = match (refused, &selected) {
        (Some(detail), _) => (RouteOutcome::Rejected, format!("Rejected: {detail}")),
        (None, Some(route)) => (
            RouteOutcome::Routable,
            format!(
                "Routes to account \"{}\": {}",
                route.account_id, route.reason
            ),
        ),
        (None, None) => (RouteOutcome::NoCapacity, format!("No capacity: {capacity}")),
    };
    RouteInspection {
        outcome,
        summary,
        selected,
        checks: checks.0,
        candidates,
        evaluated_at: now,
    }
}
