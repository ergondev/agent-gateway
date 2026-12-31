//! The recorded suite. It runs the real router, middleware, guard and importer in process.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::header::AUTHORIZATION;
use axum::http::Request;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use axum::{Extension, Json, Router};
use chrono::{Duration, Utc};
use gateway_core::{
    assert_direct_http_allowed, assert_oauth_track_allowed, AdminToken, AppToken, GatewayConfig,
    GuardError, OAuthGuardInput, RequestAttribution, TokenHash, Track, UpstreamConfig,
    DEFAULT_ROTATION_OVERLAP_SECS, HEADER_GATEWAY_PROJECT, HEADER_GATEWAY_SESSION, METRIC_NAMES,
};
use gateway_server::{app_auth_middleware, build_router, AppState};
use gateway_store::{
    AppTokenStore, InMemoryStore, UpsertAppTokenRequest, UsageLedgerStore, UsageQueryFilter,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::scenarios::{
    AuthRequest, GuardCase, GuardVerdict, Probe, RotationStep, RouteCase, Scenarios, StatusCase,
    Step, UsageTotal,
};
use super::{Check, Difference, Gate, Outcome};
use crate::catalog::{track_name, LegacyProvider};
use crate::error::MigrateError;
use crate::legacy::{decode, AppTarget, LegacyApp, LegacyUsage};
use crate::mapping::{map_app, map_registry, UNPOOLED_SUFFIX};
use crate::registry::{Registries, Registry};
use crate::target::{unissued_token_hash, Entity};
use crate::text::{label, line};
use crate::usage::UsageRecord;

/// A route behind the app token middleware. It answers with the attribution of the request.
const APP_ROUTE: &str = "/parity/whoami";
const APP: &str = "parity-app";

pub async fn run(scenarios: &Scenarios) -> Result<(Vec<Gate>, Vec<Difference>), MigrateError> {
    let mut differences = Vec::new();
    let probes = probe_checks(&scenarios.probes, &mut differences).await?;
    let auth = auth_checks(&scenarios.app_auth, &mut differences).await?;
    let rotation = rotation_checks(&scenarios.token_rotation, &mut differences).await?;
    let metrics = metric_checks(scenarios, &mut differences).await?;
    let gates = vec![
        Gate::new("health_readiness", probes),
        Gate::new(
            "guard_direct_http",
            guard_checks(&scenarios.guard, Track::DirectHttp),
        ),
        Gate::new(
            "guard_oauth_track",
            guard_checks(&scenarios.guard, Track::OAuthOfficialSdkCli),
        ),
        Gate::new("route_selection", route_checks(scenarios)?),
        Gate::new("app_auth", auth),
        Gate::new("token_rotation", rotation),
        Gate::new("usage_attribution", usage_checks(scenarios).await?),
        Gate::new("metrics", metrics),
    ];
    Ok((gates, differences))
}

/// Compares the candidate with a recorded step, and notes a declared difference.
fn status_check<S: Step>(
    case: &StatusCase<S>,
    actual: u16,
    differences: &mut Vec<Difference>,
) -> Check {
    if let (Some(candidate), Some(reason)) = (case.candidate, &case.reason) {
        differences.push(Difference {
            name: case.step.name(),
            legacy: case.legacy.to_string(),
            candidate: candidate.to_string(),
            reason: line(reason),
        });
    }
    let expected = case.candidate.unwrap_or(case.legacy);
    Check::equal(case.step.name(), expected, actual)
}

fn failed(what: impl std::fmt::Display) -> MigrateError {
    MigrateError::Parity(what.to_string())
}

/// The gateway of this build, with an empty store.
struct Candidate {
    state: AppState,
    store: Arc<InMemoryStore>,
    router: Router,
}

impl Candidate {
    fn start() -> Result<Self, MigrateError> {
        let store = Arc::new(InMemoryStore::new());
        let admin = AppToken::generate().map_err(failed)?;
        let state = AppState::new(GatewayConfig::default())
            .with_stores(store.clone(), store.clone())
            .with_admin_token(AdminToken::new(admin.expose()));
        let app_routes = Router::new()
            .route(APP_ROUTE, get(whoami))
            .route_layer(from_fn_with_state(state.clone(), app_auth_middleware));
        let router = build_router(state.clone()).merge(app_routes);
        Ok(Self {
            state,
            store,
            router,
        })
    }

    async fn send(&self, request: Request<Body>) -> Result<(u16, String), MigrateError> {
        let response = self.router.clone().oneshot(request).await.map_err(failed)?;
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .map_err(failed)?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    async fn get(
        &self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<(u16, String), MigrateError> {
        let request = headers
            .iter()
            .fold(Request::get(path), |request, (name, value)| {
                request.header(*name, *value)
            })
            .body(Body::empty())
            .map_err(failed)?;
        self.send(request).await
    }

    /// The status of a request that carries `token` as its bearer token.
    async fn call(&self, token: &str) -> Result<u16, MigrateError> {
        let bearer = format!("Bearer {token}");
        let headers = [(AUTHORIZATION.as_str(), bearer.as_str())];
        Ok(self.get(APP_ROUTE, &headers).await?.0)
    }

    /// Sends an admin request for `app` and returns the status and the issued token.
    async fn put_app(&self, app: &str, body: Value) -> Result<(u16, String), MigrateError> {
        let admin = self
            .state
            .admin_token
            .as_ref()
            .map_or("", |token| token.expose());
        let request = Request::put(format!("/v1/admin/apps/{app}"))
            .header(AUTHORIZATION, format!("Bearer {admin}"))
            .body(Body::from(body.to_string()))
            .map_err(failed)?;
        let (status, body) = self.send(request).await?;
        let token = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|body| body["token"].as_str().map(str::to_string))
            .unwrap_or_default();
        Ok((status, token))
    }
}

async fn whoami(Extension(attribution): Extension<RequestAttribution>) -> Json<Value> {
    Json(json!({
        "app": attribution.app_name,
        "project": attribution.project,
        "session": attribution.session,
    }))
}

async fn probe_checks(
    cases: &[StatusCase<Probe>],
    differences: &mut Vec<Difference>,
) -> Result<Vec<Check>, MigrateError> {
    let mut checks = Vec::new();
    for case in cases {
        let candidate = Candidate::start()?;
        let (path, draining) = match case.step {
            Probe::HealthzServing => ("/healthz", false),
            Probe::ReadyzServing => ("/readyz", false),
            Probe::HealthzDraining => ("/healthz", true),
            Probe::ReadyzDraining => ("/readyz", true),
        };
        if draining {
            candidate.state.drain.begin_readiness_drain();
        }
        let (status, _) = candidate.get(path, &[]).await?;
        checks.push(status_check(case, status, differences));
    }
    Ok(checks)
}

fn guard_checks(cases: &[GuardCase], track: Track) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut verdicts = Vec::new();
    for case in cases.iter().filter(|case| case.track == track) {
        let input = OAuthGuardInput {
            provider: case.provider.clone(),
            credential_type: case.credential_type.clone(),
            api_key: case.api_key.clone(),
            base_url: case.base_url.clone(),
            headers: case.headers.clone(),
            ..OAuthGuardInput::default()
        };
        let result = match track {
            Track::DirectHttp => assert_direct_http_allowed(&input),
            Track::OAuthOfficialSdkCli => assert_oauth_track_allowed(&input),
        };
        let verdict = match result {
            Ok(()) => GuardVerdict::Allowed,
            Err(GuardError::OAuthOnDirectHttp { .. }) => GuardVerdict::OauthOnDirectHttp,
            Err(GuardError::PaidApiKeyOnOAuthTrack { .. }) => GuardVerdict::PaidApiKeyOnOauth,
            Err(GuardError::RetiredProvider { .. }) => GuardVerdict::RetiredProvider,
        };
        verdicts.push(case.verdict);
        checks.push(Check::equal(
            case.name.as_str(),
            format!("{:?}", case.verdict),
            format!("{verdict:?}"),
        ));
    }
    // A guard that refuses everything, or nothing, must not pass.
    let refusal = match track {
        Track::DirectHttp => GuardVerdict::OauthOnDirectHttp,
        Track::OAuthOfficialSdkCli => GuardVerdict::PaidApiKeyOnOauth,
    };
    checks.push(Check::equal(
        "the scenarios have an allowed and a refused case",
        true,
        verdicts.contains(&GuardVerdict::Allowed) && verdicts.contains(&refusal),
    ));
    checks
}

fn route_checks(scenarios: &Scenarios) -> Result<Vec<Check>, MigrateError> {
    let mut registries = Registries::new();
    for (provider, registry) in &scenarios.routes.registries {
        let registry = Registry::parse(registry.get())
            .map_err(|reason| failed(format!("{} registry: {reason}", label(provider))))?;
        registries.insert(provider.clone(), registry);
    }
    let mut checks = Vec::new();
    for case in &scenarios.routes.apps {
        checks.extend(route_case_checks(case, &registries)?);
    }
    Ok(checks)
}

/// Compares a legacy app with the rows that an import writes for it.
///
/// The accounts of the app come from the imported rows only. The settings that the importer drops must
/// not fill the gaps, because `agent-gateway` never sees them.
fn route_case_checks(
    case: &RouteCase,
    registries: &Registries,
) -> Result<Vec<Check>, MigrateError> {
    let app: LegacyApp = decode(case.app.get()).map_err(failed)?;
    let name = label(&app.name);
    let legacy = LegacyProvider::find(&app.provider)
        .ok_or_else(|| failed(format!("{name} has an unknown provider")))?;
    let provider = legacy
        .provider
        .ok_or_else(|| failed(format!("agent-gateway does not serve {}", legacy.name)))?;
    let Entity::App { enabled, .. } = map_app(&app).map_err(failed)? else {
        return Err(failed(format!("{name} is not an app")));
    };
    let registry = registries.get(&app.provider);
    let accounts: Vec<Account> = registry
        .map_or_else(Vec::new, |registry| map_registry(legacy, registry).0)
        .into_iter()
        .filter_map(Account::from_entity)
        .collect();
    let expected: BTreeSet<&str> = case.accounts.iter().map(String::as_str).collect();

    let mut checks = vec![Check::equal(
        format!("{name}: the imported app is enabled"),
        app.state == "active",
        enabled,
    )];
    let columns =
        |column: fn(&Account) -> &str| -> BTreeSet<&str> { accounts.iter().map(column).collect() };
    checks.push(Check::equal(
        format!("{name}: provider of the imported accounts"),
        format!("{:?}", BTreeSet::from([case.provider.as_str()])),
        format!("{:?}", columns(|account| &account.provider)),
    ));
    checks.push(Check::equal(
        format!("{name}: track of the imported accounts"),
        format!("{:?}", BTreeSet::from([track_name(case.track)])),
        format!("{:?}", columns(|account| &account.track)),
    ));

    let imported: BTreeSet<&str> = match &app.target {
        AppTarget::Pin { identity } => registry
            .and_then(|registry| registry.account(identity))
            .map(|account| format!("{}-{}", legacy.name, account.name))
            .and_then(|id| accounts.iter().find(|account| account.id == id))
            .map(|account| account.id.as_str())
            .into_iter()
            .collect(),
        AppTarget::Pool { .. } => accounts
            .iter()
            .filter(|account| account.is_pooled())
            .map(|account| account.id.as_str())
            .collect(),
    };
    checks.push(Check::equal(
        match &app.target {
            AppTarget::Pin { .. } => format!("{name}: the pinned account is imported"),
            AppTarget::Pool { .. } => format!("{name}: members of the imported pools"),
        },
        format!("{expected:?}"),
        format!("{imported:?}"),
    ));
    checks.push(reachable_check(&name, &app, &expected, &accounts));

    let accepts = |track: Track| {
        UpstreamConfig {
            name: app.name.clone(),
            provider,
            track,
            credential_kind: legacy.credential,
            auth_mode: None,
            api_key: None,
            base_url: None,
            headers: BTreeMap::new(),
            enabled: true,
        }
        .validate()
        .is_ok()
    };
    let other = match case.track {
        Track::DirectHttp => Track::OAuthOfficialSdkCli,
        Track::OAuthOfficialSdkCli => Track::DirectHttp,
    };
    checks.push(Check::equal(
        format!("{name}: the track accepts the credential type"),
        true,
        accepts(case.track),
    ));
    checks.push(Check::equal(
        format!("{name}: the other track accepts the credential type"),
        false,
        accepts(other),
    ));
    Ok(checks)
}

/// The columns of an imported account that decide which app can use it.
struct Account {
    id: String,
    provider: String,
    track: String,
    pool_name: String,
    disabled: bool,
}

impl Account {
    fn from_entity(entity: Entity) -> Option<Self> {
        match entity {
            Entity::Account {
                id,
                provider,
                track,
                pool_name,
                disabled,
                ..
            } => Some(Self {
                id,
                provider,
                track,
                pool_name,
                disabled,
            }),
            _ => None,
        }
    }

    fn is_pooled(&self) -> bool {
        !self.pool_name.ends_with(UNPOOLED_SUFFIX)
    }
}

/// The accounts that the app reaches with the imported rows as they are.
///
/// An app row names no provider, account or pool route, and imported accounts are disabled. So an app
/// that had an account on the legacy gateway cannot show the same choice here. That is unsupported, and
/// never a pass.
fn reachable_check(
    name: &str,
    app: &LegacyApp,
    expected: &BTreeSet<&str>,
    accounts: &[Account],
) -> Check {
    let reachable: BTreeSet<&str> = accounts
        .iter()
        .filter(|account| !account.disabled && account.is_pooled())
        .map(|account| account.id.as_str())
        .collect();
    let check = format!("{name}: accounts the app can use after the import");
    if expected.is_empty() {
        return Check::equal(check, "{}".to_string(), format!("{reachable:?}"));
    }
    let choice = match &app.target {
        AppTarget::Pin { .. } => "account pin",
        AppTarget::Pool { route: Some(_) } => "pool route",
        AppTarget::Pool { route: None } => "provider",
    };
    let actual = format!(
        "{reachable:?}, because accounts arrive disabled and app_tokens has no column for the {choice}"
    );
    Check::new(check, Outcome::Unsupported, format!("{expected:?}"), actual)
}

async fn auth_checks(
    cases: &[StatusCase<AuthRequest>],
    differences: &mut Vec<Difference>,
) -> Result<Vec<Check>, MigrateError> {
    let candidate = Candidate::start()?;
    let (_, token) = candidate.put_app(APP, json!({})).await?;
    let (_, revoked) = candidate
        .put_app("revoked-app", json!({ "enabled": false }))
        .await?;
    let unknown = AppToken::generate().map_err(failed)?;

    let mut checks = Vec::new();
    for case in cases {
        let status = match case.step {
            AuthRequest::NoToken => candidate.get(APP_ROUTE, &[]).await?.0,
            AuthRequest::MalformedToken => candidate.call("not-a-token").await?,
            AuthRequest::UnknownToken => candidate.call(unknown.expose()).await?,
            AuthRequest::ValidToken => candidate.call(&token).await?,
            AuthRequest::TokenOfRevokedApp => candidate.call(&revoked).await?,
        };
        checks.push(status_check(case, status, differences));
    }
    Ok(checks)
}

async fn rotation_checks(
    cases: &[StatusCase<RotationStep>],
    differences: &mut Vec<Difference>,
) -> Result<Vec<Check>, MigrateError> {
    let mut actual: BTreeMap<RotationStep, u16> = BTreeMap::new();
    let rotate = json!({ "rotate": true });
    let rotate_now = json!({ "rotate": true, "overlap_secs": 0 });

    let candidate = Candidate::start()?;
    let (_, first) = candidate.put_app(APP, json!({})).await?;
    actual.insert(RotationStep::FirstToken, candidate.call(&first).await?);
    let (status, second) = candidate.put_app(APP, rotate.clone()).await?;
    actual.insert(RotationStep::Rotate, status);
    actual.insert(
        RotationStep::OldTokenDuringOverlap,
        candidate.call(&first).await?,
    );
    actual.insert(
        RotationStep::NewTokenDuringOverlap,
        candidate.call(&second).await?,
    );
    actual.insert(
        RotationStep::RotateAgainDuringOverlap,
        candidate.put_app(APP, rotate).await?.0,
    );

    // The clock cannot be moved, so this app was rotated so long ago that the overlap is over.
    let (old, new) = (
        AppToken::generate().map_err(failed)?,
        AppToken::generate().map_err(failed)?,
    );
    let overlap = Duration::seconds(DEFAULT_ROTATION_OVERLAP_SECS as i64);
    let rotated_at = Utc::now() - overlap - Duration::seconds(1);
    for (token, rotate) in [(&old, false), (&new, true)] {
        let request = UpsertAppTokenRequest {
            app_name: "rotated-app".to_string(),
            new_token_hash: token.hash(),
            overlap_secs: DEFAULT_ROTATION_OVERLAP_SECS,
            rotate,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: rotated_at,
        };
        candidate
            .store
            .upsert_or_rotate_app(request)
            .await
            .map_err(failed)?;
    }
    actual.insert(
        RotationStep::OldTokenAfterOverlap,
        candidate.call(old.expose()).await?,
    );
    actual.insert(
        RotationStep::NewTokenAfterOverlap,
        candidate.call(new.expose()).await?,
    );

    let (_, stopped) = candidate.put_app("stopped-app", json!({})).await?;
    candidate.put_app("stopped-app", rotate_now.clone()).await?;
    actual.insert(
        RotationStep::OldTokenAfterRotationWithoutOverlap,
        candidate.call(&stopped).await?,
    );

    let imported = "imported-app";
    let request = UpsertAppTokenRequest {
        app_name: imported.to_string(),
        new_token_hash: TokenHash::from_hex(unissued_token_hash(imported)),
        overlap_secs: 0,
        rotate: false,
        force: false,
        model_policy_mode: None,
        allowed_models: None,
        daily_token_cap: None,
        daily_usd_micros_cap: None,
        default_project: None,
        require_explicit_project: None,
        enabled: Some(true),
        now: Utc::now(),
    };
    candidate
        .store
        .upsert_or_rotate_app(request)
        .await
        .map_err(failed)?;
    actual.insert(
        RotationStep::ImportedAppBeforeFirstToken,
        candidate.call(&unissued_token_hash(imported)).await?,
    );
    let (_, issued) = candidate.put_app(imported, rotate_now).await?;
    actual.insert(
        RotationStep::ImportedAppWithFirstToken,
        candidate.call(&issued).await?,
    );

    Ok(cases
        .iter()
        .map(|case| {
            let status = actual.get(&case.step).copied().unwrap_or_default();
            status_check(case, status, differences)
        })
        .collect())
}

async fn usage_checks(scenarios: &Scenarios) -> Result<Vec<Check>, MigrateError> {
    let candidate = Candidate::start()?;
    let mut tokens: BTreeMap<String, String> = BTreeMap::new();
    let mut checks = Vec::new();
    for (number, row) in (1..).zip(&scenarios.usage.rows) {
        let row: LegacyUsage = decode(row.get()).map_err(failed)?;
        let converted = UsageRecord::from_legacy(row).map_err(failed)?;
        if !converted.active {
            continue;
        }
        let record = converted.record;
        candidate
            .store
            .record_usage(record.to_event())
            .await
            .map_err(failed)?;

        // The same request on agent-gateway must get the attribution that the imported row has.
        let app = &record.app_name;
        if !tokens.contains_key(app) {
            let (_, token) = candidate.put_app(app, json!({})).await?;
            tokens.insert(app.clone(), token);
        }
        let bearer = format!("Bearer {}", tokens[app]);
        let mut headers = vec![(AUTHORIZATION.as_str(), bearer.as_str())];
        for (name, value) in [
            (HEADER_GATEWAY_PROJECT, &record.project_id),
            (HEADER_GATEWAY_SESSION, &record.session_id),
        ] {
            headers.extend(value.as_deref().map(|value| (name, value)));
        }
        let (_, attribution) = candidate.get(APP_ROUTE, &headers).await?;
        // Missing x-gateway-project falls back to the authenticated app_name (M5.2 write-time attribution policy).
        let expected_project = record
            .project_id
            .as_deref()
            .unwrap_or(record.app_name.as_str());
        let expected = json!({
            "app": record.app_name,
            "project": expected_project,
            "session": record.session_id,
        });
        checks.push(Check::equal(
            format!("row {number}: attribution of the same request"),
            expected.to_string(),
            attribution,
        ));
    }

    let summary = candidate
        .store
        .query_usage_summary(UsageQueryFilter::default())
        .await
        .map_err(failed)?;
    let actual: BTreeSet<UsageTotal> = summary
        .into_iter()
        .map(|sum| UsageTotal {
            app: sum.app_name,
            project: sum.project_id,
            requests: sum.request_count,
            tokens: sum.input_tokens + sum.output_tokens + sum.cached_tokens,
            cap_tokens: sum.input_tokens + sum.output_tokens,
        })
        .collect();
    let expected: BTreeSet<UsageTotal> = scenarios.usage.totals.iter().cloned().collect();
    checks.push(Check::equal(
        "totals by app and project",
        format!("{expected:?}"),
        format!("{actual:?}"),
    ));
    Ok(checks)
}

async fn metric_checks(
    scenarios: &Scenarios,
    differences: &mut Vec<Difference>,
) -> Result<Vec<Check>, MigrateError> {
    let (_, text) = Candidate::start()?.get("/metrics", &[]).await?;
    for pair in &scenarios.metrics {
        if let (None, Some(reason)) = (&pair.candidate, &pair.reason) {
            differences.push(Difference {
                name: "metric".to_string(),
                legacy: label(&pair.legacy),
                candidate: "none".to_string(),
                reason: line(reason),
            });
        }
    }
    Ok(candidate_metric_checks(scenarios, &text))
}

/// Checks the metric families of `agent-gateway` and each counterpart of a legacy metric.
pub(super) fn candidate_metric_checks(scenarios: &Scenarios, text: &str) -> Vec<Check> {
    let counterparts = scenarios
        .metrics
        .iter()
        .filter_map(|pair| pair.candidate.as_deref());
    METRIC_NAMES
        .iter()
        .copied()
        .chain(counterparts)
        .collect::<BTreeSet<&str>>()
        .into_iter()
        .map(|name| Check::equal(name, true, has_metric(text, name)))
        .collect()
}

/// A family without samples yet still has its `# TYPE` line.
pub(super) fn has_metric(text: &str, name: &str) -> bool {
    text.lines().any(|line| {
        line.strip_prefix("# TYPE ")
            .and_then(|rest| rest.strip_prefix(name))
            .is_some_and(|rest| rest.starts_with(' '))
    })
}
