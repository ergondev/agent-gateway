//! Conversion of legacy apps and account registries to target rows, and the published mapping table.

use gateway_core::{validate_app_name, validate_default_project, ModelPolicyMode};
use serde::Serialize;

use crate::catalog::{track_name, LegacyProvider};
use crate::legacy::{AppTarget, LegacyApp};
use crate::registry::{Identity, Placement, Registries, Registry};
use crate::target::Entity;
use crate::text::label;

/// The legacy gateway sends a pool request to the least used account of the pool.
const POOL_STRATEGY: &str = "least_used";
/// The default of `provider_accounts.pool_name`.
const PROVIDER_WIDE_POOL: &str = "default";
/// Ends the pool name of an account that no pool lists. The name of a pool starts with a letter or a
/// digit, so no pool can have this one.
pub const UNPOOLED_SUFFIX: &str = "--unpooled";
pub const INVALID_NAME: &str =
    "the name of an account or pool may only have ASCII letters, digits, \
     '.', '_' and '-', must start with a letter or a digit and must not be too long";

#[derive(Debug, Clone, Copy, Serialize)]
pub struct MappingRule {
    pub source: &'static str,
    pub target: &'static str,
    pub note: &'static str,
}

const fn rule(source: &'static str, target: &'static str, note: &'static str) -> MappingRule {
    MappingRule {
        source,
        target,
        note,
    }
}

/// What the importer does with every legacy table and column that has a counterpart.
#[rustfmt::skip]
pub const MAPPING: &[MappingRule] = &[
    rule("gateway_usage.ts", "usage_ledger.created_at", "microsecond precision"),
    rule("gateway_usage.app", "usage_ledger.app_name", ""),
    rule("gateway_usage.project", "usage_ledger.project_id", ""),
    rule("gateway_usage.session_key", "usage_ledger.session_id", ""),
    rule("gateway_usage.provider", "usage_ledger.provider, legacy_import_usage.legacy_provider", "agent-gateway name, and the legacy name"),
    rule("gateway_usage.provider", "usage_ledger.track", "from the credential type of the provider"),
    rule("gateway_usage.model", "usage_ledger.model", "NULL becomes \"unknown\""),
    rule("gateway_usage.input_tokens + cache_write_tokens", "usage_ledger.input_tokens", "legacy input excludes cache writes"),
    rule("gateway_usage.output_tokens", "usage_ledger.output_tokens", "includes reasoning tokens"),
    rule("gateway_usage.cache_read_tokens", "usage_ledger.cached_tokens", "not a part of input_tokens"),
    rule("gateway_usage.http_status", "usage_ledger.status_code", ""),
    rule("gateway_usage.latency_ms", "usage_ledger.latency_ms", ""),
    rule("gateway_usage.est_cost_usd", "legacy_import_usage.cost_usd_micros", "rounded half up to 1 micro-USD, NULL stays NULL"),
    rule("gateway_usage.identity", "legacy_import_usage.account", "\"-\" becomes NULL"),
    rule("gateway_usage.requested_model, client, status", "legacy_import_usage", "same names"),
    rule("gateway_usage.cache_write_tokens, cache_write_1h_tokens, reasoning_tokens", "legacy_import_usage", "same names"),
    rule("gateway_usage.historical_active", "-", "a row the legacy ledger no longer counts is not imported, and is removed if it was"),
    rule("gateway_apps.name", "app_tokens.app_name", ""),
    rule("gateway_apps.models", "app_tokens.model_policy_mode, app_tokens.allowed_models", "no list and an empty list map to denylist with empty list (every model); non-empty maps to allowlist"),
    rule("gateway_apps.daily_tokens", "app_tokens.daily_token_cap", ""),
    rule("gateway_apps.default_project", "app_tokens.default_project", ""),
    rule("gateway_apps.state", "app_tokens.enabled", "enabled when active and agent-gateway serves the provider"),
    rule("gateway_apps.created_at", "app_tokens.created_at", ""),
    rule("identities.json: account", "provider_accounts", "disabled and without credentials"),
    rule("identities.json: pool", "pools, provider_accounts.pool_name", ""),
];

/// Legacy data that is left out on purpose.
#[rustfmt::skip]
pub const NOT_IMPORTED: &[MappingRule] = &[
    rule("gateway_tokens", "-", "a legacy token hash can never match an agw_ token: issue new tokens"),
    rule("gateway_home_files", "-", "encrypted logins are not read: sign in again on agent-gateway"),
    rule("provider_holds", "-", "unused by the legacy gateway, which keeps cooldowns in memory: cooldown_until stays NULL"),
    rule("usage_readings", "-", "quota snapshots are stale within minutes: agent-gateway must read its own"),
    rule("gateway_usage_history", "-", "already a part of gateway_usage: importing it would count usage twice"),
    rule("gateway_apps.provider, target, reserve_percent", "-", "app_tokens has no column for them: a warning names each app that loses one"),
    rule("gateway_apps: other columns", "-", "owner, namespace, style, consumer and last use have no target"),
    rule("gateway_usage: other columns", "-", "timings, tool calls, stop reasons and attempt numbers have no target"),
];

/// Settings of an app for which `app_tokens` has no column.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AppSettings {
    pub app: String,
    pub provider: String,
    /// `pin <account>`, `pool` or `pool <route>`.
    pub account_choice: String,
    pub reserve_percent: Option<f64>,
    pub default_project: Option<String>,
}

pub fn app_settings(app: &LegacyApp) -> AppSettings {
    AppSettings {
        app: label(&app.name),
        provider: label(&app.provider),
        account_choice: match &app.target {
            AppTarget::Pin { identity } => format!("pin {}", label(identity)),
            AppTarget::Pool { route: None } => "pool".to_string(),
            AppTarget::Pool { route: Some(route) } => format!("pool {}", label(route)),
        },
        reserve_percent: app.reserve_percent,
        default_project: app.default_project.as_deref().map(label),
    }
}

/// Names what an app loses, so nobody issues a token for it and expects the old limits.
fn lost_settings(app: &LegacyApp) -> Option<String> {
    let settings = app_settings(app);
    let mut lost = Vec::new();
    match &app.target {
        AppTarget::Pin { .. } => lost.push(format!("the account ({})", settings.account_choice)),
        AppTarget::Pool { route: Some(_) } => {
            lost.push(format!("the pool route ({})", settings.account_choice));
        }
        AppTarget::Pool { route: None } => {}
    }
    if let Some(percent) = settings.reserve_percent {
        lost.push(format!("the reserve limit ({percent}%)"));
    }
    (!lost.is_empty()).then(|| {
        format!(
            "app {} loses {}: agent-gateway cannot store it, so nothing enforces it after the import",
            settings.app,
            lost.join(", ")
        )
    })
}

pub fn map_app(app: &LegacyApp) -> Result<Entity, String> {
    validate_app_name(&app.name).map_err(|err| err.to_string())?;
    if app.daily_tokens.is_some_and(|cap| cap < 0) {
        return Err("daily_tokens is negative".to_string());
    }
    let allowed_models = app.models.clone().unwrap_or_default();
    if allowed_models.iter().any(|model| model.contains('\0')) {
        return Err("a model name holds a NUL character".to_string());
    }
    let model_policy_mode = if allowed_models.is_empty() {
        ModelPolicyMode::Denylist
    } else {
        ModelPolicyMode::Allowlist
    };
    let active = match app.state.as_str() {
        "active" => true,
        "revoked" => false,
        _ => return Err("state is neither active nor revoked".to_string()),
    };
    let default_project = app
        .default_project
        .as_deref()
        .map(validate_default_project)
        .transpose()
        .map_err(|err| err.to_string())?;
    let served = LegacyProvider::is_served(&app.provider);
    Ok(Entity::App {
        name: app.name.clone(),
        model_policy_mode,
        allowed_models,
        daily_token_cap: app.daily_tokens,
        default_project,
        enabled: active && served,
        created_at: app.created_at,
    })
}

/// The pools and accounts of one registry, and the names that cannot be a target key.
///
/// A provider that `agent-gateway` does not serve has none.
pub fn map_registry(legacy: &LegacyProvider, registry: &Registry) -> (Vec<Entity>, Vec<String>) {
    let mut entities = Vec::new();
    let mut invalid_names = Vec::new();
    let Some(provider) = legacy.provider else {
        return (entities, invalid_names);
    };
    let key = |identity: &Identity| match validate_app_name(&identity.name) {
        Ok(name) => Ok(format!("{}-{name}", legacy.name)),
        Err(_) => Err(identity.name.clone()),
    };
    for pool in registry.pools() {
        match key(pool) {
            Ok(name) => entities.push(Entity::Pool {
                name,
                provider: provider.as_str().to_string(),
                strategy: POOL_STRATEGY.to_string(),
                reserve_threshold_pct: None,
            }),
            Err(name) => invalid_names.push(name),
        }
    }
    for (priority, account) in (0..).zip(registry.accounts()) {
        match key(account) {
            Ok(id) => entities.push(Entity::Account {
                id,
                provider: provider.as_str().to_string(),
                track: track_name(legacy.track()).to_string(),
                credential_kind: legacy.credential.as_str().to_string(),
                pool_name: match registry.placement(account) {
                    Placement::Pool(pool) => format!("{}-{pool}", legacy.name),
                    Placement::Unpooled => format!("{}{UNPOOLED_SUFFIX}", legacy.name),
                    Placement::ProviderWide => PROVIDER_WIDE_POOL.to_string(),
                },
                priority,
                disabled: true,
            }),
            Err(name) => invalid_names.push(name),
        }
    }
    (entities, invalid_names)
}

/// Facts about apps and registries that an operator has to know before cutover.
pub fn catalogue_warnings(apps: &[LegacyApp], registries: &Registries) -> Vec<String> {
    let mut warnings: Vec<String> = apps.iter().filter_map(lost_settings).collect();
    for app in apps {
        let AppTarget::Pin { identity } = &app.target else {
            continue;
        };
        let missing = registries
            .get(&app.provider)
            .is_some_and(|registry| registry.account(identity).is_none());
        if app.state == "active" && missing {
            warnings.push(format!(
                "app {} is pinned to {}, which is not an active {} account",
                label(&app.name),
                label(identity),
                label(&app.provider)
            ));
        }
    }
    let unserved: Vec<String> = apps
        .iter()
        .filter(|app| app.state == "active" && !LegacyProvider::is_served(&app.provider))
        .map(|app| label(&app.name))
        .collect();
    if !unserved.is_empty() {
        warnings.push(format!(
            "agent-gateway does not serve the provider of these active apps, so they arrive disabled: {}",
            unserved.join(", ")
        ));
    }
    for (provider, registry) in registries {
        if !LegacyProvider::is_served(provider) {
            warnings.push(format!(
                "agent-gateway does not serve {provider}: its accounts and pools are not imported"
            ));
            continue;
        }
        for account in registry.accounts() {
            let pools = registry.pools_of(account);
            if pools.len() > 1 {
                warnings.push(format!(
                    "{provider} account {} is in the pools {}: only the first is imported, because an \
                     agent-gateway account has one pool",
                    label(&account.name),
                    pools.into_iter().map(label).collect::<Vec<_>>().join(", ")
                ));
            }
        }
    }
    let providers: std::collections::BTreeSet<&str> = apps
        .iter()
        .map(|app| app.provider.as_str())
        .filter(|name| LegacyProvider::is_served(name))
        .filter(|name| !registries.contains_key(*name))
        .collect();
    if !providers.is_empty() {
        warnings.push(format!(
            "no account registry was given for {}: their accounts and pools are not imported",
            providers.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::decode;

    fn app(provider: &str, extra: &str) -> LegacyApp {
        decode(&format!(
            r#"{{"name":"shop","provider":"{provider}","target":{{"kind":"pin","identity":"one"}},
                "created_at":"2026-01-01T00:00:00Z"{extra}}}"#
        ))
        .unwrap()
    }

    fn enabled(app: &LegacyApp) -> bool {
        match map_app(app).unwrap() {
            Entity::App { enabled, .. } => enabled,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_an_active_app_of_a_served_provider_is_enabled() {
        assert!(enabled(&app("claude", r#","state":"active""#)));
        assert!(!enabled(&app("claude", r#","state":"revoked""#)));
        assert!(!enabled(&app("kimi", r#","state":"active""#)));
        let err = map_app(&app("claude", r#","state":"paused""#)).unwrap_err();
        assert_eq!(err, "state is neither active nor revoked");
    }

    #[test]
    fn legacy_empty_models_map_to_denylist_and_non_empty_to_allowlist() {
        let mode = |extra: &str| match map_app(&app("claude", extra)).unwrap() {
            Entity::App {
                model_policy_mode,
                allowed_models,
                ..
            } => (model_policy_mode, allowed_models),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            mode(r#","state":"active""#),
            (ModelPolicyMode::Denylist, vec![])
        );
        assert_eq!(
            mode(r#","state":"active","models":[]"#),
            (ModelPolicyMode::Denylist, vec![])
        );
        assert_eq!(
            mode(r#","state":"active","models":["claude-*"]"#),
            (ModelPolicyMode::Allowlist, vec!["claude-*".to_string()])
        );
    }

    #[test]
    fn accounts_carry_the_guarded_track_and_an_explicit_pool() {
        let registry = Registry::parse(
            r#"{"version":1,"identities":[
                {"name":"one","label":"x","configDir":"/1"},
                {"name":"two","label":"x","configDir":"/2"},
                {"name":"main","label":"x","configDir":"/p","swapPool":{"accounts":["two"]}}]}"#,
        )
        .unwrap();
        let (entities, rejected) = map_registry(LegacyProvider::find("claude").unwrap(), &registry);
        assert!(rejected.is_empty());
        let accounts: Vec<_> = entities
            .iter()
            .filter_map(|entity| match entity {
                Entity::Account {
                    id,
                    track,
                    credential_kind,
                    pool_name,
                    priority,
                    ..
                } => Some((
                    id.as_str(),
                    track.as_str(),
                    credential_kind.as_str(),
                    pool_name.as_str(),
                    *priority,
                )),
                _ => None,
            })
            .collect();
        let track = "oauth_official_sdk_cli";
        assert_eq!(
            accounts,
            [
                ("claude-one", track, "oauth", "claude--unpooled", 0),
                ("claude-two", track, "oauth", "claude-main", 1),
            ]
        );
    }

    #[test]
    fn a_name_that_cannot_be_a_key_is_reported_and_not_changed() {
        let registry = Registry::parse(
            r#"{"version":1,"identities":[{"name":"a/b","label":"x","configDir":"/1"}]}"#,
        )
        .unwrap();
        let (entities, rejected) = map_registry(LegacyProvider::find("zai").unwrap(), &registry);
        assert!(entities.is_empty());
        assert_eq!(rejected, ["a/b"]);
    }

    #[test]
    fn what_agent_gateway_does_not_serve_is_named() {
        let kimi = app("kimi", r#","state":"active""#);
        let registry = Registry::parse(
            r#"{"version":1,"identities":[{"name":"one","label":"x","configDir":"/1"}]}"#,
        )
        .unwrap();
        let registries = Registries::from([("kimi".to_string(), registry)]);
        let warnings = catalogue_warnings(&[kimi], &registries);
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[1].ends_with("so they arrive disabled: shop"));
        assert!(warnings[2].starts_with("agent-gateway does not serve kimi"));
    }

    #[test]
    fn an_app_that_loses_a_limit_is_named() {
        let warnings = |extra: &str| {
            let app = app("claude", &format!(r#","state":"active"{extra}"#));
            catalogue_warnings(&[app], &Registries::new())
        };
        let lost = &warnings(r#","reserve_percent":90,"default_project":"acme/shop""#)[0];
        assert!(lost.starts_with("app shop loses the account (pin one), "));
        assert!(lost.contains("the reserve limit (90%)"));
        assert!(!lost.contains("default project"));
        match map_app(&app(
            "claude",
            r#","state":"active","default_project":"acme/shop""#,
        ))
        .unwrap()
        {
            Entity::App {
                default_project, ..
            } => assert_eq!(default_project.as_deref(), Some("acme/shop")),
            other => panic!("{other:?}"),
        }

        let pool = |target: &str| {
            let mut app = app("zai", r#","state":"active""#);
            app.target = decode(target).unwrap();
            lost_settings(&app)
        };
        assert_eq!(pool(r#"{"kind":"pool"}"#), None);
        let route = pool(r#"{"kind":"pool","route":"plan"}"#).unwrap();
        assert!(route.contains("the pool route (pool plan)"), "{route}");
    }
}
