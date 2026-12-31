//! Serves the Admin API with sample data, so that you can try it without a gateway.
//!
//! ```sh
//! export GATEWAY_ADMIN_TOKEN=choose-a-token
//! ADMIN_UI_ENABLED=true cargo run -p gateway-admin --example admin_demo
//! ```
//!
//! Then open `/ui` on the address that it prints. `GATEWAY_BIND_ADDR` changes the address.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use gateway_admin::{
    AdminApi, BreakerRecord, InMemoryAdminProvider, LedgerRow, NewAccount, NewPool, PoolDirectory,
    QuotaWindow, Secret,
};
use gateway_core::{AdminToken, AppToken, CredentialKind, DrainController, GatewayConfig, Track};
use gateway_store::{AppTokenStore, UpsertAppTokenRequest};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut config = GatewayConfig::default();
    config.apply_env_overrides()?;
    let token =
        AdminToken::from_env().ok_or("set GATEWAY_ADMIN_TOKEN to a token of your choice")?;

    let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 1);
    let provider = InMemoryAdminProvider::new("demo-replica", drain);
    add_pools(&provider).await?;
    add_apps(&provider).await?;
    add_traffic(&provider);

    let admin = AdminApi::new(Arc::new(provider), Some(token)).with_ui(config.admin_ui_enabled);
    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    println!("Admin API on http://{}", listener.local_addr()?);
    if !config.admin_ui_enabled {
        println!("The web console is off. Set ADMIN_UI_ENABLED=true to turn it on.");
    }
    axum::serve(listener, admin.router::<()>()).await?;
    Ok(())
}

async fn add_pools(provider: &InMemoryAdminProvider) -> Result<(), Box<dyn Error>> {
    let pools = [
        ("claude-paid", "anthropic", "priority", Some(85)),
        ("claude-subscriptions", "anthropic", "least_used", Some(90)),
        ("bedrock-eu", "bedrock", "round_robin", None),
        ("workstation", "local_llm", "priority", None),
        ("voice", "elevenlabs", "priority", None),
    ];
    for (name, provider_name, strategy, reserve_threshold_pct) in pools {
        let pool = NewPool {
            name: name.to_string(),
            provider: provider_name.to_string(),
            strategy: strategy.to_string(),
            reserve_threshold_pct,
            enabled: true,
        };
        provider.pools.create_pool(pool).await?;
    }

    use CredentialKind::{AiCloudSso, ApiKey, Local, OAuth};
    let accounts = [
        ("anthropic-key-1", "anthropic", ApiKey, "claude-paid", 0),
        ("anthropic-key-2", "anthropic", ApiKey, "claude-paid", 1),
        ("anthropic-key-3", "anthropic", ApiKey, "claude-paid", 2),
        (
            "claude-max-1",
            "anthropic",
            OAuth,
            "claude-subscriptions",
            0,
        ),
        (
            "claude-max-2",
            "anthropic",
            OAuth,
            "claude-subscriptions",
            0,
        ),
        ("bedrock-frankfurt", "bedrock", AiCloudSso, "bedrock-eu", 0),
        ("bedrock-ireland", "bedrock", AiCloudSso, "bedrock-eu", 0),
        ("workstation-gpu", "local_llm", Local, "workstation", 0),
        ("elevenlabs-key-1", "elevenlabs", ApiKey, "voice", 0),
    ];
    for (id, provider_name, credential_kind, pool_name, priority) in accounts {
        let account = NewAccount {
            id: id.to_string(),
            provider: provider_name.to_string(),
            track: match credential_kind {
                OAuth => Track::OAuthOfficialSdkCli,
                _ => Track::DirectHttp,
            },
            credential_kind,
            pool_name: pool_name.to_string(),
            priority,
            enabled: id != "bedrock-ireland",
            // The in-memory backend only remembers that there is one.
            credential: (id != "claude-max-2").then(|| Secret::new("sample")),
        };
        provider.pools.create_account(account).await?;
    }

    let now = Utc::now();
    let quota = |name: &str, used_pct: f64, hours: i64| QuotaWindow {
        name: name.to_string(),
        used_pct,
        resets_at: Some(now + TimeDelta::hours(hours)),
    };
    let used = [
        ("anthropic-key-1", vec![quota("day", 41.0, 9)]),
        ("anthropic-key-2", vec![quota("day", 88.0, 9)]),
        ("anthropic-key-3", vec![quota("day", 12.0, 9)]),
        (
            "claude-max-1",
            vec![quota("5h", 100.0, 2), quota("week", 63.0, 80)],
        ),
        ("bedrock-frankfurt", Vec::new()),
        ("workstation-gpu", Vec::new()),
        ("elevenlabs-key-1", vec![quota("month", 27.0, 170)]),
    ];
    for (minutes, (id, windows)) in used.into_iter().enumerate() {
        let at = now - TimeDelta::minutes(3 * minutes as i64 + 1);
        provider.pools.record_use(id, at, windows)?;
    }
    provider.pools.start_cooldown(
        "anthropic-key-1",
        now + TimeDelta::minutes(12),
        "429 from the provider: too many input tokens in one minute",
    )?;
    Ok(())
}

async fn add_apps(provider: &InMemoryAdminProvider) -> Result<(), Box<dyn Error>> {
    let sonnet_only = vec!["claude-sonnet-5-6".to_string()];
    let apps = [
        ("code-reviewer", sonnet_only, Some(40_000_000), None, true),
        ("docs-writer", Vec::new(), None, Some(25_000_000), true),
        (
            "support-triage",
            Vec::new(),
            Some(5_000_000),
            Some(10_000_000),
            true,
        ),
        (
            "voice-notes",
            vec!["eleven_flash_v2_5".to_string()],
            None,
            None,
            true,
        ),
        ("old-prototype", Vec::new(), None, None, false),
    ];
    for (name, allowed_models, tokens, usd_micros, enabled) in apps {
        let request = |rotate| -> Result<_, Box<dyn Error>> {
            let token = AppToken::generate().map_err(|err| err.to_string())?;
            Ok(UpsertAppTokenRequest {
                app_name: name.to_string(),
                new_token_hash: token.hash(),
                overlap_secs: 3600,
                rotate,
                force: false,
                model_policy_mode: Some(if allowed_models.is_empty() {
                    gateway_core::ModelPolicyMode::Denylist
                } else {
                    gateway_core::ModelPolicyMode::Allowlist
                }),
                allowed_models: Some(allowed_models.clone()),
                daily_token_cap: Some(tokens),
                daily_usd_micros_cap: Some(usd_micros),
                default_project: None,
                require_explicit_project: None,
                enabled: Some(enabled),
                now: Utc::now(),
            })
        };
        provider.apps.upsert_or_rotate_app(request(false)?).await?;
        if name == "docs-writer" {
            provider.apps.upsert_or_rotate_app(request(true)?).await?;
        }
    }
    Ok(())
}

/// Ninety days of requests that grow over time and drop at weekends.
fn add_traffic(provider: &InMemoryAdminProvider) {
    struct Workload {
        app: &'static str,
        project: &'static str,
        agent: Option<&'static str>,
        provider: &'static str,
        model: &'static str,
        account: &'static str,
        modality: &'static str,
        /// Requests on each day, input tokens, and cost of one request.
        size: (i64, i64, i64),
    }
    #[rustfmt::skip]
    let workloads = [
        Workload { app: "code-reviewer", project: "storefront", agent: Some("reviewer"), provider: "anthropic", model: "claude-sonnet-5-6", account: "anthropic-key-1", modality: "text", size: (9, 42_000, 181_000) },
        Workload { app: "code-reviewer", project: "billing", agent: Some("reviewer"), provider: "anthropic", model: "claude-sonnet-5-6", account: "claude-max-1", modality: "text", size: (6, 35_000, 0) },
        Workload { app: "docs-writer", project: "handbook", agent: Some("writer"), provider: "bedrock", model: "claude-opus-5-6", account: "bedrock-frankfurt", modality: "text", size: (3, 28_000, 260_000) },
        Workload { app: "support-triage", project: "helpdesk", agent: None, provider: "local_llm", model: "local-coder", account: "workstation-gpu", modality: "text", size: (12, 3_000, 0) },
        Workload { app: "voice-notes", project: "helpdesk", agent: None, provider: "elevenlabs", model: "eleven_flash_v2_5", account: "elevenlabs-key-1", modality: "voice", size: (4, 900, 31_000) },
    ];

    let now = Utc::now();
    for day in (0..90_i64).rev() {
        let date = now - TimeDelta::days(day);
        let weekend = matches!(date.format("%u").to_string().as_str(), "6" | "7");
        for (index, work) in workloads.iter().enumerate() {
            let growth = (120 - day) * if weekend { 1 } else { 3 };
            let wave = (day * 37 + index as i64 * 53) % 40 + 80;
            let count = (work.size.0 * growth * wave / 36_000).max(1);
            for request in 0..count {
                let at = date - TimeDelta::minutes(request * 47 + index as i64 * 5);
                provider.usage.record(sample_row(work, request, wave, at));
            }
        }
    }

    fn sample_row(work: &Workload, request: i64, wave: i64, at: DateTime<Utc>) -> LedgerRow {
        let (_, input, cost) = work.size;
        let failed = (request * 7 + wave) % 41 == 0;
        LedgerRow {
            id: 0,
            occurred_at: at,
            app_name: work.app.to_string(),
            project_id: Some(work.project.to_string()),
            issue_id: (request % 3 != 0).then(|| format!("ISSUE-{}", 100 + wave)),
            agent_id: work.agent.map(str::to_string),
            session_id: Some(format!("session-{wave}-{request}")),
            provider: work.provider.to_string(),
            model: work.model.to_string(),
            account_id: Some(work.account.to_string()),
            track: match work.account {
                "claude-max-1" => "oauth_official_sdk_cli",
                _ => "direct_http",
            }
            .to_string(),
            modality: work.modality.to_string(),
            input_tokens: input * wave / 100,
            output_tokens: if failed { 0 } else { input * wave / 1_400 },
            cached_tokens: input * wave / 160,
            cost_usd_micros: if failed { 0 } else { cost * wave / 100 },
            status_code: if failed { 529 } else { 200 },
            latency_ms: 600 + wave * 31,
        }
    }

    let breaker = |scope_key: &str, app: &str, requests, tokens, errors| BreakerRecord {
        scope_key: scope_key.to_string(),
        app_name: Some(app.to_string()),
        tripped_until: None,
        reason: None,
        window_start: now - TimeDelta::minutes(8),
        request_count: requests,
        token_count: tokens,
        error_streak: errors,
        updated_at: now,
    };
    provider.runaway.record(breaker(
        "app:code-reviewer",
        "code-reviewer",
        14,
        588_000,
        0,
    ));
    provider.runaway.record(BreakerRecord {
        tripped_until: Some(now + TimeDelta::minutes(25)),
        reason: Some("The same tool call repeated 40 times".to_string()),
        ..breaker("app:support-triage", "support-triage", 412, 1_260_000, 9)
    });
}
