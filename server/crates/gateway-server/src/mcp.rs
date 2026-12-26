//! Adapter connecting `gateway-mcp` to `gateway-server` state, stores, pools, and metering.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use gateway_admin::PoolDirectory;
use gateway_core::{
    ConfigError, DrainController, GatewayConfig, ModelPolicyMode, ProviderKind, Track,
};
use gateway_mcp::{
    AppPolicyView, AppUsageView, DryRunParams, DryRunView, GatewayMcpBackend, GatewayStatusView,
    McpServer, PoolSummaryView, ProviderMetaView,
};
use gateway_metering::{AppPolicy, Caps, IctDay, LedgerStore};
use gateway_store::AppTokenStore;

use crate::{resolve_replica_id_from_env, AppState};

/// Read-only `GatewayMcpBackend` backed by live `AppState` components.
pub struct ServerMcpBackend {
    config: Arc<GatewayConfig>,
    drain: DrainController,
    app_store: Arc<dyn AppTokenStore>,
    report_ledger: Arc<dyn LedgerStore>,
    pool_directory: Arc<dyn PoolDirectory>,
    allowed_providers: Vec<ProviderKind>,
    deny_by_default_models: bool,
    replica_id: String,
}

impl ServerMcpBackend {
    pub fn from_state(state: &AppState) -> Self {
        let replica_id = resolve_replica_id_from_env(state.config.replica_id.as_deref());
        Self {
            config: Arc::clone(&state.config),
            drain: state.drain.clone(),
            app_store: Arc::clone(&state.app_store),
            report_ledger: Arc::clone(&state.report_ledger),
            pool_directory: state.pool_runtime.directory(),
            allowed_providers: state.allowed_providers.clone(),
            deny_by_default_models: state.deny_by_default_models,
            replica_id,
        }
    }
}

#[async_trait]
impl GatewayMcpBackend for ServerMcpBackend {
    async fn status(&self) -> Result<GatewayStatusView, String> {
        let phase = self.drain.phase();
        Ok(GatewayStatusView {
            ready: phase.is_ready(),
            drain_phase: phase.as_str().to_string(),
            replica_id: self.replica_id.clone(),
            upstreams_configured: self.config.enabled_upstream_count(),
        })
    }

    async fn list_providers(&self) -> Result<Vec<ProviderMetaView>, String> {
        Ok(self
            .config
            .upstreams
            .iter()
            .map(|u| ProviderMetaView {
                name: u.name.clone(),
                kind: u.provider.as_str().to_string(),
                track: match u.track {
                    Track::DirectHttp => "direct_http".to_string(),
                    Track::OAuthOfficialSdkCli => "oauth_official_sdk_cli".to_string(),
                },
                enabled: u.enabled,
            })
            .collect())
    }

    async fn list_pools(&self) -> Result<Vec<PoolSummaryView>, String> {
        let pools = self
            .pool_directory
            .list_pools()
            .await
            .map_err(|e| format!("failed to list pools: {e}"))?;
        Ok(pools
            .into_iter()
            .map(|p| PoolSummaryView {
                name: p.name,
                provider: p.provider,
                strategy: p.strategy,
                enabled: p.enabled,
                reserve_threshold_pct: p.reserve_threshold_pct,
            })
            .collect())
    }

    async fn get_app_policy(&self, app_id: &str) -> Result<Option<AppPolicyView>, String> {
        let record = self
            .app_store
            .get_app_auth(app_id)
            .await
            .map_err(|e| format!("failed to read app policy: {e}"))?;
        Ok(record.map(|r| AppPolicyView {
            app_id: r.app_name,
            enabled: r.enabled,
            model_policy_mode: r.model_policy_mode,
            allowed_models: r.allowed_models,
            daily_token_cap: r.daily_token_cap,
            daily_usd_micros_cap: r.daily_usd_micros_cap,
        }))
    }

    async fn get_usage(&self, app_id: &str) -> Result<AppUsageView, String> {
        let day = IctDay::of(Utc::now());
        let usage = self
            .report_ledger
            .daily_usage(app_id, day)
            .await
            .map_err(|e| format!("failed to read daily usage: {e}"))?;
        Ok(AppUsageView {
            app_id: app_id.to_string(),
            day_ict: day.date().to_string(),
            settled_tokens: usage.settled.tokens,
            settled_usd_micros: usage.settled.usd_micros,
            reserved_tokens: usage.reserved.tokens,
            reserved_usd_micros: usage.reserved.usd_micros,
        })
    }

    async fn dry_run(&self, params: DryRunParams) -> Result<DryRunView, String> {
        let mut reasons = Vec::new();
        let record = self
            .app_store
            .get_app_auth(&params.app_id)
            .await
            .map_err(|e| format!("failed to read app policy: {e}"))?;

        let Some(record) = record else {
            return Ok(DryRunView {
                app_id: params.app_id,
                provider: params.provider,
                model: params.model,
                allowed: false,
                reasons: vec!["app_not_found".to_string()],
                daily_token_cap: None,
                daily_usd_micros_cap: None,
                used_tokens: 0,
                used_usd_micros: 0,
            });
        };

        if !record.enabled {
            reasons.push("app_disabled".to_string());
        }

        let policy = AppPolicy {
            model_policy_mode: record.model_policy_mode,
            allowed_models: record.allowed_models.clone(),
            allowed_providers: self.allowed_providers.clone(),
            deny_by_default: self.deny_by_default_models,
            daily: Caps {
                usd_micros: record.daily_usd_micros_cap,
                tokens: record.daily_token_cap,
            },
            request: Caps::default(),
        };

        match serde_json::from_value::<ProviderKind>(serde_json::Value::String(
            params.provider.clone(),
        )) {
            Ok(provider_kind) => {
                if !policy.allows_provider(provider_kind) {
                    reasons.push("provider_not_allowed".to_string());
                }
            }
            Err(_) => {
                reasons.push("unknown_provider".to_string());
            }
        }

        if !policy.allows_model(&params.model) {
            reasons.push(match record.model_policy_mode {
                ModelPolicyMode::Allowlist => "model_not_in_allowlist".to_string(),
                ModelPolicyMode::Denylist => "model_blocked_by_denylist".to_string(),
            });
        }

        let day = IctDay::of(Utc::now());
        let usage = self
            .report_ledger
            .daily_usage(&params.app_id, day)
            .await
            .map_err(|e| format!("failed to read daily usage: {e}"))?;
        let used = usage.total();
        let est_tokens = i64::try_from(params.estimated_tokens.unwrap_or(0)).unwrap_or(i64::MAX);

        if let Some(cap) = record.daily_token_cap {
            if cap.saturating_sub(used.tokens) < est_tokens.max(1) {
                reasons.push("daily_token_cap_exceeded".to_string());
            }
        }
        if let Some(cap) = record.daily_usd_micros_cap {
            if used.usd_micros >= cap {
                reasons.push("daily_usd_micros_cap_exceeded".to_string());
            }
        }

        Ok(DryRunView {
            app_id: params.app_id,
            provider: params.provider,
            model: params.model,
            allowed: reasons.is_empty(),
            reasons,
            daily_token_cap: record.daily_token_cap,
            daily_usd_micros_cap: record.daily_usd_micros_cap,
            used_tokens: used.tokens,
            used_usd_micros: used.usd_micros,
        })
    }
}

/// Builds the [`McpServer`] from [`AppState`] when `config.mcp` is configured and enabled.
pub fn build_mcp_server(state: &AppState) -> Result<Option<McpServer>, ConfigError> {
    let Some(cfg) = &state.config.mcp else {
        return Ok(None);
    };
    if !cfg.enabled {
        return Ok(None);
    }
    let backend = Arc::new(ServerMcpBackend::from_state(state));
    let server = McpServer::new(cfg, backend, state.drain.clone()).map_err(|message| {
        ConfigError::InvalidValue {
            field: "mcp".to_string(),
            message,
        }
    })?;
    Ok(Some(server))
}
