use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Datelike, Utc};
use gateway_core::{
    redact_secrets, validate_app_name, validate_model_patterns, AppToken, CredentialKind,
    ModelPolicyMode, ProviderKind, Track, UpstreamConfig, DEFAULT_ROTATION_OVERLAP_SECS,
};
use gateway_store::UpsertAppTokenRequest;
use serde::de::IntoDeserializer;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use utoipa::ToSchema;

use crate::error::AdminError;
use crate::events::{PoolEvent, PoolEventKind};
use crate::model::{
    ict_date, ict_day_window, schema, Account, AccountCounts, AccountStatus, App, AppTotals,
    Breaker, DailyUsage, GatewayStatus, LedgerCursor, LedgerPage, Overview, Pool, PoolStatus,
    PoolTotals, ReplicaSummary, RunawayTotals, Secret, UsageDimension, UsageFilter, UsageGroup,
    UsageTotals,
};
use crate::provider::{
    AccountChange, AdminDataProvider, NewAccount, NewPool, PoolChange, PoolDirectory,
    PricingControl, RunawayControl, UsageReader,
};

/// Ledger rows on one page when the caller names no limit.
pub(crate) const DEFAULT_LEDGER_LIMIT: u32 = 50;
/// Most ledger rows on one page. It bounds the memory that one request can use.
pub(crate) const MAX_LEDGER_LIMIT: u32 = 500;
const MAX_NAME_LEN: usize = 128;

/// The rules of the Admin API. REST and gRPC are thin layers over it, so both behave the same.
pub(crate) struct AdminService {
    pub(crate) provider: Arc<dyn AdminDataProvider>,
}

// ---------------------------------------------------------------- Request bodies

fn default_true() -> bool {
    true
}

fn default_strategy() -> String {
    "priority".to_string()
}

/// Reads an explicit null as `Some(None)`, so it differs from a field that is not sent.
fn nullable<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateAccount {
    /// Letters, digits, and `. _ : @ + -`. At most 128 characters.
    #[schema(example = "anthropic-key-1")]
    pub id: String,
    #[schema(example = "anthropic")]
    pub provider: String,
    #[schema(value_type = schema::Track)]
    pub track: Track,
    #[schema(value_type = schema::CredentialKind)]
    pub credential_kind: CredentialKind,
    pub pool_name: String,
    /// Lower numbers are tried first.
    #[serde(default)]
    #[schema(default = 0)]
    pub priority: i32,
    #[serde(default = "default_true")]
    #[schema(default = true)]
    pub enabled: bool,
    /// Paid API key. Only for `credential_kind: api_key`. The gateway never returns it.
    #[schema(value_type = Option<String>, format = Password, write_only)]
    pub api_key: Option<Secret>,
}

/// Fields that are not sent keep their value.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateAccount {
    pub pool_name: Option<String>,
    pub priority: Option<i32>,
    pub enabled: Option<bool>,
    /// Replaces the stored paid API key. Only for `credential_kind: api_key`.
    #[schema(value_type = Option<String>, format = Password, write_only)]
    pub api_key: Option<Secret>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatePool {
    /// Letters, digits, and `. _ : @ + -`. At most 128 characters.
    #[schema(example = "claude-main")]
    pub name: String,
    #[schema(example = "anthropic")]
    pub provider: String,
    #[serde(default = "default_strategy")]
    #[schema(default = "priority")]
    pub strategy: String,
    /// Quota use, in percent, at which an account is held in reserve.
    #[schema(minimum = 1, maximum = 100)]
    pub reserve_threshold_pct: Option<i32>,
    #[serde(default = "default_true")]
    #[schema(default = true)]
    pub enabled: bool,
}

/// Fields that are not sent keep their value.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdatePool {
    pub strategy: Option<String>,
    /// Null removes the threshold.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<i32>, minimum = 1, maximum = 100)]
    pub reserve_threshold_pct: Option<Option<i32>>,
    pub enabled: Option<bool>,
}

/// Fields that are not sent keep their value.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpsertApp {
    /// Issues a new token for an app that exists. A new app always gets a token.
    pub rotate: Option<bool>,
    /// Seconds that the old token stays valid after a rotation. Zero ends it at once.
    #[schema(default = 300)]
    pub overlap_secs: Option<u64>,
    /// Rotates even when an earlier overlap window is still open.
    pub force: Option<bool>,
    /// How `allowed_models` is interpreted (`allowlist` or `denylist`).
    #[schema(value_type = Option<schema::ModelPolicyMode>)]
    pub model_policy_mode: Option<ModelPolicyMode>,
    /// Model patterns (exact or trailing `*`). In `allowlist` mode, empty denies all models; in
    /// `denylist` mode, empty allows all models.
    pub allowed_models: Option<Vec<String>>,
    /// Tokens for each ICT day. Null removes the cap.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<i64>, minimum = 0)]
    pub daily_token_cap: Option<Option<i64>>,
    /// Spend for each ICT day, in millionths of a US dollar. Null removes the cap.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<i64>, minimum = 0)]
    pub daily_usd_micros_cap: Option<Option<i64>>,
    /// Default project used when `x-gateway-project` is absent. Null clears the default.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    pub default_project: Option<Option<String>>,
    /// When true, requests without `x-gateway-project` are rejected with 400 Bad Request.
    pub require_explicit_project: Option<bool>,
    /// When `true`, creates a new app and fails with 409 Conflict if it already exists.
    pub create_only: Option<bool>,
    /// When `true`, updates or rotates an existing app and fails with 404 Not Found if missing.
    pub must_exist: Option<bool>,
    pub enabled: Option<bool>,
}

// ---------------------------------------------------------------- Results

/// An app after a change, with its new token when the change issued one.
#[derive(Serialize, ToSchema)]
pub(crate) struct AppChange {
    /// The new plaintext token. The gateway keeps only its hash and never returns it again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub created: bool,
    pub rotated: bool,
    /// Seconds that the old token stays valid. Zero when nothing rotated.
    pub overlap_secs: u64,
    #[serde(flatten)]
    pub app: App,
}

impl fmt::Debug for AppChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppChange")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("created", &self.created)
            .field("rotated", &self.rotated)
            .field("overlap_secs", &self.overlap_secs)
            .field("app", &self.app)
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct UsageSummary {
    pub totals: UsageTotals,
    pub group_by: Option<UsageDimension>,
    /// Days in date order. Other groups by cost, then tokens, highest first.
    pub groups: Vec<UsageGroup>,
}

/// One billed unit rate inside a live pricing catalog entry.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct PricingRate {
    pub unit: String,
    pub usd_micros: u64,
    pub per: u64,
}

/// One effective model pricing entry in the live catalog.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct PricingEntry {
    pub provider: String,
    pub models: Vec<String>,
    pub min_prompt_tokens: u64,
    pub rates: Vec<PricingRate>,
}

/// Sync metadata returned by `POST /v1/admin/pricing/refresh`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct PricingStatusResponse {
    pub source_url: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub stale: bool,
    pub last_error: Option<String>,
    pub entry_count: usize,
}

/// Full live pricing snapshot returned by `GET /v1/admin/pricing`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct PricingSnapshot {
    pub source_url: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub stale: bool,
    pub last_error: Option<String>,
    pub entry_count: usize,
    pub prices: Vec<PricingEntry>,
}

// ---------------------------------------------------------------- Checks on input

/// Canonical name of a provider. Refuses unknown and retired ones.
pub(crate) fn parse_provider(raw: &str) -> Result<ProviderKind, AdminError> {
    ProviderKind::deserialize(raw.into_deserializer()).map_err(|_: serde::de::value::Error| {
        AdminError::invalid_code("invalid_provider", "unknown or retired provider")
    })
}

fn check_name(what: &str, name: &str) -> Result<(), AdminError> {
    let allowed =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'+' | b'-');
    let starts_well = name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric);
    if starts_well && name.len() <= MAX_NAME_LEN && name.bytes().all(allowed) {
        return Ok(());
    }
    Err(AdminError::invalid_code(
        "invalid_name",
        format!(
            "{what} must start with a letter or digit, hold only letters, digits, and . _ : @ + -, \
             and have at most {MAX_NAME_LEN} characters"
        ),
    ))
}

fn check_threshold(threshold: Option<i32>) -> Result<(), AdminError> {
    match threshold {
        Some(pct) if !(1..=100).contains(&pct) => Err(AdminError::invalid(
            "reserve_threshold_pct must be between 1 and 100",
        )),
        _ => Ok(()),
    }
}

fn check_cap(name: &str, cap: Option<Option<i64>>) -> Result<(), AdminError> {
    match cap.flatten() {
        Some(cap) if cap < 0 => Err(AdminError::invalid_code(
            "invalid_body",
            format!("{name} must be non-negative"),
        )),
        _ => Ok(()),
    }
}

fn check_app_name(name: &str) -> Result<(), AdminError> {
    validate_app_name(name)
        .map(|_| ())
        .map_err(|err| AdminError::invalid_code("invalid_app_name", err.to_string()))
}

/// Keeps OAuth logins off the direct HTTP track, and paid API keys off the OAuth track.
///
/// `UpstreamConfig::validate` is the guard that the gateway applies to its own config file, so an
/// account made here obeys the same rules.
fn guard_account(
    id: &str,
    provider: ProviderKind,
    track: Track,
    credential_kind: CredentialKind,
    api_key: Option<&Secret>,
) -> Result<(), AdminError> {
    if redact_secrets(id, &[]) != id {
        return Err(AdminError::invalid_code(
            "invalid_name",
            "the account id must not look like a credential",
        ));
    }
    if api_key.is_some() && credential_kind != CredentialKind::ApiKey {
        return Err(AdminError::invalid_code(
            "credential_guard",
            "api_key is only for accounts with credential_kind \"api_key\"",
        ));
    }
    if api_key.is_some_and(|key| key.expose().trim().is_empty()) {
        return Err(AdminError::invalid("api_key must not be empty"));
    }
    UpstreamConfig {
        name: id.to_string(),
        provider,
        track,
        credential_kind,
        auth_mode: None,
        api_key: api_key.map(|key| key.expose().to_string()),
        base_url: None,
        headers: BTreeMap::new(),
        enabled: true,
    }
    .validate()
    .map_err(|err| {
        AdminError::invalid_code("credential_guard", redact_secrets(&err.to_string(), &[]))
    })
}

fn no_pool(name: &str) -> AdminError {
    AdminError::NotFound(format!("pool \"{name}\" not found"))
}

fn audit(action: &str, item: &str) {
    let safe_item = redact_secrets(item, &[]);
    tracing::info!(action, item = %safe_item, "admin change");
}

impl AdminService {
    pub(crate) fn pools(&self) -> Result<&dyn PoolDirectory, AdminError> {
        self.provider
            .pools()
            .ok_or_else(|| AdminError::not_configured("account pooling"))
    }

    pub(crate) fn usage(&self) -> Result<&dyn UsageReader, AdminError> {
        self.provider
            .usage()
            .ok_or_else(|| AdminError::not_configured("usage metering"))
    }

    pub(crate) fn runaway(&self) -> Result<&dyn RunawayControl, AdminError> {
        self.provider
            .runaway()
            .ok_or_else(|| AdminError::not_configured("the runaway guard"))
    }

    pub(crate) fn pricing(&self) -> Result<&dyn PricingControl, AdminError> {
        self.provider
            .pricing()
            .ok_or_else(|| AdminError::not_configured("dynamic pricing"))
    }

    pub(crate) fn pricing_snapshot(&self) -> Result<PricingSnapshot, AdminError> {
        let (status, entries) = self.pricing()?.snapshot();
        let prices = entries
            .into_iter()
            .map(|entry| PricingEntry {
                provider: entry.provider.as_str().to_string(),
                models: entry.models,
                min_prompt_tokens: entry.min_prompt_tokens,
                rates: entry
                    .rates
                    .into_iter()
                    .map(|rate| PricingRate {
                        unit: rate.unit.as_str().to_string(),
                        usd_micros: rate.usd_micros,
                        per: rate.per,
                    })
                    .collect(),
            })
            .collect();
        Ok(PricingSnapshot {
            source_url: status.source_url,
            fetched_at: status.fetched_at,
            stale: status.stale,
            last_error: status.last_error,
            entry_count: status.entry_count,
            prices,
        })
    }

    pub(crate) async fn refresh_pricing(&self) -> Result<PricingStatusResponse, AdminError> {
        let status = self.pricing()?.refresh_now().await?;
        audit(
            "pricing.refresh",
            status.source_url.as_deref().unwrap_or("disabled"),
        );
        Ok(PricingStatusResponse {
            source_url: status.source_url,
            fetched_at: status.fetched_at,
            stale: status.stale,
            last_error: status.last_error,
            entry_count: status.entry_count,
        })
    }

    fn announce(&self, action: &str, item: &str, event: PoolEvent) {
        audit(action, item);
        self.provider.events().publish(event);
    }

    // ------------------------------------------------------------ Pools and accounts

    pub(crate) async fn directory(&self) -> Result<(Vec<Pool>, Vec<Account>), AdminError> {
        let backend = self.pools()?;
        let (pools, accounts) = tokio::try_join!(backend.list_pools(), backend.list_accounts())?;
        let now = Utc::now();
        let thresholds: BTreeMap<&str, Option<i32>> = pools
            .iter()
            .map(|pool| (pool.name.as_str(), pool.reserve_threshold_pct))
            .collect();
        let accounts: Vec<Account> = accounts
            .into_iter()
            .map(|record| {
                let threshold = thresholds.get(record.pool_name.as_str()).copied().flatten();
                Account::new(record, threshold, now)
            })
            .collect();
        let pools = pools
            .into_iter()
            .map(|record| Pool::new(record, &accounts))
            .collect();
        Ok((pools, accounts))
    }

    pub(crate) async fn list_pools(&self, provider: Option<&str>) -> Result<Vec<Pool>, AdminError> {
        let (mut pools, _) = self.directory().await?;
        pools.retain(|pool| provider.is_none_or(|wanted| pool.record.provider == wanted));
        Ok(pools)
    }

    pub(crate) async fn get_pool(&self, name: &str) -> Result<Pool, AdminError> {
        let (pools, _) = self.directory().await?;
        pools
            .into_iter()
            .find(|pool| pool.record.name == name)
            .ok_or_else(|| no_pool(name))
    }

    pub(crate) async fn create_pool(&self, body: CreatePool) -> Result<Pool, AdminError> {
        check_name("the pool name", &body.name)?;
        check_threshold(body.reserve_threshold_pct)?;
        let provider = parse_provider(&body.provider)?.as_str().to_string();
        let name = body.name.clone();
        self.pools()?
            .create_pool(NewPool {
                name: body.name,
                provider,
                strategy: body.strategy,
                reserve_threshold_pct: body.reserve_threshold_pct,
                enabled: body.enabled,
            })
            .await?;
        self.announce(
            "pool.create",
            &name,
            PoolEvent::new(PoolEventKind::PoolCreated, "created by an admin").pool(&name),
        );
        self.get_pool(&name).await
    }

    pub(crate) async fn update_pool(
        &self,
        name: &str,
        body: UpdatePool,
    ) -> Result<Pool, AdminError> {
        check_threshold(body.reserve_threshold_pct.flatten())?;
        let detail = match body.enabled {
            Some(true) => "enabled by an admin",
            Some(false) => "disabled by an admin",
            None => "changed by an admin",
        };
        self.pools()?
            .update_pool(
                name,
                PoolChange {
                    strategy: body.strategy,
                    reserve_threshold_pct: body.reserve_threshold_pct,
                    enabled: body.enabled,
                },
            )
            .await?;
        self.announce(
            "pool.update",
            name,
            PoolEvent::new(PoolEventKind::PoolUpdated, detail).pool(name),
        );
        self.get_pool(name).await
    }

    pub(crate) async fn delete_pool(&self, name: &str) -> Result<(), AdminError> {
        self.pools()?.delete_pool(name).await?;
        self.announce(
            "pool.delete",
            name,
            PoolEvent::new(PoolEventKind::PoolDeleted, "deleted by an admin").pool(name),
        );
        Ok(())
    }

    /// Ends every cooldown in a pool. Returns the accounts that were cooling down.
    pub(crate) async fn reset_pool_cooldowns(&self, name: &str) -> Result<Vec<String>, AdminError> {
        let (pools, mut accounts) = self.directory().await?;
        if !pools.iter().any(|pool| pool.record.name == name) {
            return Err(no_pool(name));
        }
        accounts.retain(|account| {
            account.record.pool_name == name && account.record.cooldown_until.is_some()
        });
        let mut reset = Vec::new();
        for account in accounts {
            if self.clear_cooldown(&account).await? {
                reset.push(account.record.id);
            }
        }
        Ok(reset)
    }

    pub(crate) async fn list_accounts(
        &self,
        provider: Option<&str>,
        pool_name: Option<&str>,
        status: Option<AccountStatus>,
    ) -> Result<Vec<Account>, AdminError> {
        let (_, mut accounts) = self.directory().await?;
        accounts.retain(|account| {
            provider.is_none_or(|wanted| account.record.provider == wanted)
                && pool_name.is_none_or(|wanted| account.record.pool_name == wanted)
                && status.is_none_or(|wanted| account.status == wanted)
        });
        Ok(accounts)
    }

    pub(crate) async fn get_account(&self, id: &str) -> Result<Account, AdminError> {
        let (_, accounts) = self.directory().await?;
        accounts
            .into_iter()
            .find(|account| account.record.id == id)
            .ok_or_else(|| AdminError::NotFound("account not found".to_string()))
    }

    pub(crate) async fn create_account(&self, body: CreateAccount) -> Result<Account, AdminError> {
        check_name("the account id", &body.id)?;
        let provider = parse_provider(&body.provider)?;
        guard_account(
            &body.id,
            provider,
            body.track,
            body.credential_kind,
            body.api_key.as_ref(),
        )?;
        let id = body.id.clone();
        let pool_name = body.pool_name.clone();
        self.pools()?
            .create_account(NewAccount {
                id: body.id,
                provider: provider.as_str().to_string(),
                track: body.track,
                credential_kind: body.credential_kind,
                pool_name: body.pool_name,
                priority: body.priority,
                enabled: body.enabled,
                credential: body.api_key,
            })
            .await?;
        self.announce(
            "account.create",
            &id,
            PoolEvent::new(PoolEventKind::AccountCreated, "created by an admin")
                .pool(pool_name)
                .account(&id),
        );
        self.get_account(&id).await
    }

    pub(crate) async fn update_account(
        &self,
        id: &str,
        body: UpdateAccount,
    ) -> Result<Account, AdminError> {
        let before = self.get_account(id).await?;
        if body.api_key.is_some() {
            guard_account(
                id,
                parse_provider(&before.record.provider)?,
                before.record.track,
                before.record.credential_kind,
                body.api_key.as_ref(),
            )?;
        }
        self.pools()?
            .update_account(
                id,
                AccountChange {
                    pool_name: body.pool_name,
                    priority: body.priority,
                    enabled: body.enabled,
                    credential: body.api_key,
                },
            )
            .await?;
        let after = match self.get_account(id).await {
            Ok(after) => after,
            Err(err) => {
                // The write already succeeded; emit the audit entry and event before surfacing the read failure.
                self.announce(
                    "account.update",
                    id,
                    PoolEvent::new(PoolEventKind::AccountUpdated, "changed by an admin")
                        .pool(&before.record.pool_name)
                        .account(id),
                );
                return Err(err);
            }
        };
        let (old_pool, new_pool) = (&before.record.pool_name, &after.record.pool_name);
        if old_pool != new_pool {
            // A watch of the old pool alone must see the account leave.
            let detail = format!("moved to pool \"{new_pool}\" by an admin");
            self.provider.events().publish(
                PoolEvent::new(PoolEventKind::AccountUpdated, detail)
                    .pool(old_pool)
                    .account(id),
            );
        }
        let (kind, detail) = match (before.record.enabled, after.record.enabled) {
            (false, true) => (PoolEventKind::AccountEnabled, "enabled by an admin"),
            (true, false) => (PoolEventKind::AccountDisabled, "disabled by an admin"),
            _ => (PoolEventKind::AccountUpdated, "changed by an admin"),
        };
        self.announce(
            "account.update",
            id,
            PoolEvent::new(kind, detail).pool(new_pool).account(id),
        );
        Ok(after)
    }

    pub(crate) async fn delete_account(&self, id: &str) -> Result<(), AdminError> {
        // Look up the pool for event metadata when readable, but still delete by ID if the row
        // or its pool is unreadable (for example, an unknown/retired provider) so it cannot
        // permanently block account or pool deletion.
        let pool_name = match self.get_account(id).await {
            Ok(account) => Some(account.record.pool_name),
            Err(AdminError::NotFound(_)) => None,
            Err(err) => {
                tracing::warn!(
                    account = %id,
                    error = %err,
                    "failed to read account metadata before delete; proceeding with delete by id"
                );
                None
            }
        };
        self.pools()?.delete_account(id).await?;
        let mut event =
            PoolEvent::new(PoolEventKind::AccountDeleted, "deleted by an admin").account(id);
        if let Some(pool_name) = pool_name {
            event = event.pool(pool_name);
        }
        self.announce("account.delete", id, event);
        Ok(())
    }

    /// Ends the cooldown of one account. Returns its id when it was cooling down.
    pub(crate) async fn reset_account_cooldown(&self, id: &str) -> Result<Vec<String>, AdminError> {
        let account = self.get_account(id).await?;
        let reset = self.clear_cooldown(&account).await?;
        Ok(reset.then(|| id.to_string()).into_iter().collect())
    }

    async fn clear_cooldown(&self, account: &Account) -> Result<bool, AdminError> {
        let id = &account.record.id;
        let cleared = self.pools()?.clear_cooldown(id).await?;
        if cleared {
            self.announce(
                "account.cooldown_reset",
                id,
                PoolEvent::new(PoolEventKind::CooldownCleared, "cooldown reset by an admin")
                    .pool(&account.record.pool_name)
                    .account(id),
            );
        }
        Ok(cleared)
    }

    // ------------------------------------------------------------ Apps

    pub(crate) async fn list_apps(&self) -> Result<Vec<App>, AdminError> {
        let apps = self.provider.apps().list_apps().await?;
        Ok(apps.into_iter().map(App::from).collect())
    }

    pub(crate) async fn get_app(&self, name: &str) -> Result<App, AdminError> {
        check_app_name(name)?;
        self.provider
            .apps()
            .get_app_auth(name)
            .await?
            .map(|record| App::from(record.to_metadata()))
            .ok_or_else(|| AdminError::NotFound(format!("app \"{name}\" not found")))
    }

    /// Creates an app, changes its policy, or rotates its token.
    pub(crate) async fn upsert_app(
        &self,
        name: &str,
        body: UpsertApp,
    ) -> Result<AppChange, AdminError> {
        check_app_name(name)?;
        if let Some(ref models) = body.allowed_models {
            validate_model_patterns(models)
                .map_err(|msg| AdminError::invalid_code("invalid_model_pattern", msg))?;
        }
        check_cap("daily_token_cap", body.daily_token_cap)?;
        check_cap("daily_usd_micros_cap", body.daily_usd_micros_cap)?;
        let default_project = match body.default_project {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) => Some(Some(gateway_core::validate_default_project(&raw).map_err(
                |e| AdminError::invalid_code("invalid_default_project", e.to_string()),
            )?)),
        };
        let create_only = body.create_only.unwrap_or(false);
        let must_exist = body.must_exist.unwrap_or(false);
        if create_only && must_exist {
            return Err(AdminError::invalid(
                "create_only and must_exist cannot both be true",
            ));
        }
        let token = AppToken::generate()
            .map_err(|err| AdminError::Backend(format!("no secure random numbers: {err}")))?;
        let overlap_secs = body.overlap_secs.unwrap_or(DEFAULT_ROTATION_OVERLAP_SECS);
        let req = UpsertAppTokenRequest {
            app_name: name.to_string(),
            new_token_hash: token.hash(),
            overlap_secs,
            rotate: body.rotate.unwrap_or(false),
            force: body.force.unwrap_or(false),
            model_policy_mode: body.model_policy_mode,
            allowed_models: body.allowed_models,
            daily_token_cap: body.daily_token_cap,
            daily_usd_micros_cap: body.daily_usd_micros_cap,
            default_project,
            require_explicit_project: body.require_explicit_project,
            enabled: body.enabled,
            now: Utc::now(),
        };
        let result = if create_only {
            self.provider.apps().create_app(req).await?
        } else if must_exist {
            self.provider
                .apps()
                .update_or_rotate_app(req)
                .await?
                .ok_or_else(|| AdminError::NotFound(format!("app \"{name}\" not found")))?
        } else {
            self.provider.apps().upsert_or_rotate_app(req).await?
        };
        let action = match (result.created, result.rotated) {
            (true, _) => "app.create",
            (_, true) => "app.rotate",
            _ => "app.update",
        };
        audit(action, name);
        Ok(AppChange {
            token: (result.created || result.rotated).then(|| token.expose().to_string()),
            created: result.created,
            rotated: result.rotated,
            overlap_secs: if result.rotated { overlap_secs } else { 0 },
            app: App::from(result.metadata),
        })
    }

    /// Issues a new token for an app that exists. Never creates or revives one.
    pub(crate) async fn rotate_app_token(
        &self,
        name: &str,
        overlap_secs: Option<u64>,
        force: bool,
    ) -> Result<AppChange, AdminError> {
        self.upsert_app(
            name,
            UpsertApp {
                rotate: Some(true),
                overlap_secs,
                force: Some(force),
                must_exist: Some(true),
                ..UpsertApp::default()
            },
        )
        .await
    }

    pub(crate) async fn delete_app(&self, name: &str) -> Result<(), AdminError> {
        check_app_name(name)?;
        if !self.provider.apps().revoke_app(name).await? {
            return Err(AdminError::NotFound(format!("app \"{name}\" not found")));
        }
        audit("app.delete", name);
        Ok(())
    }

    // ------------------------------------------------------------ Usage

    pub(crate) async fn usage_summary(
        &self,
        filter: &UsageFilter,
        group_by: Option<UsageDimension>,
    ) -> Result<UsageSummary, AdminError> {
        let resolved = resolve_time_range(filter, Utc::now())?;
        let mut groups = self.usage()?.totals(&resolved, group_by).await?;
        let mut totals = UsageTotals::default();
        for group in &groups {
            totals.add(&group.totals);
        }
        match group_by {
            None => groups.clear(),
            Some(UsageDimension::Day) => groups.sort_by(|a, b| a.key.cmp(&b.key)),
            Some(_) => groups.sort_by(|a, b| {
                let size = |group: &UsageGroup| {
                    (
                        group.totals.cost_usd_micros,
                        group.totals.total_tokens,
                        group.totals.requests,
                    )
                };
                size(b).cmp(&size(a)).then_with(|| a.key.cmp(&b.key))
            }),
        }
        Ok(UsageSummary {
            totals,
            group_by,
            groups,
        })
    }

    pub(crate) async fn usage_ledger(
        &self,
        filter: &UsageFilter,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<LedgerPage, AdminError> {
        let resolved = resolve_time_range(filter, Utc::now())?;
        if !(1..=MAX_LEDGER_LIMIT).contains(&limit) {
            return Err(AdminError::invalid(format!(
                "the page size must be between 1 and {MAX_LEDGER_LIMIT}"
            )));
        }
        let after = cursor.map(str::parse::<LedgerCursor>).transpose()?;
        self.usage()?.ledger(&resolved, limit as usize, after).await
    }

    /// Usage of the current ICT day.
    pub(crate) async fn usage_today(
        &self,
        app: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<DailyUsage, AdminError> {
        let date = ict_date(now);
        let (window_start, window_end) = ict_day_window(date);
        let filter = UsageFilter {
            app: app.map(str::to_string),
            since: Some(window_start),
            until: Some(window_end),
            ..UsageFilter::default()
        };
        Ok(DailyUsage {
            ict_date: date,
            window_start,
            window_end,
            totals: self.usage_summary(&filter, None).await?.totals,
        })
    }

    // ------------------------------------------------------------ Runaway breakers

    /// Breakers, tripped ones first.
    pub(crate) async fn list_breakers(&self) -> Result<Vec<Breaker>, AdminError> {
        let now = Utc::now();
        let mut breakers: Vec<Breaker> = self
            .runaway()?
            .list_breakers()
            .await?
            .into_iter()
            .map(|record| Breaker::new(record, now))
            .collect();
        breakers.sort_by(|a, b| {
            (b.tripped, &a.record.scope_key).cmp(&(a.tripped, &b.record.scope_key))
        });
        Ok(breakers)
    }

    pub(crate) async fn trip_breaker(
        &self,
        scope_key: &str,
        duration_secs: Option<u64>,
        reason: Option<&str>,
    ) -> Result<Breaker, AdminError> {
        const DEFAULT_TRIP_SECS: u64 = 300;
        const MAX_TRIP_SECS: u64 = 7 * 24 * 60 * 60;
        if scope_key.trim().is_empty() {
            return Err(AdminError::invalid("scope_key must not be empty"));
        }
        let secs = duration_secs.unwrap_or(DEFAULT_TRIP_SECS);
        if secs == 0 || secs > MAX_TRIP_SECS {
            return Err(AdminError::invalid(format!(
                "duration_secs must be between 1 and {MAX_TRIP_SECS}"
            )));
        }
        let record = self
            .runaway()?
            .trip_breaker(scope_key, secs, reason)
            .await?;
        let now = Utc::now();
        let breaker = Breaker::new(record, now);
        let detail = breaker
            .record
            .reason
            .clone()
            .unwrap_or_else(|| "tripped by an admin".to_string());
        let mut event = PoolEvent::new(PoolEventKind::RunawayTripped, detail).scope(scope_key);
        if let Some(until) = breaker.record.tripped_until {
            event = event.until(until);
        }
        self.announce("runaway.trip", scope_key, event);
        Ok(breaker)
    }

    pub(crate) async fn reset_breaker(&self, scope_key: &str) -> Result<(), AdminError> {
        if !self.runaway()?.reset_breaker(scope_key).await? {
            let safe_scope = redact_secrets(scope_key, &[]);
            return Err(AdminError::NotFound(format!(
                "no runaway breaker for scope \"{safe_scope}\""
            )));
        }
        self.announce(
            "runaway.reset",
            scope_key,
            PoolEvent::new(PoolEventKind::RunawayReset, "reset by an admin").scope(scope_key),
        );
        Ok(())
    }

    // ------------------------------------------------------------ Overview and watch

    pub(crate) async fn overview(&self) -> Result<Overview, AdminError> {
        let now = Utc::now();
        let (replicas, directory, apps, today, breakers) = tokio::join!(
            self.provider.replicas().list_replicas(),
            self.directory(),
            self.list_apps(),
            self.usage_today(None, now),
            self.list_breakers(),
        );

        let mut reasons = Vec::new();
        let replicas = section(replicas, "replica registry", &mut reasons)
            .map(|(scope, items)| ReplicaSummary::new(scope, items));
        let directory = section(directory, "account pools", &mut reasons);
        let apps = section(apps, "app store", &mut reasons);
        let today = section(today, "usage store", &mut reasons);
        let breakers = section(breakers, "runaway guard", &mut reasons);
        let (pools, accounts) = directory.unzip();
        for pool in pools.iter().flatten() {
            if pool.status == PoolStatus::Exhausted {
                reasons.push(format!(
                    "pool \"{}\" has no available account",
                    pool.record.name
                ));
            }
        }

        let (serving, draining) = match &replicas {
            Some(replicas) => (replicas.serving > 0, replicas.draining > 0),
            // Without the registry this replica only knows its own state.
            None => (!self.is_draining(), self.is_draining()),
        };
        let status = if !serving && !draining {
            reasons.insert(0, "no replica is running".to_string());
            GatewayStatus::Stopped
        } else if !serving {
            reasons.insert(0, "every known replica is draining".to_string());
            GatewayStatus::Draining
        } else if reasons.is_empty() {
            GatewayStatus::Ok
        } else {
            GatewayStatus::Degraded
        };

        Ok(Overview {
            status,
            status_reasons: reasons,
            version: env!("CARGO_PKG_VERSION").to_string(),
            generated_at: now,
            replicas,
            accounts: accounts.map(|accounts| AccountCounts::of(&accounts)),
            pools: pools.map(|pools| PoolTotals::of(&pools)),
            apps: apps.map(|apps| AppTotals {
                total: apps.len() as u32,
                enabled: apps.iter().filter(|app| app.enabled).count() as u32,
                rotating: apps.iter().filter(|app| app.is_rotating(now)).count() as u32,
            }),
            today,
            runaway: breakers.map(|breakers| RunawayTotals {
                tracked: breakers.len() as u32,
                tripped: breakers.iter().filter(|breaker| breaker.tripped).count() as u32,
            }),
        })
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<PoolEvent> {
        self.provider.events().subscribe()
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.provider.replicas().is_draining()
    }

    // ------------------------------------------------------------ Transcripts

    pub(crate) async fn list_transcripts(
        &self,
        filter: &gateway_transcripts::TranscriptFilter,
    ) -> Result<gateway_transcripts::TranscriptPage, AdminError> {
        let transcripts = self
            .provider
            .transcripts()
            .ok_or_else(|| AdminError::not_configured("transcript storage"))?;
        transcripts.list(filter).await
    }

    pub(crate) async fn get_transcript(
        &self,
        id: &str,
    ) -> Result<gateway_transcripts::TranscriptRecord, AdminError> {
        let transcripts = self
            .provider
            .transcripts()
            .ok_or_else(|| AdminError::not_configured("transcript storage"))?;
        transcripts
            .get(id)
            .await?
            .ok_or_else(|| AdminError::NotFound(format!("transcript {id} not found")))
    }

    pub(crate) async fn get_transcript_raw(
        &self,
        id: &str,
        direction: gateway_transcripts::RawPayloadDirection,
    ) -> Result<(Option<String>, String, Vec<u8>), AdminError> {
        let transcripts = self
            .provider
            .transcripts()
            .ok_or_else(|| AdminError::not_configured("transcript storage"))?;
        let dir_label = match direction {
            gateway_transcripts::RawPayloadDirection::Request => "request",
            gateway_transcripts::RawPayloadDirection::Response => "response",
        };
        transcripts
            .get_raw_payload(id, direction)
            .await?
            .ok_or_else(|| {
                AdminError::NotFound(format!(
                    "raw {dir_label} payload for transcript {id} not found"
                ))
            })
    }

    pub(crate) async fn transcript_stats(
        &self,
    ) -> Result<gateway_transcripts::TranscriptStorageStats, AdminError> {
        let transcripts = self
            .provider
            .transcripts()
            .ok_or_else(|| AdminError::not_configured("transcript storage"))?;
        transcripts.stats().await
    }

    pub(crate) async fn ingest_transcript(
        &self,
        ingest: gateway_transcripts::ExternalTranscriptIngest,
    ) -> Result<gateway_transcripts::IngestOutcome, AdminError> {
        let transcripts = self
            .provider
            .transcripts()
            .ok_or_else(|| AdminError::not_configured("transcript storage"))?;
        transcripts.ingest(ingest).await
    }

    pub(crate) async fn export_transcript_one(
        &self,
        id: &str,
        include_raw: bool,
    ) -> Result<Option<gateway_transcripts::TranscriptExportItem>, AdminError> {
        let transcripts = self
            .provider
            .transcripts()
            .ok_or_else(|| AdminError::not_configured("transcript storage"))?;
        transcripts.export_one(id, include_raw).await
    }

    pub(crate) fn efficiency_default_window_days(&self) -> u32 {
        self.provider
            .efficiency()
            .map(|e| e.default_window_days())
            .unwrap_or(gateway_core::DEFAULT_EFFICIENCY_WINDOW_DAYS)
    }

    pub(crate) async fn record_efficiency_outcome(
        &self,
        outcome: &gateway_metering::NewEfficiencyOutcome,
    ) -> Result<gateway_metering::EfficiencyOutcomeRecord, AdminError> {
        let efficiency = self
            .provider
            .efficiency()
            .ok_or_else(|| AdminError::not_configured("efficiency scoring"))?;
        efficiency.record_outcome(outcome).await
    }

    pub(crate) async fn efficiency_scores(
        &self,
        query: &gateway_metering::EfficiencyQuery,
    ) -> Result<gateway_metering::EfficiencyScoresResponse, AdminError> {
        let efficiency = self
            .provider
            .efficiency()
            .ok_or_else(|| AdminError::not_configured("efficiency scoring"))?;
        efficiency.scores(query).await
    }
}

/// Maximum time span allowed for a single admin usage query (90 days).
pub const MAX_USAGE_RANGE_DAYS: i64 = 90;
/// Default lookback window when `since` is omitted on a usage query (30 days).
pub const DEFAULT_USAGE_RANGE_DAYS: i64 = 30;

fn resolve_time_range(filter: &UsageFilter, now: DateTime<Utc>) -> Result<UsageFilter, AdminError> {
    // RFC 3339 has no other years. Far beyond them, calendar arithmetic overflows and panics.
    if [filter.since, filter.until]
        .iter()
        .flatten()
        .any(|at| !(1..=9999).contains(&at.year()))
    {
        return Err(AdminError::invalid(
            "since and until must be in the years 0001 to 9999",
        ));
    }
    let until = filter.until.unwrap_or(now);
    let since = filter
        .since
        .unwrap_or_else(|| until - chrono::TimeDelta::days(DEFAULT_USAGE_RANGE_DAYS));
    if since >= until {
        return Err(AdminError::invalid(
            "the start time (since) must be before the end time (until)",
        ));
    }
    if until - since > chrono::TimeDelta::days(MAX_USAGE_RANGE_DAYS) {
        return Err(AdminError::invalid(format!(
            "the usage time range cannot exceed {MAX_USAGE_RANGE_DAYS} days"
        )));
    }
    let mut resolved = filter.clone();
    resolved.since = Some(since);
    resolved.until = Some(until);
    Ok(resolved)
}

/// One part of the overview. A part that fails must not hide the others.
fn section<T>(result: Result<T, AdminError>, name: &str, reasons: &mut Vec<String>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(AdminError::NotSupported(_)) => None,
        Err(err) => {
            err.log();
            reasons.push(format!("the {name} did not answer"));
            None
        }
    }
}
