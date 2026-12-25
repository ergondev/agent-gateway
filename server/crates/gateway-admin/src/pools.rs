//! [`PoolDirectory`] backed by `gateway-pools`.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, Track};
use gateway_pools::{
    Account as PoolAccount, AffinityStore, CredentialStore, Credentials, DryRunRequest,
    EnvelopeError, EnvelopeKeys, Pool as GatewayPool, PoolScheduler, PoolStore,
    Secret as PoolSecret, SelectError, SkipReason as PoolSkipReason, StoredAccount, StoredPool,
    Strategy,
};

use crate::error::AdminError;
use crate::model::{AccountRecord, PoolRecord, QuotaWindow};
use crate::provider::{
    AccountChange, NewAccount, NewPool, PoolChange, PoolDirectory, RouteCandidate, RoutePlan,
    RouteQuery, SkipReason,
};
use crate::service::parse_provider;

/// Selection strategies accepted by `gateway-pools`.
const STRATEGIES: [&str; 3] = ["priority", "least_used", "round_robin"];

/// [`PoolDirectory`] backed by any `gateway-pools` store (Postgres or in-memory).
pub struct PoolsDirectory {
    store: Arc<dyn PoolStore>,
    affinity: Arc<dyn AffinityStore>,
    credentials: Arc<dyn CredentialStore>,
    scheduler: PoolScheduler,
    envelope_keys: Option<Arc<EnvelopeKeys>>,
}

impl PoolsDirectory {
    pub fn new(
        store: Arc<dyn PoolStore>,
        affinity: Arc<dyn AffinityStore>,
        credentials: Arc<dyn CredentialStore>,
        scheduler: PoolScheduler,
        envelope_keys: Option<Arc<EnvelopeKeys>>,
    ) -> Self {
        Self {
            store,
            affinity,
            credentials,
            scheduler,
            envelope_keys,
        }
    }

    pub fn store(&self) -> &Arc<dyn PoolStore> {
        &self.store
    }

    pub fn affinity(&self) -> &Arc<dyn AffinityStore> {
        &self.affinity
    }

    pub fn credentials(&self) -> &Arc<dyn CredentialStore> {
        &self.credentials
    }

    pub fn scheduler(&self) -> &PoolScheduler {
        &self.scheduler
    }

    fn require_envelope_keys(&self) -> Result<&Arc<EnvelopeKeys>, AdminError> {
        self.envelope_keys.as_ref().ok_or_else(|| {
            AdminError::NotSupported(
                "credential encryption keys (GATEWAY_ENVELOPE_KEYS) are not configured on this gateway"
                    .to_string(),
            )
        })
    }

    fn seal_api_key(
        &self,
        account_ref: &gateway_pools::AccountRef,
        secret: &crate::model::Secret,
    ) -> Result<gateway_pools::SealedCredentials, AdminError> {
        let keys = self.require_envelope_keys()?;
        let creds = Credentials::ApiKey(PoolSecret::new(secret.expose().to_string()));
        keys.seal(account_ref, &creds).map_err(map_envelope_error)
    }

    async fn check_pool_membership(
        &self,
        provider: gateway_core::ProviderKind,
        pool_name: &str,
        now: DateTime<Utc>,
    ) -> Result<(), AdminError> {
        let state = self.store.pool_state(pool_name, None, now).await?;
        match state {
            None => Err(AdminError::invalid_code(
                "unknown_pool",
                format!("pool \"{pool_name}\" does not exist"),
            )),
            Some(state) if state.pool.provider != provider => Err(AdminError::invalid_code(
                "provider_mismatch",
                format!(
                    "pool \"{pool_name}\" holds {} accounts, not {} accounts",
                    state.pool.provider.as_str(),
                    provider.as_str()
                ),
            )),
            Some(_) => Ok(()),
        }
    }
}

fn map_envelope_error(err: EnvelopeError) -> AdminError {
    AdminError::Backend(format!("failed to seal credentials: {err}"))
}

fn parse_strategy(raw: &str) -> Result<Strategy, AdminError> {
    match raw {
        "priority" => Ok(Strategy::Priority),
        "least_used" => Ok(Strategy::LeastUsed),
        "round_robin" => Ok(Strategy::RoundRobin),
        _ => Err(AdminError::invalid(format!(
            "unknown strategy \"{raw}\"; use one of: {}",
            STRATEGIES.join(", ")
        ))),
    }
}

fn strategy_name(strategy: Strategy) -> &'static str {
    match strategy {
        Strategy::Priority => "priority",
        Strategy::LeastUsed => "least_used",
        Strategy::RoundRobin => "round_robin",
    }
}

fn to_pool_threshold(pct: Option<i32>) -> Result<Option<u8>, AdminError> {
    match pct {
        None => Ok(None),
        Some(v) if (1..=100).contains(&v) => Ok(Some(v as u8)),
        Some(_) => Err(AdminError::invalid(
            "reserve_threshold_pct must be between 1 and 100",
        )),
    }
}

fn from_pool_threshold(pct: Option<u8>) -> Option<i32> {
    pct.map(i32::from)
}

fn track_for_auth_class(auth_class: CredentialKind) -> Track {
    match auth_class {
        CredentialKind::OAuth => Track::OAuthOfficialSdkCli,
        CredentialKind::ApiKey
        | CredentialKind::Local
        | CredentialKind::AiCloudSso
        | CredentialKind::None => Track::DirectHttp,
    }
}

fn to_pool_record(stored: StoredPool) -> PoolRecord {
    PoolRecord {
        name: stored.pool.name,
        provider: stored.pool.provider.as_str().to_string(),
        strategy: strategy_name(stored.pool.strategy).to_string(),
        reserve_threshold_pct: from_pool_threshold(stored.pool.reserve_threshold_pct),
        enabled: stored.pool.enabled,
        created_at: stored.created_at,
        updated_at: stored.updated_at,
    }
}

fn to_account_record(stored: StoredAccount, now: DateTime<Utc>) -> AccountRecord {
    let account = stored.state.account;
    let active_cooldown = stored
        .state
        .cooldowns
        .into_iter()
        .filter(|c| c.until > now)
        .max_by_key(|c| c.until);
    let (cooldown_until, cooldown_reason) = match active_cooldown {
        Some(c) => (Some(c.until), Some(c.reason.as_str().to_string())),
        None => (None, None),
    };
    let quota_windows = stored
        .state
        .windows
        .into_iter()
        .map(|w| QuotaWindow {
            name: w.kind.as_str().to_string(),
            used_pct: w.used_pct(now),
            resets_at: w.resets_at,
        })
        .collect();
    AccountRecord {
        id: account.id,
        provider: account.provider.as_str().to_string(),
        track: track_for_auth_class(account.auth_class),
        credential_kind: account.auth_class,
        pool_name: account.pool,
        priority: account.priority,
        enabled: account.enabled,
        has_credentials: stored.state.login.stored,
        cooldown_until,
        cooldown_reason,
        quota_windows,
        last_used_at: None,
        created_at: stored.created_at,
        updated_at: stored.updated_at,
    }
}

fn map_skip_reason(reason: PoolSkipReason) -> SkipReason {
    match reason {
        PoolSkipReason::PoolDisabled => SkipReason::PoolDisabled,
        PoolSkipReason::Disabled | PoolSkipReason::Excluded | PoolSkipReason::Unreadable => {
            SkipReason::AccountDisabled
        }
        PoolSkipReason::CoolingDown | PoolSkipReason::RefreshWaits => SkipReason::CoolingDown,
        PoolSkipReason::Reserved => SkipReason::QuotaReserved,
        PoolSkipReason::NoCredentials | PoolSkipReason::LoginEnded => {
            SkipReason::MissingCredentials
        }
        PoolSkipReason::WrongTrack
        | PoolSkipReason::WrongProvider
        | PoolSkipReason::WrongEngine
        | PoolSkipReason::MissingTag => SkipReason::TrackMismatch,
    }
}

#[async_trait]
impl PoolDirectory for PoolsDirectory {
    async fn list_pools(&self) -> Result<Vec<PoolRecord>, AdminError> {
        let pools = self.store.list_pools().await?;
        Ok(pools.into_iter().map(to_pool_record).collect())
    }

    async fn create_pool(&self, pool: NewPool) -> Result<(), AdminError> {
        let now = Utc::now();
        let provider = parse_provider(&pool.provider)?;
        let strategy = parse_strategy(&pool.strategy)?;
        let reserve_threshold_pct = to_pool_threshold(pool.reserve_threshold_pct)?;
        if self
            .store
            .pool_state(&pool.name, None, now)
            .await?
            .is_some()
        {
            return Err(AdminError::Conflict(format!(
                "pool \"{}\" already exists",
                pool.name
            )));
        }
        let mut gateway_pool = GatewayPool::new(&pool.name, provider, strategy);
        gateway_pool.reserve_threshold_pct = reserve_threshold_pct;
        gateway_pool.enabled = pool.enabled;
        self.store.put_pool(&gateway_pool, now).await?;
        Ok(())
    }

    async fn update_pool(&self, name: &str, change: PoolChange) -> Result<(), AdminError> {
        let now = Utc::now();
        let parsed_strategy = change.strategy.as_deref().map(parse_strategy).transpose()?;
        let parsed_threshold = change
            .reserve_threshold_pct
            .map(to_pool_threshold)
            .transpose()?;
        let Some(state) = self.store.pool_state(name, None, now).await? else {
            return Err(AdminError::NotFound(format!("pool \"{name}\" not found")));
        };
        let mut pool = state.pool;
        if let Some(strategy) = parsed_strategy {
            pool.strategy = strategy;
        }
        if let Some(threshold) = parsed_threshold {
            pool.reserve_threshold_pct = threshold;
        }
        if let Some(enabled) = change.enabled {
            pool.enabled = enabled;
        }
        self.store.put_pool(&pool, now).await?;
        Ok(())
    }

    async fn delete_pool(&self, name: &str) -> Result<(), AdminError> {
        let deleted = self.store.delete_pool(name).await?;
        if !deleted {
            return Err(AdminError::NotFound(format!("pool \"{name}\" not found")));
        }
        Ok(())
    }

    async fn list_accounts(&self) -> Result<Vec<AccountRecord>, AdminError> {
        let now = Utc::now();
        let accounts = self.store.list_accounts(now).await?;
        Ok(accounts
            .into_iter()
            .map(|a| to_account_record(a, now))
            .collect())
    }

    async fn create_account(&self, account: NewAccount) -> Result<(), AdminError> {
        let now = Utc::now();
        let provider = parse_provider(&account.provider)?;
        if self.store.account(&account.id).await?.is_some() {
            return Err(AdminError::Conflict(format!(
                "account \"{}\" already exists",
                account.id
            )));
        }
        self.check_pool_membership(provider, &account.pool_name, now)
            .await?;

        if account.credential.is_some() {
            self.require_envelope_keys()?;
        }

        let mut pool_account = PoolAccount::new(
            &account.id,
            &account.pool_name,
            provider,
            account.credential_kind,
        );
        pool_account.priority = account.priority;
        pool_account.enabled = account.enabled;

        let stored = self.store.put_account(&pool_account, now).await?;
        if let Some(secret) = account.credential.as_ref() {
            let account_ref = stored.reference().ok_or_else(|| {
                AdminError::Backend(format!("stored account {:?} has no uid", stored.id))
            })?;
            let sealed = match self.seal_api_key(&account_ref, secret) {
                Ok(sealed) => sealed,
                Err(err) => {
                    let _ = self.store.delete_account(&account.id).await;
                    return Err(err);
                }
            };
            if let Err(err) = self
                .credentials
                .put_credentials(&account_ref, &sealed, now)
                .await
            {
                let _ = self.store.delete_account(&account.id).await;
                return Err(err.into());
            }
        }
        Ok(())
    }

    async fn update_account(&self, id: &str, change: AccountChange) -> Result<(), AdminError> {
        let now = Utc::now();
        let Some(mut existing) = self.store.account(id).await? else {
            return Err(AdminError::NotFound(format!("account \"{id}\" not found")));
        };
        let existing_ref = existing.reference().ok_or_else(|| {
            AdminError::Backend(format!("stored account {:?} has no uid", existing.id))
        })?;
        let sealed = change
            .credential
            .as_ref()
            .map(|secret| self.seal_api_key(&existing_ref, secret))
            .transpose()?;
        if let Some(ref pool_name) = change.pool_name {
            self.check_pool_membership(existing.provider, pool_name, now)
                .await?;
            existing.pool = pool_name.clone();
        }
        if let Some(priority) = change.priority {
            existing.priority = priority;
        }
        if let Some(enabled) = change.enabled {
            existing.enabled = enabled;
        }
        let stored = self.store.put_account(&existing, now).await?;
        if let Some(sealed) = sealed {
            let account_ref = stored.reference().ok_or_else(|| {
                AdminError::Backend(format!("stored account {:?} has no uid", stored.id))
            })?;
            self.credentials
                .put_credentials(&account_ref, &sealed, now)
                .await?;
        }
        Ok(())
    }

    async fn delete_account(&self, id: &str) -> Result<(), AdminError> {
        let deleted = self.store.delete_account(id).await?;
        if !deleted {
            return Err(AdminError::NotFound(format!("account \"{id}\" not found")));
        }
        Ok(())
    }

    async fn clear_cooldown(&self, id: &str) -> Result<bool, AdminError> {
        if self.store.account(id).await?.is_none() {
            return Err(AdminError::NotFound(format!("account \"{id}\" not found")));
        }
        let cleared = self.store.clear_cooldown(id, Utc::now()).await?;
        Ok(cleared)
    }

    async fn plan_route(&self, query: &RouteQuery) -> Result<RoutePlan, AdminError> {
        let mut target_pools = Vec::new();
        if let Some(ref pool_name) = query.pool_name {
            if let Some(state) = self.store.pool_state(pool_name, None, query.now).await? {
                if query
                    .provider
                    .as_deref()
                    .is_none_or(|p| p == state.pool.provider.as_str())
                {
                    target_pools.push(state.pool);
                }
            }
        } else {
            for stored in self.store.list_pools().await? {
                if query
                    .provider
                    .as_deref()
                    .is_none_or(|p| p == stored.pool.provider.as_str())
                {
                    target_pools.push(stored.pool);
                }
            }
            target_pools.sort_by(|a, b| a.name.cmp(&b.name));
        }

        let model = (!query.model.is_empty()).then(|| query.model.clone());
        let mut candidates = Vec::new();
        let mut reason = String::new();
        let mut winner_found = false;

        for pool in target_pools {
            let req = DryRunRequest {
                pool: pool.name.clone(),
                app: "admin-dry-run".to_string(),
                track: query.track,
                model: model.clone(),
                session: query.session_id.clone(),
                request_id: "admin-dry-run".to_string(),
            };
            let dry_run = match self.scheduler.dry_run(&req, query.now).await {
                Ok(result) => result,
                Err(SelectError::UnknownPool(_)) => continue,
                Err(SelectError::Store(err)) => return Err(err.into()),
                Err(SelectError::NoAccount { .. }) => continue,
            };
            let is_sticky = dry_run
                .selected
                .as_ref()
                .is_some_and(|selection| selection.sticky);
            for candidate in dry_run.candidates {
                let is_selected = !winner_found && candidate.selected;
                if is_selected {
                    winner_found = true;
                    reason = if is_sticky {
                        format!("sticky session affinity in pool \"{}\"", pool.name)
                    } else {
                        match pool.strategy {
                            Strategy::LeastUsed => {
                                format!("least quota used in pool \"{}\"", pool.name)
                            }
                            Strategy::RoundRobin => {
                                format!("next in rotation in pool \"{}\"", pool.name)
                            }
                            Strategy::Priority => format!(
                                "first available account by priority ({}) in pool \"{}\"",
                                candidate.account.priority, pool.name
                            ),
                        }
                    };
                }
                let skip_reasons = candidate
                    .skip_reason
                    .map(map_skip_reason)
                    .into_iter()
                    .collect();
                candidates.push(RouteCandidate {
                    account_id: candidate.account.id,
                    pool_name: candidate.account.pool,
                    provider: candidate.account.provider.as_str().to_string(),
                    track: track_for_auth_class(candidate.account.auth_class),
                    priority: candidate.account.priority,
                    eligible: candidate.eligible,
                    selected: is_selected,
                    skip_reasons,
                    cooldown_until: candidate.cooldown_until,
                });
            }
        }

        Ok(RoutePlan { candidates, reason })
    }
}
