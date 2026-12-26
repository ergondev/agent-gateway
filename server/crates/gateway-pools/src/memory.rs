use std::collections::{BTreeMap, HashMap};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_store::StoreError;

use crate::affinity::{AffinityStore, Binding, SessionKey};
use crate::cooldown::{Cooldown, CooldownPolicy, Failure, FailureKind};
use crate::envelope::{Credentials, EnvelopeError, EnvelopeKeys, SealedCredentials};
use crate::model::{
    model_from_key, model_key, Account, AccountPatch, AccountRef, AccountState, LoginState, Pool,
    PoolPatch, PoolState, StoredAccount, StoredPool,
};
use crate::quota::{QuotaLimit, QuotaReading, QuotaUse, QuotaWindow, WindowKind};
use crate::refresh_lock::{
    begin, check_new_token, finish, new_login, BeginRefresh, FinishRefresh, RefreshResult,
    RefreshStart, RefreshTicket, StoredCredentials, TokenUse,
};
use crate::store::{
    check_kind, check_usage, deleted_account, shared_login, unknown_account, CredentialStore,
    LoginPage, PoolStore,
};

/// Kind, model key, and source of a quota window.
type WindowKey = (WindowKind, String, &'static str);

struct PoolEntry {
    pool: Pool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

struct Entry {
    account: Account,
    /// What is known about the refresh token is not here, but in [`Inner::tokens`].
    credentials: Option<StoredCredentials>,
    /// By model key and reason.
    cooldowns: BTreeMap<(String, &'static str), Cooldown>,
    windows: BTreeMap<WindowKey, QuotaWindow>,
    last_turn: u64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl Entry {
    fn set_credentials(&mut self, credentials: StoredCredentials) {
        self.credentials = Some(credentials);
        self.cooldowns
            .retain(|_, c| c.reason != FailureKind::Unauthorized);
    }
}

#[derive(Default)]
struct Inner {
    pools: BTreeMap<String, PoolEntry>,
    accounts: BTreeMap<String, Entry>,
    bindings: HashMap<SessionKey, Binding>,
    /// Every refresh token that was ever sent, by its fingerprint. It outlives the accounts.
    tokens: HashMap<String, TokenUse>,
    turns: u64,
    /// Accounts that were ever created. The number is the uid of the next one.
    created: u64,
}

impl Inner {
    fn entry(&mut self, account_id: &str) -> Result<&mut Entry, StoreError> {
        self.accounts
            .get_mut(account_id)
            .ok_or_else(|| unknown_account(account_id))
    }

    /// The entry of exactly this account.
    fn entry_of(&self, account: &AccountRef) -> Option<&Entry> {
        let entry = self.accounts.get(&account.id)?;
        (entry.account.reference().as_ref() == Some(account)).then_some(entry)
    }

    /// The same, to change it.
    fn entry_of_mut(&mut self, account: &AccountRef) -> Option<&mut Entry> {
        let entry = self.accounts.get_mut(&account.id)?;
        (entry.account.reference().as_ref() == Some(account)).then_some(entry)
    }

    /// The credentials, with what is known about the refresh token.
    fn login(&self, entry: &Entry) -> Option<StoredCredentials> {
        let mut login = entry.credentials.clone()?;
        let token = login.sealed.refresh_fingerprint.as_ref();
        login.token = token.and_then(|token| self.tokens.get(token).cloned());
        Some(login)
    }

    fn page<'a>(
        &self,
        entries: impl Iterator<Item = &'a Entry>,
        after: Option<&str>,
        limit: usize,
    ) -> LoginPage {
        let logins: Vec<_> = entries
            .filter(|entry| after.is_none_or(|after| entry.account.id.as_str() > after))
            .filter_map(|entry| Some((entry.account.clone(), self.login(entry)?)))
            .take(limit)
            .collect();
        let last = logins.last().filter(|_| logins.len() == limit);
        LoginPage {
            next: last.map(|(account, _)| account.id.clone()),
            logins,
            unreadable: Vec::new(),
        }
    }

    fn check_not_shared(
        &self,
        account_id: &str,
        sealed: &SealedCredentials,
    ) -> Result<(), StoreError> {
        let Some(token) = &sealed.refresh_fingerprint else {
            return Ok(());
        };
        let shared = self.accounts.iter().any(|(id, entry)| {
            let stored = entry.credentials.as_ref();
            id != account_id
                && stored.is_some_and(|c| c.sealed.refresh_fingerprint.as_ref() == Some(token))
        });
        if shared {
            return Err(shared_login());
        }
        Ok(())
    }
}

/// Keeps everything in the memory of one process. For tests, and for a gateway with one replica.
#[derive(Default)]
pub struct InMemoryPoolStore {
    inner: RwLock<Inner>,
}

impl InMemoryPoolStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl PoolStore for InMemoryPoolStore {
    async fn put_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<(), StoreError> {
        pool.validate()?;
        let mut inner = self.write();
        match inner.pools.get_mut(&pool.name) {
            Some(entry) => {
                entry.pool = pool.clone();
                entry.updated_at = now;
            }
            None => {
                inner.pools.insert(
                    pool.name.clone(),
                    PoolEntry {
                        pool: pool.clone(),
                        created_at: now,
                        updated_at: now,
                    },
                );
            }
        }
        Ok(())
    }

    async fn create_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<(), StoreError> {
        pool.validate()?;
        let mut inner = self.write();
        if inner.pools.contains_key(&pool.name) {
            return Err(StoreError::Conflict(format!(
                "pool {:?} already exists",
                pool.name
            )));
        }
        inner.pools.insert(
            pool.name.clone(),
            PoolEntry {
                pool: pool.clone(),
                created_at: now,
                updated_at: now,
            },
        );
        Ok(())
    }

    async fn update_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<bool, StoreError> {
        pool.validate()?;
        let mut inner = self.write();
        let Some(entry) = inner.pools.get_mut(&pool.name) else {
            return Ok(false);
        };
        entry.pool = pool.clone();
        entry.updated_at = now;
        Ok(true)
    }

    async fn patch_pool(
        &self,
        name: &str,
        patch: &PoolPatch,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        patch.validate()?;
        let mut inner = self.write();
        let Some(entry) = inner.pools.get_mut(name) else {
            return Ok(false);
        };
        if let Some(strategy) = patch.strategy {
            entry.pool.strategy = strategy;
        }
        if let Some(threshold) = patch.reserve_threshold_pct {
            entry.pool.reserve_threshold_pct = threshold;
        }
        if let Some(enabled) = patch.enabled {
            entry.pool.enabled = enabled;
        }
        entry.updated_at = now;
        Ok(true)
    }

    async fn list_pools(&self) -> Result<Vec<StoredPool>, StoreError> {
        let inner = self.read();
        Ok(inner
            .pools
            .values()
            .map(|entry| StoredPool {
                pool: entry.pool.clone(),
                created_at: entry.created_at,
                updated_at: entry.updated_at,
            })
            .collect())
    }

    async fn delete_pool(&self, pool: &str) -> Result<bool, StoreError> {
        let mut inner = self.write();
        if !inner.pools.contains_key(pool) {
            return Ok(false);
        }
        let members = inner
            .accounts
            .values()
            .filter(|entry| entry.account.pool == pool)
            .count();
        if members > 0 {
            return Err(StoreError::Conflict(format!(
                "pool \"{pool}\" still holds accounts ({members}); move or delete them first"
            )));
        }
        inner.pools.remove(pool);
        Ok(true)
    }

    async fn put_account(
        &self,
        account: &Account,
        now: DateTime<Utc>,
    ) -> Result<Account, StoreError> {
        account.validate()?;
        let mut inner = self.write();
        if !inner.pools.contains_key(&account.pool) {
            return Err(StoreError::InvalidInput(format!(
                "pool {:?} does not exist",
                account.pool
            )));
        }
        let mut new = account.clone();
        match inner.accounts.get_mut(&account.id) {
            Some(entry) => {
                account.check_same_identity(&entry.account)?;
                new.uid.clone_from(&entry.account.uid);
                if new.track.is_none() {
                    new.track = entry.account.track;
                }
                entry.account = new.clone();
                entry.updated_at = now;
            }
            None if account.uid.is_some() => return Err(deleted_account(&account.id)),
            None => {
                inner.created += 1;
                new.uid = Some(inner.created.to_string());
                let entry = Entry {
                    account: new.clone(),
                    credentials: None,
                    cooldowns: BTreeMap::new(),
                    windows: BTreeMap::new(),
                    last_turn: 0,
                    created_at: now,
                    updated_at: now,
                };
                inner.accounts.insert(account.id.clone(), entry);
            }
        }
        Ok(new)
    }

    async fn create_account_with_credential(
        &self,
        account: &Account,
        credential: Option<(&EnvelopeKeys, &Credentials)>,
        now: DateTime<Utc>,
    ) -> Result<Account, StoreError> {
        account.validate()?;
        let mut inner = self.write();
        if !inner.pools.contains_key(&account.pool) {
            return Err(StoreError::InvalidInput(format!(
                "pool {:?} does not exist",
                account.pool
            )));
        }
        if inner.accounts.contains_key(&account.id) {
            return Err(StoreError::Conflict(format!(
                "account {:?} already exists",
                account.id
            )));
        }
        let next_uid = (inner.created + 1).to_string();
        let mut new = account.clone();
        new.uid = Some(next_uid);
        let stored_creds = if let Some((keys, creds)) = credential {
            let account_ref = new.reference().ok_or_else(|| {
                StoreError::Backend(format!("new account {:?} has no uid", new.id))
            })?;
            let sealed = keys.seal(&account_ref, creds).map_err(|err| match err {
                EnvelopeError::Invalid(msg) => StoreError::InvalidInput(msg.to_string()),
                other => StoreError::Backend(format!("failed to seal credentials: {other}")),
            })?;
            check_kind(&account_ref, &sealed)?;
            inner.check_not_shared(&new.id, &sealed)?;
            let token = sealed.refresh_fingerprint.as_ref();
            check_new_token(None, &sealed, token.and_then(|t| inner.tokens.get(t)))?;
            Some(new_login(None, sealed, now))
        } else {
            None
        };
        inner.created += 1;
        let entry = Entry {
            account: new.clone(),
            credentials: stored_creds,
            cooldowns: BTreeMap::new(),
            windows: BTreeMap::new(),
            last_turn: 0,
            created_at: now,
            updated_at: now,
        };
        inner.accounts.insert(account.id.clone(), entry);
        Ok(new)
    }

    async fn update_account_with_credential(
        &self,
        account: &Account,
        sealed: Option<&SealedCredentials>,
        now: DateTime<Utc>,
    ) -> Result<Option<Account>, StoreError> {
        account.validate()?;
        let mut inner = self.write();
        if !inner.pools.contains_key(&account.pool) {
            return Err(StoreError::InvalidInput(format!(
                "pool {:?} does not exist",
                account.pool
            )));
        }
        let Some(existing) = inner.accounts.get(&account.id) else {
            return Ok(None);
        };
        account.check_same_identity(&existing.account)?;
        let mut new = account.clone();
        new.uid.clone_from(&existing.account.uid);
        if new.track.is_none() {
            new.track = existing.account.track;
        }
        let stored_creds = if let Some(sealed) = sealed {
            let account_ref = new
                .reference()
                .ok_or_else(|| StoreError::Backend(format!("account {:?} has no uid", new.id)))?;
            check_kind(&account_ref, sealed)?;
            inner.check_not_shared(&new.id, sealed)?;
            let current = existing.credentials.as_ref();
            let token = sealed.refresh_fingerprint.as_ref();
            check_new_token(current, sealed, token.and_then(|t| inner.tokens.get(t)))?;
            Some(new_login(current, sealed.clone(), now))
        } else {
            None
        };
        let entry = inner.entry(&account.id)?;
        entry.account = new.clone();
        entry.updated_at = now;
        if let Some(creds) = stored_creds {
            entry.set_credentials(creds);
        }
        Ok(Some(new))
    }

    async fn patch_account_with_credential(
        &self,
        account_id: &str,
        patch: &AccountPatch,
        credential: Option<(&EnvelopeKeys, &Credentials)>,
        now: DateTime<Utc>,
    ) -> Result<Option<Account>, StoreError> {
        patch.validate()?;
        let mut inner = self.write();
        let Some(existing) = inner.accounts.get(account_id) else {
            return Ok(None);
        };
        let mut updated = existing.account.clone();
        if let Some(ref pool_name) = patch.pool {
            let Some(target_pool) = inner.pools.get(pool_name) else {
                return Err(StoreError::InvalidInput(format!(
                    "pool \"{pool_name}\" does not exist"
                )));
            };
            if target_pool.pool.provider != updated.provider {
                return Err(StoreError::InvalidInput(format!(
                    "pool \"{pool_name}\" holds {} accounts, not {} accounts",
                    target_pool.pool.provider.as_str(),
                    updated.provider.as_str()
                )));
            }
            updated.pool = pool_name.clone();
        }
        if let Some(priority) = patch.priority {
            updated.priority = priority;
        }
        if let Some(enabled) = patch.enabled {
            updated.enabled = enabled;
        }
        let stored_creds = if let Some((keys, creds)) = credential {
            let account_ref = updated.reference().ok_or_else(|| {
                StoreError::Backend(format!("account {:?} has no uid", updated.id))
            })?;
            let sealed = keys.seal(&account_ref, creds).map_err(|err| match err {
                EnvelopeError::Invalid(msg) => StoreError::InvalidInput(msg.to_string()),
                other => StoreError::Backend(format!("failed to seal credentials: {other}")),
            })?;
            check_kind(&account_ref, &sealed)?;
            inner.check_not_shared(&updated.id, &sealed)?;
            let current = existing.credentials.as_ref();
            let token = sealed.refresh_fingerprint.as_ref();
            check_new_token(current, &sealed, token.and_then(|t| inner.tokens.get(t)))?;
            Some(new_login(current, sealed, now))
        } else {
            None
        };
        let entry = inner.entry(account_id)?;
        entry.account = updated.clone();
        entry.updated_at = now;
        if let Some(creds) = stored_creds {
            entry.set_credentials(creds);
        }
        Ok(Some(updated))
    }

    async fn account(&self, account_id: &str) -> Result<Option<Account>, StoreError> {
        let inner = self.read();
        Ok(inner.accounts.get(account_id).map(|e| e.account.clone()))
    }

    async fn list_accounts(&self, now: DateTime<Utc>) -> Result<Vec<StoredAccount>, StoreError> {
        let inner = self.read();
        Ok(inner
            .accounts
            .values()
            .map(|entry| StoredAccount {
                state: AccountState {
                    account: entry.account.clone(),
                    login: inner
                        .login(entry)
                        .map_or_else(LoginState::default, |login| login.login_state(now)),
                    cooldowns: entry.cooldowns.values().cloned().collect(),
                    windows: entry.windows.values().cloned().collect(),
                },
                created_at: entry.created_at,
                updated_at: entry.updated_at,
            })
            .collect())
    }

    async fn delete_account(&self, account_id: &str) -> Result<bool, StoreError> {
        let mut inner = self.write();
        inner.bindings.retain(|_, b| b.account_id != account_id);
        Ok(inner.accounts.remove(account_id).is_some())
    }

    async fn clear_cooldown(
        &self,
        account_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut inner = self.write();
        let entry = inner.entry(account_id)?;
        let had_active = entry.cooldowns.values().any(|c| c.until > now);
        entry.cooldowns.clear();
        Ok(had_active)
    }

    async fn pool_state(
        &self,
        pool: &str,
        model: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<PoolState>, StoreError> {
        let inner = self.read();
        let Some(pool_entry) = inner.pools.get(pool) else {
            return Ok(None);
        };
        let pool = &pool_entry.pool;
        let accounts = inner
            .accounts
            .values()
            .filter(|entry| entry.account.pool == pool.name)
            .map(|entry| AccountState {
                account: entry.account.clone(),
                login: inner
                    .login(entry)
                    .map_or_else(LoginState::default, |login| login.login_state(now)),
                cooldowns: {
                    let cooldowns = entry.cooldowns.values();
                    cooldowns.filter(|c| c.applies_to(model)).cloned().collect()
                },
                windows: {
                    let windows = entry.windows.values();
                    windows.filter(|w| w.applies_to(model)).cloned().collect()
                },
            })
            .collect();
        Ok(Some(PoolState {
            pool: pool.clone(),
            accounts,
            unreadable: Vec::new(),
        }))
    }

    async fn record_failure(
        &self,
        failure: &Failure,
        policy: &CooldownPolicy,
        now: DateTime<Utc>,
    ) -> Result<Option<Cooldown>, StoreError> {
        let key = model_key(failure.model.as_deref())?;
        let mut inner = self.write();
        let Some(entry) = inner.entry_of_mut(&failure.account) else {
            return Ok(None);
        };
        if failure.is_about_old_credentials(entry.credentials.as_ref().map(|c| c.stored_at)) {
            return Ok(None);
        }
        let key = (key, failure.kind.as_str());
        let current = entry.cooldowns.remove(&key);
        // Without this, every model name that ever failed would stay.
        entry.cooldowns.retain(|_, c| !c.is_forgiven(now, policy));
        let mut cooldown = policy.after_failure(current.as_ref(), failure, now);
        cooldown.model = model_from_key(key.0.clone());
        entry.cooldowns.insert(key, cooldown.clone());
        Ok(Some(cooldown))
    }

    async fn record_success(
        &self,
        account: &AccountRef,
        model: Option<&str>,
        sent_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let key = model_key(model)?;
        if let Some(entry) = self.write().entry_of_mut(account) {
            entry.cooldowns.retain(|(own, _), c| {
                !(own.is_empty() || *own == key) || c.last_failure_at >= sent_at
            });
        }
        Ok(())
    }

    async fn record_usage(
        &self,
        account: &AccountRef,
        model: Option<&str>,
        tokens: i64,
        readings: &[QuotaReading],
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let (_, readings) = check_usage(model, tokens, readings)?;
        let mut inner = self.write();
        let Some(entry) = inner.entry_of_mut(account) else {
            return Ok(());
        };
        if tokens != 0 {
            let windows = entry.windows.values_mut();
            for window in windows.filter(|w| w.applies_to(model)) {
                window.add_tokens(tokens, now);
            }
        }
        for (reading, model) in readings {
            let window = QuotaWindow {
                kind: reading.kind,
                model: model_from_key(model.clone()),
                resets_at: reading.resets_at,
                usage: QuotaUse::Reported {
                    used_pct: reading.used_pct,
                    read_at: now,
                },
            };
            let key = (reading.kind, model, window.usage.source());
            let newer_exists = entry.windows.get(&key).is_some_and(
                |old| matches!(old.usage, QuotaUse::Reported { read_at, .. } if read_at > now),
            );
            if !newer_exists {
                entry.windows.insert(key, window);
            }
        }
        Ok(())
    }

    async fn set_limit(&self, account_id: &str, limit: &QuotaLimit) -> Result<(), StoreError> {
        limit.validate()?;
        let model = model_key(limit.model.as_deref())?;
        let mut inner = self.write();
        let entry = inner.entry(account_id)?;
        let new = QuotaWindow {
            kind: limit.kind,
            model: model_from_key(model.clone()),
            resets_at: None,
            usage: QuotaUse::Counted {
                used_tokens: 0,
                limit_tokens: limit.limit_tokens.unwrap_or(1),
            },
        };
        let key = (limit.kind, model, new.usage.source());
        match limit.limit_tokens {
            None => {
                entry.windows.remove(&key);
            }
            Some(tokens) => {
                let window = entry.windows.entry(key).or_insert(new);
                if let QuotaUse::Counted { limit_tokens, .. } = &mut window.usage {
                    *limit_tokens = tokens;
                }
            }
        }
        Ok(())
    }

    async fn take_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError> {
        let mut inner = self.write();
        inner.turns += 1;
        let turn = inner.turns;
        let next = inner
            .accounts
            .iter_mut()
            .filter(|(id, _)| account_ids.contains(&id.as_str()))
            .min_by_key(|(_, entry)| entry.last_turn);
        Ok(next.map(|(id, entry)| {
            entry.last_turn = turn;
            id.clone()
        }))
    }

    async fn peek_next_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError> {
        let inner = self.read();
        let next = inner
            .accounts
            .iter()
            .filter(|(id, _)| account_ids.contains(&id.as_str()))
            .min_by_key(|(_, entry)| entry.last_turn);
        Ok(next.map(|(id, _)| id.clone()))
    }
}

#[async_trait]
impl AffinityStore for InMemoryPoolStore {
    async fn binding(
        &self,
        key: &SessionKey,
        now: DateTime<Utc>,
    ) -> Result<Option<Binding>, StoreError> {
        let binding = self.read().bindings.get(key).cloned();
        Ok(binding.filter(|b| b.expires_at > now))
    }

    async fn bind(
        &self,
        key: &SessionKey,
        from: Option<&str>,
        to: &Binding,
        now: DateTime<Utc>,
    ) -> Result<Binding, StoreError> {
        let mut inner = self.write();
        let held = inner.bindings.get(key).filter(|b| {
            b.expires_at > now
                && b.account_id != to.account_id
                && Some(b.account_id.as_str()) != from
        });
        if let Some(held) = held {
            return Ok(held.clone());
        }
        inner.entry(&to.account_id)?;
        let mut new = to.clone();
        if let Some(old) = inner.bindings.get(key) {
            if old.account_id == new.account_id {
                new.expires_at = new.expires_at.max(old.expires_at);
            }
        }
        inner.bindings.insert(key.clone(), new.clone());
        Ok(new)
    }

    async fn purge(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let mut inner = self.write();
        let before = inner.bindings.len();
        inner.bindings.retain(|_, b| b.expires_at > now);
        Ok((before - inner.bindings.len()) as u64)
    }
}

#[async_trait]
impl CredentialStore for InMemoryPoolStore {
    async fn put_credentials(
        &self,
        account: &AccountRef,
        sealed: &SealedCredentials,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        check_kind(account, sealed)?;
        let mut inner = self.write();
        let Some(entry) = inner.entry_of(account) else {
            return Err(deleted_account(&account.id));
        };
        inner.check_not_shared(&account.id, sealed)?;
        let current = entry.credentials.as_ref();
        let token = sealed.refresh_fingerprint.as_ref();
        check_new_token(current, sealed, token.and_then(|t| inner.tokens.get(t)))?;
        let stored = new_login(current, sealed.clone(), now);
        let version = stored.version;
        inner.entry(&account.id)?.set_credentials(stored);
        Ok(version)
    }

    async fn credentials(
        &self,
        account: &AccountRef,
    ) -> Result<Option<StoredCredentials>, StoreError> {
        let inner = self.read();
        Ok(inner.entry_of(account).and_then(|entry| inner.login(entry)))
    }

    async fn expiring(
        &self,
        before: DateTime<Utc>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        let inner = self.read();
        let entries = inner.accounts.values().filter(|entry| {
            let login = inner.login(entry);
            entry.account.enabled
                && login.is_some_and(|login| {
                    login.sealed.refresh_fingerprint.is_some()
                        && login.sealed.expires_at.is_some_and(|at| at < before)
                        && login.token.is_none_or(|token| token.blocked().is_none())
                })
        });
        Ok(inner.page(entries, after, limit))
    }

    async fn all_credentials(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        let inner = self.read();
        Ok(inner.page(inner.accounts.values(), after, limit))
    }

    async fn replace_envelope(
        &self,
        account: &AccountRef,
        version: i64,
        envelope: &[u8],
    ) -> Result<bool, StoreError> {
        let mut inner = self.write();
        if inner.entry_of(account).is_none() {
            return Ok(false);
        }
        let stored = inner.entry(&account.id)?.credentials.as_mut();
        Ok(match stored.filter(|stored| stored.version == version) {
            Some(stored) => {
                stored.sealed.envelope = envelope.to_vec();
                true
            }
            None => false,
        })
    }

    async fn begin_refresh(
        &self,
        start: &RefreshStart,
        now: DateTime<Utc>,
    ) -> Result<BeginRefresh, StoreError> {
        let mut inner = self.write();
        let entry = inner.entry_of(&start.account);
        let Some(mut login) = entry.and_then(|entry| inner.login(entry)) else {
            return Ok(BeginRefresh::Gone);
        };
        let answer = begin(&mut login, start, now);
        // With any other answer, `login` can hold another token than the caller wants to send.
        if matches!(answer, BeginRefresh::Go(_) | BeginRefresh::CutOff { .. }) {
            if let Some(token) = login.token.take() {
                inner.tokens.insert(start.fingerprint.clone(), token);
            }
            inner.entry(&start.account.id)?.credentials = Some(login);
        }
        Ok(answer)
    }

    async fn finish_refresh(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: DateTime<Utc>,
    ) -> Result<FinishRefresh, StoreError> {
        let mut inner = self.write();
        let id = &ticket.account.id;
        let entry = inner.entry_of(&ticket.account);
        let mut login = entry.and_then(|entry| entry.credentials.clone());
        let mut token = inner.tokens.get(&ticket.fingerprint).cloned();
        let version = login.as_ref().map(|login| login.version);
        let outcome = finish(login.as_mut(), token.as_mut(), ticket, result, now);
        if let Some(login) = login {
            // Until here, nothing has changed. A refusal must leave everything as it was.
            inner.check_not_shared(id, &login.sealed)?;
            let entry = inner.entry(id)?;
            if Some(login.version) == version {
                entry.credentials = Some(login);
            } else {
                entry.set_credentials(login);
            }
        }
        if let Some(token) = token {
            inner.tokens.insert(ticket.fingerprint.clone(), token);
        }
        Ok(outcome)
    }
}
