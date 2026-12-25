use std::collections::{BTreeMap, HashMap};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_store::StoreError;

use crate::affinity::{AffinityStore, Binding, SessionKey};
use crate::cooldown::{Cooldown, CooldownPolicy, Failure, FailureKind};
use crate::envelope::SealedCredentials;
use crate::model::{model_from_key, model_key, Account, AccountState, LoginState, Pool, PoolState};
use crate::quota::{QuotaLimit, QuotaReading, QuotaUse, QuotaWindow, WindowKind};
use crate::refresh_lock::{
    begin, finish, new_login, BeginRefresh, FinishRefresh, RefreshResult, RefreshStart,
    RefreshTicket, StoredCredentials,
};
use crate::store::{
    check_kind, check_tokens, shared_login, unknown_account, CredentialStore, PoolStore,
};

/// Kind, model key, and source of a quota window.
type WindowKey = (WindowKind, String, &'static str);

struct Entry {
    account: Account,
    credentials: Option<StoredCredentials>,
    cooldowns: BTreeMap<String, Cooldown>,
    windows: BTreeMap<WindowKey, QuotaWindow>,
    last_turn: u64,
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
    pools: BTreeMap<String, Pool>,
    accounts: BTreeMap<String, Entry>,
    bindings: HashMap<SessionKey, Binding>,
    turns: u64,
}

impl Inner {
    fn entry(&mut self, account_id: &str) -> Result<&mut Entry, StoreError> {
        self.accounts
            .get_mut(account_id)
            .ok_or_else(|| unknown_account(account_id))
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
    async fn put_pool(&self, pool: &Pool, _now: DateTime<Utc>) -> Result<(), StoreError> {
        pool.validate()?;
        self.write().pools.insert(pool.name.clone(), pool.clone());
        Ok(())
    }

    async fn put_account(&self, account: &Account, _now: DateTime<Utc>) -> Result<(), StoreError> {
        account.validate()?;
        let mut inner = self.write();
        if !inner.pools.contains_key(&account.pool) {
            return Err(StoreError::InvalidInput(format!(
                "pool {:?} does not exist",
                account.pool
            )));
        }
        match inner.accounts.get_mut(&account.id) {
            Some(entry) => {
                account.check_same_identity(&entry.account)?;
                entry.account = account.clone();
            }
            None => {
                let entry = Entry {
                    account: account.clone(),
                    credentials: None,
                    cooldowns: BTreeMap::new(),
                    windows: BTreeMap::new(),
                    last_turn: 0,
                };
                inner.accounts.insert(account.id.clone(), entry);
            }
        }
        Ok(())
    }

    async fn delete_account(&self, account_id: &str) -> Result<bool, StoreError> {
        let mut inner = self.write();
        inner.bindings.retain(|_, b| b.account_id != account_id);
        Ok(inner.accounts.remove(account_id).is_some())
    }

    async fn pool_state(
        &self,
        pool: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PoolState>, StoreError> {
        let inner = self.read();
        let Some(pool) = inner.pools.get(pool) else {
            return Ok(None);
        };
        let accounts = inner
            .accounts
            .values()
            .filter(|entry| entry.account.pool == pool.name)
            .map(|entry| AccountState {
                account: entry.account.clone(),
                login: match &entry.credentials {
                    Some(c) => c.login_state(now),
                    None => LoginState::default(),
                },
                cooldowns: entry.cooldowns.values().cloned().collect(),
                windows: entry.windows.values().cloned().collect(),
            })
            .collect();
        Ok(Some(PoolState {
            pool: pool.clone(),
            accounts,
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
        let Some(entry) = inner.accounts.get_mut(&failure.account_id) else {
            return Ok(None);
        };
        if failure.is_about_old_credentials(entry.credentials.as_ref().map(|c| c.stored_at)) {
            return Ok(None);
        }
        let current = entry.cooldowns.remove(&key);
        // Without this, every model name that ever failed would stay.
        entry.cooldowns.retain(|_, c| !c.is_forgiven(now, policy));
        let mut cooldown = policy.after_failure(current.as_ref(), failure, now);
        cooldown.model = model_from_key(key.clone());
        entry.cooldowns.insert(key, cooldown.clone());
        Ok(Some(cooldown))
    }

    async fn record_success(
        &self,
        account_id: &str,
        model: Option<&str>,
        sent_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let key = model_key(model)?;
        if let Some(entry) = self.write().accounts.get_mut(account_id) {
            entry
                .cooldowns
                .retain(|own, c| !(own.is_empty() || *own == key) || c.last_failure_at >= sent_at);
        }
        Ok(())
    }

    async fn record_readings(
        &self,
        account_id: &str,
        readings: &[QuotaReading],
        read_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let windows = readings
            .iter()
            .map(|reading| {
                reading.validate()?;
                let model = model_key(reading.model.as_deref())?;
                let window = QuotaWindow {
                    kind: reading.kind,
                    model: model_from_key(model.clone()),
                    resets_at: reading.resets_at,
                    usage: QuotaUse::Reported {
                        used_pct: reading.used_pct,
                        read_at,
                    },
                };
                Ok(((reading.kind, model, window.usage.source()), window))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;

        let mut inner = self.write();
        let Some(entry) = inner.accounts.get_mut(account_id) else {
            return Ok(());
        };
        for (key, window) in windows {
            let newer_exists = entry.windows.get(&key).is_some_and(
                |old| matches!(old.usage, QuotaUse::Reported { read_at: at, .. } if at > read_at),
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

    async fn add_tokens(
        &self,
        account_id: &str,
        model: Option<&str>,
        tokens: i64,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        check_tokens(tokens)?;
        model_key(model)?;
        if let Some(entry) = self.write().accounts.get_mut(account_id) {
            let windows = entry.windows.values_mut();
            for window in windows.filter(|w| w.applies_to(model)) {
                window.add_tokens(tokens, now);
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
        inner.bindings.insert(key.clone(), to.clone());
        Ok(to.clone())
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
        account_id: &str,
        sealed: &SealedCredentials,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        let mut inner = self.write();
        let entry = inner.entry(account_id)?;
        check_kind(&entry.account, sealed)?;
        inner.check_not_shared(account_id, sealed)?;
        let entry = inner.entry(account_id)?;
        let stored = new_login(entry.credentials.take(), sealed.clone(), now);
        let version = stored.version;
        entry.set_credentials(stored);
        Ok(version)
    }

    async fn credentials(
        &self,
        account_id: &str,
    ) -> Result<Option<(Account, StoredCredentials)>, StoreError> {
        let inner = self.read();
        Ok(inner.accounts.get(account_id).and_then(|entry| {
            let credentials = entry.credentials.clone()?;
            Some((entry.account.clone(), credentials))
        }))
    }

    async fn expiring(
        &self,
        before: DateTime<Utc>,
    ) -> Result<Vec<(Account, StoredCredentials)>, StoreError> {
        let inner = self.read();
        let logins = inner.accounts.values().filter(|e| e.account.enabled);
        Ok(logins
            .filter_map(|entry| Some((entry.account.clone(), entry.credentials.clone()?)))
            .filter(|(_, c)| c.sealed.refresh_fingerprint.is_some())
            .filter(|(_, c)| c.sealed.expires_at.is_some_and(|at| at < before))
            .collect())
    }

    async fn begin_refresh(
        &self,
        start: &RefreshStart,
        now: DateTime<Utc>,
    ) -> Result<BeginRefresh, StoreError> {
        let mut inner = self.write();
        let entry = inner.accounts.get_mut(&start.account_id);
        Ok(match entry.and_then(|e| e.credentials.as_mut()) {
            Some(stored) => begin(stored, start, now),
            None => BeginRefresh::NotRenewable,
        })
    }

    async fn finish_refresh(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: DateTime<Utc>,
    ) -> Result<FinishRefresh, StoreError> {
        let mut inner = self.write();
        let id = &ticket.account_id;
        let entry = inner.accounts.get(id);
        let Some(mut stored) = entry.and_then(|e| e.credentials.clone()) else {
            return Ok(FinishRefresh::Superseded);
        };
        let version = stored.version;
        let outcome = finish(&mut stored, ticket, result, now);
        inner.check_not_shared(id, &stored.sealed)?;
        let entry = inner.entry(id)?;
        if stored.version == version {
            entry.credentials = Some(stored);
        } else {
            entry.set_credentials(stored);
        }
        Ok(outcome)
    }
}
