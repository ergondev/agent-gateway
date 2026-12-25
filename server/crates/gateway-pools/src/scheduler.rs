use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_store::StoreError;
use thiserror::Error;

use crate::affinity::{AffinityStore, Binding, SessionKey};
use crate::cooldown::{add, Cooldown, CooldownPolicy, Failure};
use crate::model::{model_key, Account, AccountRef, Strategy};
use crate::quota::QuotaReading;
use crate::select::{candidates, pick, Candidate, Rules, SelectRequest, Skipped};
use crate::store::{in_time, PoolStore};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerConfig {
    pub cooldowns: CooldownPolicy,
    /// A provider reading older than this never holds an account back.
    pub max_reading_age: Duration,
    /// A session keeps its account this long after its last request.
    pub affinity_ttl: Duration,
    /// Longest time that a request waits for the affinity store, for each of its calls.
    pub affinity_timeout: Duration,
    /// Longest time for one call of the pool store.
    pub store_timeout: Duration,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            cooldowns: CooldownPolicy::default(),
            max_reading_age: Duration::from_secs(15 * 60),
            affinity_ttl: Duration::from_secs(6 * 60 * 60),
            affinity_timeout: Duration::from_millis(50),
            store_timeout: Duration::from_secs(10),
        }
    }
}

/// The account that serves a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub account: Account,
    /// True when the session already used this account.
    pub sticky: bool,
}

#[derive(Debug, Error)]
pub enum SelectError {
    #[error("pool {0:?} does not exist")]
    UnknownPool(String),

    #[error("no account of pool {pool:?} can serve the request")]
    NoAccount { pool: String, skipped: Vec<Skipped> },

    #[error(transparent)]
    Store(#[from] StoreError),
}

impl SelectError {
    /// When an account can serve again. `None` when waiting does not help.
    pub fn retry_at(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::NoAccount { skipped, .. } => skipped.iter().filter_map(|s| s.until).min(),
            _ => None,
        }
    }
}

/// Chooses accounts for requests, and learns from the results.
///
/// It keeps no state of its own, so any number of replicas can share the stores.
#[derive(Clone)]
pub struct PoolScheduler {
    pools: Arc<dyn PoolStore>,
    affinity: Arc<dyn AffinityStore>,
    config: SchedulerConfig,
}

impl PoolScheduler {
    pub fn new(
        pools: Arc<dyn PoolStore>,
        affinity: Arc<dyn AffinityStore>,
        config: SchedulerConfig,
    ) -> Self {
        Self {
            pools,
            affinity,
            config,
        }
    }

    /// Chooses the account for a request.
    ///
    /// A session stays on its account while that account can serve it. Then it moves, and stays on
    /// the new account. Problems of the affinity store never fail a request.
    ///
    /// Returns [`StoreError::InvalidInput`] for a model name that the stores cannot keep. Otherwise
    /// nothing could be recorded about the request later, and no limit would count it.
    pub async fn select(
        &self,
        request: &SelectRequest,
        now: DateTime<Utc>,
    ) -> Result<Selection, SelectError> {
        let key = request
            .session
            .as_deref()
            .map(|session| SessionKey::new(&request.pool, &request.app, session));
        let model = request.model.as_deref();
        model_key(model)?;
        let (state, known) = tokio::join!(
            self.in_time(self.pools.pool_state(&request.pool, model, now)),
            self.binding(key.as_ref(), now)
        );
        let state = state?.ok_or_else(|| SelectError::UnknownPool(request.pool.clone()))?;
        let rules = Rules {
            forgive_after: self.config.cooldowns.forgive_after,
            max_reading_age: self.config.max_reading_age,
        };
        let (open, skipped) = candidates(&state, request, rules, now);
        let find = |b: &Binding| open.iter().find(|c| c.state.account.id == b.account_id);

        if let (Some(key), Some(Some(bound))) = (&key, &known) {
            if let Some(own) = find(bound) {
                let ttl = self.config.affinity_ttl;
                // The first quarter of the time needs no write.
                if bound.expires_at < add(now, ttl - ttl / 4) {
                    self.bind(key, None, own, now).await;
                }
                return Ok(selection(own, true));
            }
        }

        let spread = key
            .as_ref()
            .map_or(request.request_id.as_str(), SessionKey::as_str);
        let strategy = state.pool.strategy;
        let chosen = if key.is_some() && known.is_none() {
            // The store did not say which account the session has. A hash gives the same answer on
            // every replica. Turns and the most quota left change with every request.
            let steady = match strategy {
                Strategy::LeastUsed => Strategy::Priority,
                other => other,
            };
            pick(steady, &open, spread)
        } else {
            self.choose(strategy, &open, spread).await
        };
        let Some(chosen) = chosen else {
            let pool = request.pool.clone();
            return Err(SelectError::NoAccount { pool, skipped });
        };
        let (Some(key), Some(bound)) = (&key, &known) else {
            // There is no session, or its account is not known. A guess must not replace it.
            return Ok(selection(chosen, false));
        };

        let from = bound.as_ref().map(|b| b.account_id.as_str());
        let held = self.bind(key, from, chosen, now).await;
        // Another replica may have bound the session first.
        let other = held
            .as_ref()
            .filter(|b| b.account_id != chosen.state.account.id);
        if let Some(other) = other.and_then(find) {
            return Ok(selection(other, true));
        }
        if let (Some(from), Some(to)) = (from, held) {
            // It does not move when the other replica chose an account that this request must avoid.
            if to.account_id == chosen.state.account.id {
                let (pool, to) = (&request.pool, &to.account_id);
                tracing::info!(%pool, %from, %to, "a session moves to another account");
            }
        }
        Ok(selection(chosen, false))
    }

    /// Rests an account after a failure. See [`PoolStore::record_failure`].
    pub async fn report_failure(
        &self,
        failure: &Failure,
        now: DateTime<Utc>,
    ) -> Result<Option<Cooldown>, StoreError> {
        let policy = &self.config.cooldowns;
        let recorded = self.pools.record_failure(failure, policy, now);
        let cooldown = self.in_time(recorded).await?;
        if let Some(c) = &cooldown {
            tracing::warn!(
                account = %failure.account.id,
                model = c.model.as_deref(),
                reason = c.reason.as_str(),
                failures = c.failures,
                until = %c.until,
                "an account rests"
            );
        }
        Ok(cooldown)
    }

    /// Ends the rest of an account. See [`PoolStore::record_success`].
    pub async fn report_success(
        &self,
        account: &AccountRef,
        model: Option<&str>,
        sent_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let recorded = self.pools.record_success(account, model, sent_at);
        self.in_time(recorded).await
    }

    /// Records what a request used, whether it succeeded or not: `tokens` for the limits of the
    /// operator, and `readings` that the provider sent. See [`PoolStore::record_usage`].
    pub async fn report_usage(
        &self,
        account: &AccountRef,
        model: Option<&str>,
        tokens: i64,
        readings: &[QuotaReading],
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let pools = &self.pools;
        let recorded = pools.record_usage(account, model, tokens, readings, now);
        self.in_time(recorded).await
    }

    /// The outer `None` means unknown: there is no session, or the store did not answer.
    async fn binding(
        &self,
        key: Option<&SessionKey>,
        now: DateTime<Utc>,
    ) -> Option<Option<Binding>> {
        self.if_in_time(self.affinity.binding(key?, now)).await
    }

    async fn bind(
        &self,
        key: &SessionKey,
        from: Option<&str>,
        to: &Candidate<'_>,
        now: DateTime<Utc>,
    ) -> Option<Binding> {
        let to = Binding {
            account_id: to.state.account.id.clone(),
            expires_at: add(now, self.config.affinity_ttl),
        };
        self.if_in_time(self.affinity.bind(key, from, &to, now))
            .await
    }

    /// The answer of the affinity store, or `None` if there is a problem with it.
    async fn if_in_time<T>(&self, call: impl Future<Output = Result<T, StoreError>>) -> Option<T> {
        in_time(self.config.affinity_timeout, call)
            .await
            .inspect_err(|error| tracing::warn!(%error, "the affinity store failed"))
            .ok()
    }

    async fn in_time<T>(
        &self,
        call: impl Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        in_time(self.config.store_timeout, call).await
    }

    async fn choose<'c, 'a>(
        &self,
        strategy: Strategy,
        open: &'c [Candidate<'a>],
        key: &str,
    ) -> Option<&'c Candidate<'a>> {
        if strategy == Strategy::RoundRobin {
            let ids: Vec<&str> = open.iter().map(|c| c.state.account.id.as_str()).collect();
            let turn = self.in_time(self.pools.take_turn(&ids)).await;
            let turn = turn.unwrap_or_else(|error| {
                tracing::warn!(%error, "no turn for a round-robin pool");
                None
            });
            let next = turn.and_then(|id| open.iter().find(|c| c.state.account.id == id));
            if next.is_some() {
                return next;
            }
        }
        pick(strategy, open, key)
    }
}

fn selection(chosen: &Candidate<'_>, sticky: bool) -> Selection {
    Selection {
        account: chosen.state.account.clone(),
        sticky,
    }
}
