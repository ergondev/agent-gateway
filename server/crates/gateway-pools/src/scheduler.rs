use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_store::StoreError;
use thiserror::Error;

use crate::affinity::{AffinityStore, Binding, SessionKey};
use crate::cooldown::{add, Cooldown, CooldownPolicy, Failure};
use crate::model::{model_key, Account, AccountRef, Pool, Strategy};
use crate::quota::QuotaReading;
use crate::select::{
    candidates, candidates_with_optional_track, pick, Candidate, Rules, SelectRequest, SkipReason,
    Skipped,
};
use crate::store::{in_time, PoolStore};
use gateway_core::Track;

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

/// Request parameters for a side-effect-free selection dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunRequest {
    pub pool: String,
    pub app: String,
    pub track: Option<Track>,
    pub model: Option<String>,
    pub session: Option<String>,
    pub request_id: String,
}

/// One account evaluated during [`PoolScheduler::dry_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunCandidate {
    pub account: Account,
    pub eligible: bool,
    pub selected: bool,
    pub skip_reason: Option<SkipReason>,
    pub cooldown_until: Option<DateTime<Utc>>,
}

/// Result of [`PoolScheduler::dry_run`]. No affinity, turn, or cooldown state is mutated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunSelection {
    pub pool: Pool,
    pub selected: Option<Selection>,
    pub candidates: Vec<DryRunCandidate>,
    pub unreadable: Vec<String>,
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

    /// Evaluates selection rules for a request without mutating session affinity, round-robin
    /// turns, cooldowns, or quota counters.
    pub async fn dry_run(
        &self,
        request: &DryRunRequest,
        now: DateTime<Utc>,
    ) -> Result<DryRunSelection, SelectError> {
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
        let select_req = SelectRequest {
            pool: request.pool.clone(),
            app: request.app.clone(),
            track: request.track.unwrap_or(Track::DirectHttp),
            model: request.model.clone(),
            engine: None,
            tags: std::collections::BTreeSet::new(),
            session: request.session.clone(),
            request_id: request.request_id.clone(),
            exclude: std::collections::BTreeSet::new(),
        };
        let (open, skipped) = candidates_with_optional_track(
            &state,
            &select_req,
            request.track.is_some(),
            rules,
            now,
        );

        let spread = key
            .as_ref()
            .map_or(request.request_id.as_str(), SessionKey::as_str);
        let (selected, selected_id) = if let (Some(_), Some(Some(bound))) = (&key, &known) {
            if let Some(own) = open.iter().find(|c| c.state.account.id == bound.account_id) {
                (
                    Some(selection(own, true)),
                    Some(own.state.account.id.clone()),
                )
            } else {
                let chosen = self.peek_choose(state.pool.strategy, &open, spread).await;
                (
                    chosen.map(|c| selection(c, false)),
                    chosen.map(|c| c.state.account.id.clone()),
                )
            }
        } else if key.is_some() && known.is_none() {
            // Match live `select()` fallback when the affinity store fails or times out: hash
            // deterministically with a steady strategy instead of advancing turns or using live
            // quota ordering.
            let steady = match state.pool.strategy {
                Strategy::LeastUsed => Strategy::Priority,
                other => other,
            };
            let chosen = pick(steady, &open, spread);
            (
                chosen.map(|c| selection(c, false)),
                chosen.map(|c| c.state.account.id.clone()),
            )
        } else {
            let chosen = self.peek_choose(state.pool.strategy, &open, spread).await;
            (
                chosen.map(|c| selection(c, false)),
                chosen.map(|c| c.state.account.id.clone()),
            )
        };

        let skipped_map: std::collections::HashMap<&str, &Skipped> =
            skipped.iter().map(|s| (s.account_id.as_str(), s)).collect();
        let open_ids: std::collections::HashSet<&str> =
            open.iter().map(|c| c.state.account.id.as_str()).collect();

        let mut ranked: Vec<(&crate::model::AccountState, Option<&Candidate<'_>>)> = state
            .accounts
            .iter()
            .map(|acct_state| {
                let cand = open
                    .iter()
                    .find(|c| c.state.account.id == acct_state.account.id);
                (acct_state, cand)
            })
            .collect();
        ranked.sort_by(|(a, cand_a), (b, cand_b)| {
            let by_strategy = match state.pool.strategy {
                Strategy::LeastUsed => match (cand_a, cand_b) {
                    (Some(ca), Some(cb)) => cb.health.total_cmp(&ca.health),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
                Strategy::Priority | Strategy::RoundRobin => std::cmp::Ordering::Equal,
            };
            by_strategy
                .then(a.account.priority.cmp(&b.account.priority))
                .then(a.account.id.cmp(&b.account.id))
        });

        let candidates = ranked
            .into_iter()
            .map(|(acct_state, _)| {
                let id = acct_state.account.id.as_str();
                let eligible = open_ids.contains(id);
                let skip = skipped_map.get(id).copied();
                let cooldown_until = acct_state
                    .cooldowns
                    .iter()
                    .filter(|c| c.until > now)
                    .map(|c| c.until)
                    .max()
                    .or_else(|| skip.and_then(|s| s.until));
                DryRunCandidate {
                    account: acct_state.account.clone(),
                    eligible,
                    selected: selected_id.as_deref() == Some(id),
                    skip_reason: skip.map(|s| s.reason),
                    cooldown_until,
                }
            })
            .collect();

        Ok(DryRunSelection {
            pool: state.pool,
            selected,
            candidates,
            unreadable: state.unreadable,
        })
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

    async fn peek_choose<'c, 'a>(
        &self,
        strategy: Strategy,
        open: &'c [Candidate<'a>],
        key: &str,
    ) -> Option<&'c Candidate<'a>> {
        if strategy == Strategy::RoundRobin && !open.is_empty() {
            let ids: Vec<&str> = open.iter().map(|c| c.state.account.id.as_str()).collect();
            let turn = self.in_time(self.pools.peek_next_turn(&ids)).await;
            let turn = turn.unwrap_or_else(|error| {
                tracing::warn!(%error, "could not peek turn for a round-robin pool");
                None
            });
            let next = turn.and_then(|id| open.iter().find(|c| c.state.account.id == id));
            if next.is_some() {
                return next;
            }
        }
        pick(strategy, open, key)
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
