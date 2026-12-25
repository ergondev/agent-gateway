use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::CredentialKind;
use gateway_store::StoreError;
use thiserror::Error;
use tokio::sync::watch;
use tokio::time::{sleep, timeout, Instant};

use crate::cooldown::{add, to_delta, Backoff};
use crate::envelope::{Credentials, EnvelopeError, EnvelopeKeys, OAuthTokens, Secret};
use crate::hash::fraction;
use crate::model::Account;
use crate::refresh_lock::{
    BeginRefresh, BlockReason, FinishRefresh, RefreshResult, RefreshStart, RefreshTicket,
    StoredCredentials,
};
use crate::store::{in_time, CredentialStore};

/// How often a replica looks again while another replica refreshes.
const BUSY_POLL: Duration = Duration::from_millis(250);

/// Wait between attempts to store the result of a refresh.
const STORE_RETRY: Backoff = Backoff::new(Duration::from_millis(100), Duration::from_secs(5));

/// Asks a provider for new tokens, for example through its official SDK or CLI.
#[async_trait]
pub trait TokenRefresher: Send + Sync {
    /// Sends the refresh token once. It must not retry by itself.
    async fn refresh(
        &self,
        account: &Account,
        refresh_token: &Secret,
    ) -> Result<OAuthTokens, RefreshFailure>;

    /// True when the provider lets a refresh token be sent again after a lost answer.
    ///
    /// The default is `false`, which is safe for every provider.
    fn reusable_token(&self, _account: &Account) -> bool {
        false
    }
}

/// What a failed refresh means for the refresh token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenFate {
    /// The provider surely did not use it, for example because it limits the rate.
    NotUsed { retry_after: Option<Duration> },
    /// The provider said that it is not valid any more, for example with `invalid_grant`.
    Rejected,
    /// Nobody knows, for example after a timeout. Use this when in doubt.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshFailure {
    /// Short fixed name for logs. It is `'static`, so it can never hold a token.
    pub code: &'static str,
    pub token: TokenFate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshConfig {
    /// Name of this replica, to find the holder of a lock.
    pub replica: String,
    /// A login is refreshed this long before its access token ends, but never before half of the
    /// token's life has passed.
    pub ahead: Duration,
    /// Every login is refreshed up to this much earlier. So logins that were stored together do not
    /// refresh together.
    pub jitter: Duration,
    /// An access token with less time left is refreshed first, if that is possible.
    pub min_left: Duration,
    /// When the provider refuses an access token that is younger than this, there is no other
    /// refresh. A newer one will not help.
    pub min_age: Duration,
    /// Longest time for one request to the provider.
    pub request_timeout: Duration,
    /// Time to store the result after the request. The lock is held for both.
    pub store_margin: Duration,
    /// Longest time for one call of the store. A call can hang while the database fails over. Must
    /// be shorter than `store_margin`, so there is time for another call.
    pub store_timeout: Duration,
    /// Wait after a failure that did not use the token.
    pub backoff: Backoff,
    /// Most logins that one call of [`OAuthRefreshManager::refresh_due`] refreshes at a time.
    pub parallel: usize,
}

impl Default for RefreshConfig {
    fn default() -> Self {
        const MINUTE: Duration = Duration::from_secs(60);
        Self {
            replica: "gateway".to_string(),
            ahead: MINUTE.saturating_mul(30),
            jitter: MINUTE.saturating_mul(15),
            min_left: MINUTE,
            min_age: MINUTE.saturating_mul(5),
            request_timeout: Duration::from_secs(15),
            store_margin: Duration::from_secs(45),
            store_timeout: Duration::from_secs(10),
            backoff: Backoff::new(Duration::from_secs(30), MINUTE.saturating_mul(15)),
            parallel: 4,
        }
    }
}

impl RefreshConfig {
    /// How long a refresh holds the lock, and the longest time that a caller waits for it.
    fn lease(&self) -> Duration {
        self.request_timeout.saturating_add(self.store_margin)
    }
}

/// What a request signs in with. The refresh token is not part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub kind: CredentialKind,
    /// The API key or the access token.
    pub secret: Secret,
    /// Names the stored credentials. See [`OAuthRefreshManager::refused`].
    pub version: i64,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Error)]
pub enum RefreshError {
    #[error("the account does not exist, or it has no credentials")]
    NoCredentials,

    #[error("the login has ended, and only a new login helps")]
    LoginEnded(Option<BlockReason>),

    #[error("the last refresh failed, and the next one can start at {until}")]
    Waits { until: DateTime<Utc> },

    #[error("the provider refuses credentials that cannot be newer")]
    Refused,

    #[error(transparent)]
    Envelope(#[from] EnvelopeError),

    #[error("{0}")]
    Store(Arc<StoreError>),

    #[error("the refresh takes too long")]
    TimedOut,

    #[error("the refresh was stopped")]
    Stopped,
}

impl From<StoreError> for RefreshError {
    fn from(error: StoreError) -> Self {
        Self::Store(Arc::new(error))
    }
}

type Outcome = Result<Access, RefreshError>;
type Pending = watch::Receiver<Option<Outcome>>;

/// Keeps OAuth logins fresh. All replicas together send every refresh token at most once.
///
/// A refresh runs in its own task. A caller that goes away does not stop it, so its result is never
/// lost. Tokens leave the process only as sealed envelopes.
#[derive(Clone)]
pub struct OAuthRefreshManager {
    inner: Arc<Inner>,
}

struct Inner {
    store: Arc<dyn CredentialStore>,
    refresher: Arc<dyn TokenRefresher>,
    keys: EnvelopeKeys,
    config: RefreshConfig,
    running: Mutex<Running>,
}

#[derive(Default)]
struct Running {
    closed: bool,
    by_account: HashMap<String, Pending>,
}

/// A login that can be refreshed.
struct Login {
    account: Account,
    version: i64,
    refresh_token: Secret,
    fingerprint: String,
}

/// Time that starts at the `now` of the caller and goes on with the monotonic clock.
#[derive(Clone, Copy)]
struct Clock {
    at: DateTime<Utc>,
    since: Instant,
}

impl Clock {
    fn starting(at: DateTime<Utc>) -> Self {
        Self {
            at,
            since: Instant::now(),
        }
    }

    fn now(&self) -> DateTime<Utc> {
        add(self.at, self.since.elapsed())
    }
}

impl OAuthRefreshManager {
    pub fn new(
        store: Arc<dyn CredentialStore>,
        refresher: Arc<dyn TokenRefresher>,
        keys: EnvelopeKeys,
        config: RefreshConfig,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                refresher,
                keys,
                config,
                running: Mutex::default(),
            }),
        }
    }

    /// Seals and stores a new login or key. Returns its version.
    pub async fn sign_in(
        &self,
        account_id: &str,
        credentials: &Credentials,
        now: DateTime<Utc>,
    ) -> Result<i64, RefreshError> {
        let sealed = self.inner.keys.seal(account_id, credentials)?;
        let stored = self.inner.store.put_credentials(account_id, &sealed, now);
        Ok(self.in_time(stored).await?)
    }

    /// The key or access token of an account.
    ///
    /// Starts a refresh when it is due, and waits for it only if the access token cannot be used
    /// any more. The caller can stop waiting at any time.
    pub async fn access(&self, account_id: &str, now: DateTime<Utc>) -> Outcome {
        let clock = Clock::starting(now);
        let (account, stored) = self.load(account_id).await?;
        let current = self.open(account_id, &stored)?;
        if !self.is_due(account_id, &stored, now) {
            return Ok(current);
        }
        let ends_by = |time| current.expires_at.is_some_and(|end| end <= time);
        let renewed = match self.start(account, &stored, now) {
            Ok(_) if !ends_by(add(now, self.inner.config.min_left)) => return Ok(current),
            Ok(pending) => self.outcome(pending).await,
            Err(error) => Err(error),
        };
        // A token that still works is better than an error.
        if renewed.is_err() && !ends_by(clock.now()) {
            return Ok(current);
        }
        renewed
    }

    /// Better credentials after the provider refused those of `version` (HTTP 401).
    ///
    /// On an error, report [`crate::FailureKind::Unauthorized`] to the scheduler.
    pub async fn refused(&self, account_id: &str, version: i64, now: DateTime<Utc>) -> Outcome {
        let (account, stored) = self.load(account_id).await?;
        if stored.version != version {
            return self.open(account_id, &stored);
        }
        let min_age = self.inner.config.min_age;
        let refreshed_at = stored.refresh.refreshed_at;
        let young = refreshed_at.is_some_and(|at| add(at, min_age) > now);
        if account.auth_class != CredentialKind::OAuth || young {
            return Err(RefreshError::Refused);
        }
        self.outcome(self.start(account, &stored, now)?).await
    }

    /// Refreshes every login that is due, and waits for the results.
    ///
    /// Every replica can call this about once a minute. It keeps logins alive that get no requests.
    pub async fn refresh_due(&self, now: DateTime<Utc>) -> Result<(), RefreshError> {
        let config = &self.inner.config;
        let clock = Clock::starting(now);
        let before = add(now, config.ahead.saturating_add(config.jitter));
        let mut due = self.in_time(self.inner.store.expiring(before)).await?;
        due.retain(|(account, stored)| self.is_due(&account.id, stored, now));
        for group in due.chunks(config.parallel.max(1)) {
            let mut running = Vec::new();
            for (account, stored) in group {
                match self.start(account.clone(), stored, clock.now()) {
                    Ok(pending) => running.push(pending),
                    Err(RefreshError::Envelope(error)) => {
                        tracing::error!(account = %account.id, %error, "a login cannot be opened");
                    }
                    // The refresh that failed has already been logged.
                    Err(_) => {}
                }
            }
            for pending in running {
                // Every refresh logs its own result.
                let _ = self.outcome(pending).await;
            }
        }
        Ok(())
    }

    /// Starts no more refreshes, and waits until the running ones are stored. A refresh that is cut
    /// off can cost the login.
    ///
    /// Call it on shutdown, after the last request has ended. A request that still waits for the
    /// refresh of another replica gets [`RefreshError::Stopped`].
    ///
    /// It has no time limit of its own. While the store is down, it waits for the store.
    pub async fn drain(&self) {
        let running: Vec<Pending> = {
            let mut running = self.running();
            running.closed = true;
            running.by_account.values().cloned().collect()
        };
        for mut pending in running {
            // The task drops its sender at the very end.
            while pending.changed().await.is_ok() {}
        }
    }

    async fn load(&self, id: &str) -> Result<(Account, StoredCredentials), RefreshError> {
        let found = self.in_time(self.inner.store.credentials(id)).await?;
        found.ok_or(RefreshError::NoCredentials)
    }

    fn open(&self, account_id: &str, stored: &StoredCredentials) -> Outcome {
        let credentials = self.inner.keys.open(account_id, &stored.sealed)?;
        Ok(Access {
            kind: credentials.kind(),
            expires_at: credentials.expires_at(),
            version: stored.version,
            secret: match credentials {
                Credentials::ApiKey(key) => key,
                Credentials::OAuth(tokens) => tokens.access_token,
            },
        })
    }

    fn is_due(&self, account_id: &str, stored: &StoredCredentials, now: DateTime<Utc>) -> bool {
        let Some(end) = stored.sealed.expires_at else {
            return false;
        };
        let config = &self.inner.config;
        let jitter = config
            .jitter
            .mul_f64(fraction(&[account_id, &stored.version.to_string()]));
        let early = to_delta(config.ahead.saturating_add(jitter));
        // An access token with a short life must not be refreshed for every request.
        let half = stored.refresh.refreshed_at.map(|at| at + (end - at) / 2);
        half.is_none_or(|half| now >= half.min(end))
            && end.checked_sub_signed(early).is_none_or(|due| now >= due)
    }

    async fn outcome(&self, mut pending: Pending) -> Outcome {
        let told = pending.wait_for(Option::is_some);
        match timeout(self.inner.config.lease(), told).await {
            Ok(Ok(told)) => told.clone().unwrap_or(Err(RefreshError::Stopped)),
            Ok(Err(_)) => Err(RefreshError::Stopped),
            Err(_) => Err(RefreshError::TimedOut),
        }
    }

    /// Joins the refresh of this account that runs in this replica, or starts one.
    fn start(
        &self,
        account: Account,
        stored: &StoredCredentials,
        now: DateTime<Utc>,
    ) -> Result<Pending, RefreshError> {
        let Some(fingerprint) = stored.sealed.refresh_fingerprint.clone() else {
            return Err(RefreshError::LoginEnded(None));
        };
        if let Some(reason) = stored.refresh.blocks(&fingerprint) {
            return Err(RefreshError::LoginEnded(Some(reason)));
        }
        if let Some(until) = stored.refresh.retry_at.filter(|at| *at > now) {
            return Err(RefreshError::Waits { until });
        }
        let refresh_token = match self.inner.keys.open(&account.id, &stored.sealed)? {
            Credentials::OAuth(tokens) => tokens.refresh_token,
            Credentials::ApiKey(_) => None,
        }
        .ok_or(RefreshError::LoginEnded(None))?;
        let login = Login {
            version: stored.version,
            refresh_token,
            fingerprint,
            account,
        };

        let mut running = self.running();
        if let Some(pending) = running.by_account.get(&login.account.id) {
            return Ok(pending.clone());
        }
        if running.closed {
            return Err(RefreshError::Stopped);
        }
        let (tell, pending) = watch::channel(None);
        running
            .by_account
            .insert(login.account.id.clone(), pending.clone());
        let manager = self.clone();
        let clock = Clock::starting(now);
        tokio::spawn(async move {
            let _entry = RunningEntry {
                manager: &manager,
                account_id: &login.account.id,
            };
            manager.refresh(&login, clock, &tell).await;
        });
        Ok(pending)
    }

    /// Refreshes a login, or waits for the replica that does. Tells the outcome as soon as it is
    /// known.
    async fn refresh(&self, login: &Login, clock: Clock, tell: &watch::Sender<Option<Outcome>>) {
        let tell = |outcome: Outcome| {
            tell.send_replace(Some(outcome));
        };
        let config = &self.inner.config;
        let attempt_id = match self.inner.keys.random_id() {
            Ok(id) => id,
            Err(error) => return tell(Err(error.into())),
        };
        let start = RefreshStart {
            account_id: login.account.id.clone(),
            attempt_id,
            holder: config.replica.clone(),
            replaces: login.version,
            lease: config.lease(),
            reusable_token: self.inner.refresher.reusable_token(&login.account),
        };
        loop {
            let begun = self.inner.store.begin_refresh(&start, clock.now());
            match self.in_time(begun).await {
                Ok(BeginRefresh::Go(ticket)) => {
                    return tell(self.send(login, &ticket, clock).await)
                }
                Ok(BeginRefresh::Newer(stored)) => {
                    return tell(self.open(&login.account.id, &stored));
                }
                Ok(BeginRefresh::Busy) => {
                    sleep(BUSY_POLL).await;
                    // This replica has sent nothing, so its shutdown need not wait for the other.
                    if self.running().closed {
                        return tell(Err(RefreshError::Stopped));
                    }
                }
                Ok(BeginRefresh::Wait { until }) => {
                    return tell(Err(RefreshError::Waits { until }))
                }
                Ok(BeginRefresh::CutOff { holder }) => {
                    tracing::error!(
                        account = %login.account.id,
                        replica = %holder,
                        "a token refresh was cut off, and only a new login helps"
                    );
                    let reason = BlockReason::UnknownOutcome;
                    return tell(Err(RefreshError::LoginEnded(Some(reason))));
                }
                Ok(BeginRefresh::Blocked(reason)) => {
                    return tell(Err(RefreshError::LoginEnded(Some(reason))));
                }
                Ok(BeginRefresh::NotRenewable) => return tell(Err(RefreshError::LoginEnded(None))),
                Err(error) => {
                    tracing::warn!(account = %login.account.id, %error, "a token refresh cannot start");
                    tell(Err(error.into()));
                    // The lock may be taken, and only the answer lost. The token was not sent, so
                    // the lock must be given back. Otherwise the login would count as lost.
                    let ticket = RefreshTicket {
                        account_id: start.account_id,
                        attempt_id: start.attempt_id,
                        fingerprint: login.fingerprint.clone(),
                        failures: 0,
                    };
                    let result = RefreshResult::NotUsed {
                        code: "not_sent",
                        retry_at: clock.now(),
                    };
                    let _ = self.finish(&ticket, &result, clock).await;
                    return;
                }
            }
        }
    }

    /// Sends the refresh token and stores the result.
    async fn send(&self, login: &Login, ticket: &RefreshTicket, clock: Clock) -> Outcome {
        let id = &login.account.id;
        let call = self
            .inner
            .refresher
            .refresh(&login.account, &login.refresh_token);
        let answer = timeout(self.inner.config.request_timeout, call)
            .await
            .unwrap_or(Err(RefreshFailure {
                code: "timeout",
                token: TokenFate::Unknown,
            }));
        let (result, new) = match answer {
            Ok(mut tokens) => {
                // Without a new refresh token, the old one stays valid (RFC 6749, section 6).
                tokens
                    .refresh_token
                    .get_or_insert_with(|| login.refresh_token.clone());
                let new = Credentials::OAuth(tokens);
                match self.inner.keys.seal(id, &new) {
                    Ok(sealed) => (RefreshResult::Renewed(sealed), Some(new)),
                    Err(_) => (self.failed(login, ticket, UNUSABLE, clock), None),
                }
            }
            Err(failure) => (self.failed(login, ticket, failure, clock), None),
        };

        let finished = self
            .finish(ticket, &result, clock)
            .await
            .inspect_err(|error| {
                tracing::error!(account = %id, %error, "the result of a token refresh is refused");
            })?;
        match (finished, result, new) {
            (FinishRefresh::Stored { version }, _, Some(Credentials::OAuth(tokens))) => {
                tracing::info!(account = %id, version, "a login was refreshed");
                Ok(Access {
                    kind: CredentialKind::OAuth,
                    secret: tokens.access_token,
                    version,
                    expires_at: tokens.expires_at,
                })
            }
            (FinishRefresh::Recorded, RefreshResult::NotUsed { code, retry_at }, _) => {
                tracing::warn!(account = %id, code, until = %retry_at, "a token refresh failed");
                Err(RefreshError::Waits { until: retry_at })
            }
            (FinishRefresh::Recorded, RefreshResult::Lost { code, reason }, _) => {
                tracing::error!(
                    account = %id,
                    code,
                    reason = reason.as_str(),
                    "a login has ended, and only a new login helps"
                );
                Err(RefreshError::LoginEnded(Some(reason)))
            }
            // A new login was stored during the refresh.
            _ => {
                let (_, stored) = self.load(id).await?;
                self.open(id, &stored)
            }
        }
    }

    fn failed(
        &self,
        login: &Login,
        ticket: &RefreshTicket,
        failure: RefreshFailure,
        clock: Clock,
    ) -> RefreshResult {
        let code = failure.code;
        let reusable = self.inner.refresher.reusable_token(&login.account);
        let retry_after = match failure.token {
            TokenFate::NotUsed { retry_after } => retry_after,
            TokenFate::Unknown if reusable => None,
            TokenFate::Unknown => {
                let reason = BlockReason::UnknownOutcome;
                return RefreshResult::Lost { code, reason };
            }
            TokenFate::Rejected => {
                let reason = BlockReason::Rejected;
                return RefreshResult::Lost { code, reason };
            }
        };
        let backoff = &self.inner.config.backoff;
        let wait = backoff.delay(ticket.failures.saturating_add(1));
        RefreshResult::NotUsed {
            code,
            retry_at: add(clock.now(), wait.max(retry_after.unwrap_or_default())),
        }
    }

    /// Stores a result. It tries until the store answers, because a new refresh token exists only
    /// here.
    async fn finish(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        clock: Clock,
    ) -> Result<FinishRefresh, StoreError> {
        let mut tries = 0;
        loop {
            let stored = self.inner.store.finish_refresh(ticket, result, clock.now());
            match self.in_time(stored).await {
                Err(error @ (StoreError::Unavailable(_) | StoreError::Backend(_))) => {
                    tries += 1;
                    tracing::error!(
                        account = %ticket.account_id,
                        tries,
                        %error,
                        "the result of a token refresh is not stored yet"
                    );
                    sleep(STORE_RETRY.delay(tries)).await;
                }
                answer => return answer,
            }
        }
    }

    async fn in_time<T>(
        &self,
        call: impl std::future::Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        in_time(self.inner.config.store_timeout, call).await
    }

    fn running(&self) -> MutexGuard<'_, Running> {
        let running = &self.inner.running;
        running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

const UNUSABLE: RefreshFailure = RefreshFailure {
    code: "unusable_tokens",
    token: TokenFate::Unknown,
};

/// Ends the entry of a refresh, also when its task panics.
struct RunningEntry<'a> {
    manager: &'a OAuthRefreshManager,
    account_id: &'a str,
}

impl Drop for RunningEntry<'_> {
    fn drop(&mut self) {
        self.manager.running().by_account.remove(self.account_id);
    }
}
