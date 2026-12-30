use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::stream::{FuturesUnordered, StreamExt};
use gateway_core::{CredentialKind, ProviderKind};
use gateway_store::StoreError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;
use tokio::time::{sleep, timeout, Instant};

use crate::cooldown::{add, to_delta, Backoff};
use crate::envelope::{
    fingerprint, Credentials, EnvelopeError, EnvelopeKeys, EnvelopeWriteFormat, OAuthTokens,
    SealedCredentials, Secret,
};
use crate::hash::fraction;
use crate::model::{Account, AccountRef};
use crate::refresh_lock::{
    BeginRefresh, BlockReason, FinishRefresh, RefreshResult, RefreshStart, RefreshTicket,
    StoredCredentials, TokenUse,
};
use crate::store::{in_time, CredentialStore};

/// How often a replica looks again while another replica refreshes.
const BUSY_POLL: Duration = Duration::from_millis(250);

/// Wait between attempts to store a result while the store does not answer.
const STORE_RETRY: Backoff = Backoff::new(Duration::from_millis(100), Duration::from_secs(5));

/// The same after an error that stays until somebody repairs its cause.
const REPAIR_RETRY: Duration = Duration::from_secs(60);

/// Asks a provider for new tokens, for example through its official SDK or CLI.
#[async_trait]
pub trait TokenRefresher: Send + Sync {
    /// Sends the refresh token once. It must not retry by itself.
    ///
    /// It must also not give up once the request is sent. So limit only the time to connect. The
    /// manager waits much longer for the answer than the requests that need it, because a late
    /// answer can hold the only refresh token that still works.
    ///
    /// The [`TokenFate`] of a failure decides if the login goes on.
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

    /// True when at least one provider adapter is active and able to execute token refreshes.
    ///
    /// Returning `false` disables active background refresh ticks so expiring OAuth logins do not
    /// accumulate bogus failure counts or retry backoffs while no adapters are registered.
    fn is_active(&self) -> bool {
        true
    }

    /// True when this refresher has an adapter configured for `provider`.
    fn supports_provider(&self, _provider: ProviderKind) -> bool {
        true
    }
}

/// What a failed refresh means for the refresh token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenFate {
    /// The provider surely did not use it, so it can be sent again.
    ///
    /// Use this for every failure before the request was sent (see [`RefreshFailure::not_sent`]),
    /// and when the provider did not look at the request, for example because it limits the rate.
    NotUsed { retry_after: Option<Duration> },
    /// The provider said that it is not valid any more, for example with `invalid_grant`.
    Rejected,
    /// Nobody knows, for example because the connection broke before the answer came, or because the
    /// provider had an error of its own. Use this when in doubt.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshFailure {
    /// Short fixed name for logs. It is `'static`, so it can never hold a token.
    pub code: &'static str,
    pub token: TokenFate,
}

impl RefreshFailure {
    /// The request never left, for example because the host name has no address, the connection was
    /// refused, or the TLS handshake failed. The login stays, and the token is sent again later.
    pub const fn not_sent(code: &'static str) -> Self {
        Self {
            code,
            token: TokenFate::NotUsed { retry_after: None },
        }
    }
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
    /// Longest time that a request waits for a refresh. It then gets [`RefreshError::TimedOut`], and
    /// the refresh goes on without it.
    pub request_timeout: Duration,
    /// How much longer a refresh waits for the answer of the provider. When this ends too, the
    /// refresh token counts as lost, because the provider may have used it.
    pub response_grace: Duration,
    /// Time to store the result after the answer. The lock is held for all three.
    pub store_margin: Duration,
    /// Longest time for one call of the store. A call can hang while the database fails over. Must
    /// be shorter than `store_margin`, so there is time for another call.
    pub store_timeout: Duration,
    /// Wait after a failure that did not use the token.
    pub backoff: Backoff,
    /// Most logins that one call of [`OAuthRefreshManager::refresh_due`] refreshes at a time.
    pub parallel: usize,
    /// Most logins that are read from the store at a time.
    pub page: usize,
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
            response_grace: MINUTE,
            store_margin: Duration::from_secs(45),
            store_timeout: Duration::from_secs(10),
            backoff: Backoff::new(Duration::from_secs(30), MINUTE.saturating_mul(15)),
            parallel: 4,
            page: 100,
        }
    }
}

impl RefreshConfig {
    /// Longest time for the provider to answer.
    fn provider_timeout(&self) -> Duration {
        self.request_timeout.saturating_add(self.response_grace)
    }

    /// How long a refresh holds the lock.
    fn lease(&self) -> Duration {
        self.provider_timeout().saturating_add(self.store_margin)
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

impl Access {
    fn ends_by(&self, time: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|end| end <= time)
    }
}

#[derive(Debug, Clone, Error)]
pub enum RefreshError {
    #[error("the account does not exist any more, or it has no credentials")]
    NoCredentials,

    #[error("the login has ended, and only a new login helps")]
    LoginEnded(Option<BlockReason>),

    #[error("the last refresh failed, and the next one can start at {until}")]
    Waits { until: DateTime<Utc> },

    #[error("the provider refuses credentials that cannot be newer")]
    Refused,

    #[error("the access token has ended, and the refresh brought no newer one")]
    TokenEnded,

    #[error(transparent)]
    Envelope(#[from] EnvelopeError),

    #[error("{0}")]
    Store(Arc<StoreError>),

    #[error("the refresh takes too long, and goes on in the background")]
    TimedOut,

    #[error("the refresh was stopped")]
    Stopped,
}

impl From<StoreError> for RefreshError {
    fn from(error: StoreError) -> Self {
        Self::Store(Arc::new(error))
    }
}

/// A result that the store has not confirmed. The tokens in it are sealed with the converged
/// `agent-identities-core` [`EnvelopeKeyring`](agent_identities_core::EnvelopeKeyring) (and legacy
/// format v1 envelopes remain readable during rotation), so it can be kept anywhere (such as the
/// `GATEWAY_UNSTORED_REFRESH_PATH` durable fallback file). Only a holder of the envelope keys can
/// open them.
///
/// Write-ahead / recovery semantics mirror `agent-identities-core::RotationCoordinator`:
/// - Fresh refresh tokens are sealed before leaving memory and inserted into `running.unstored`
///   *before* calling `finish_refresh`, so a shutdown drain or store failure never loses the only
///   valid rotating token.
/// - Replaying via [`OAuthRefreshManager::resume`] is idempotent: superseded tickets are dropped
///   safely without regressing newer stored credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnstoredRefresh {
    pub ticket: RefreshTicket,
    pub result: RefreshResult,
}

/// What [`OAuthRefreshManager::drain`] had to leave behind. Both lists are empty when all is well.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use = "a result that is not stored can hold the only refresh token that still works"]
pub struct Drained {
    /// Keep these, and pass them to [`OAuthRefreshManager::resume`] when the store works again.
    /// Without them, the logins need a new sign-in.
    pub unstored: Vec<UnstoredRefresh>,
    /// Ids of accounts whose refresh has no result yet, because the provider did not answer in time.
    /// When it used the refresh token, the login needs a new sign-in.
    pub unfinished: Vec<String>,
}

/// What [`OAuthRefreshManager::reseal`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use = "an older key must stay while credentials need it"]
pub struct Resealed {
    /// How many credentials have a new envelope.
    pub resealed: usize,
    /// Ids of accounts whose credentials could not be sealed again.
    pub left: Vec<String>,
}

type Outcome = Result<Access, RefreshError>;
type Pending = watch::Receiver<Option<Outcome>>;

/// Keeps OAuth logins fresh. All replicas together send every refresh token at most once.
///
/// A refresh runs in its own task. It goes on when its callers leave, also when they have waited too
/// long. So a late answer of the provider still counts. Tokens leave the process only as sealed
/// envelopes.
///
/// Every call names the [`Account`] that a store has returned, for example the one that was chosen
/// for the request. When this account was deleted since, the call fails, also if a new account has
/// the same id.
#[derive(Clone)]
pub struct OAuthRefreshManager {
    inner: Arc<Inner>,
}

struct Inner {
    store: Arc<dyn CredentialStore>,
    refresher: Arc<dyn TokenRefresher>,
    keys: Arc<EnvelopeKeys>,
    config: RefreshConfig,
    running: Mutex<Running>,
    /// True when the gateway stops. It changes only while `running` is locked.
    closing: watch::Sender<bool>,
}

/// Names a refresh by its account and the fingerprint of its refresh token.
type Key = (AccountRef, String);

#[derive(Default)]
struct Running {
    refreshes: HashMap<Key, Pending>,
    /// Results that the store has not confirmed.
    unstored: HashMap<Key, UnstoredRefresh>,
}

/// A login that can be refreshed.
struct Login {
    account: Account,
    owner: AccountRef,
    version: i64,
    refresh_token: Secret,
    fingerprint: String,
}

impl Login {
    fn key(&self) -> Key {
        (self.owner.clone(), self.fingerprint.clone())
    }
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
        Self::with_shared_keys(store, refresher, Arc::new(keys), config)
    }

    pub fn with_shared_keys(
        store: Arc<dyn CredentialStore>,
        refresher: Arc<dyn TokenRefresher>,
        keys: Arc<EnvelopeKeys>,
        config: RefreshConfig,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                refresher,
                keys,
                config,
                running: Mutex::default(),
                closing: watch::Sender::new(false),
            }),
        }
    }

    /// Seals and stores a new login or key. Returns its version.
    ///
    /// A refresh token that was sent before is refused, because it can be used up. The credentials
    /// that are stored now then stay.
    pub async fn sign_in(
        &self,
        account: &Account,
        credentials: &Credentials,
        now: DateTime<Utc>,
    ) -> Result<i64, RefreshError> {
        let owner = owner(account)?;
        let sealed = self.inner.keys.seal(&owner, credentials)?;
        let stored = self.inner.store.put_credentials(&owner, &sealed, now);
        Ok(self.in_time(stored).await?)
    }

    /// The key or access token of an account. It never returns a token that has ended.
    ///
    /// Starts a refresh when it is due, and waits for it only if the access token cannot be used
    /// any more. The caller can stop waiting at any time.
    pub async fn access(&self, account: &Account, now: DateTime<Utc>) -> Outcome {
        let clock = Clock::starting(now);
        let owner = owner(account)?;
        let stored = self.load(&owner).await?;
        self.current(account, &owner, &stored, clock).await
    }

    /// Better credentials after the provider refused those of `version` (HTTP 401).
    ///
    /// On an error, report [`crate::FailureKind::Unauthorized`] to the scheduler.
    pub async fn refused(&self, account: &Account, version: i64, now: DateTime<Utc>) -> Outcome {
        let clock = Clock::starting(now);
        let owner = owner(account)?;
        let stored = self.load(&owner).await?;
        if stored.version != version {
            return self.current(account, &owner, &stored, clock).await;
        }
        let min_age = self.inner.config.min_age;
        let refreshed_at = stored.refresh.refreshed_at;
        let young = refreshed_at.is_some_and(|at| add(at, min_age) > now);
        if owner.auth_class != CredentialKind::OAuth || young {
            return Err(RefreshError::Refused);
        }
        let pending = self.start(account, &owner, &stored, now)?;
        let renewed = outcome(pending, self.inner.config.request_timeout).await?;
        if renewed.version == version {
            return Err(RefreshError::Refused);
        }
        if renewed.ends_by(clock.now()) {
            return Err(RefreshError::TokenEnded);
        }
        Ok(renewed)
    }

    /// Refreshes every login that is due, and waits for the results.
    ///
    /// Every replica can call this about once a minute. It keeps logins alive that get no requests.
    pub async fn refresh_due(&self, now: DateTime<Utc>) -> Result<(), RefreshError> {
        if !self.inner.refresher.is_active() {
            tracing::debug!(
                "skipping OAuth refresh_due: no active provider refresh adapters configured"
            );
            return Ok(());
        }
        let (store, config) = (&self.inner.store, &self.inner.config);
        let clock = Clock::starting(now);
        let before = add(now, config.ahead.saturating_add(config.jitter));
        let mut running = FuturesUnordered::new();
        let mut after = None;
        let listed = loop {
            let page = store.expiring(before, after.as_deref(), config.page.max(1));
            let page = match self.in_time(page).await {
                Ok(page) => page,
                Err(error) => break Err(error.into()),
            };
            for id in &page.unreadable {
                tracing::warn!(account = %id, "a login is skipped, because this version of the gateway cannot read its account");
            }
            for (account, stored) in &page.logins {
                if !self.inner.refresher.supports_provider(account.provider) {
                    continue;
                }
                if !self.is_due(&account.id, stored, clock.now()) {
                    continue;
                }
                let started = owner(account)
                    .and_then(|owner| self.start(account, &owner, stored, clock.now()));
                match started {
                    // Every refresh logs its own result.
                    Ok(pending) => running.push(outcome(pending, config.lease())),
                    Err(RefreshError::Envelope(error)) => {
                        tracing::error!(account = %account.id, %error, "a login cannot be opened");
                    }
                    // The refresh that failed has already been logged.
                    Err(_) => {}
                }
                if running.len() >= config.parallel.max(1) {
                    running.next().await;
                }
            }
            after = page.next;
            if after.is_none() {
                break Ok(());
            }
        };
        while running.next().await.is_some() {}
        listed
    }

    /// Seals credentials again that an older key has sealed, for logins and for API keys. See
    /// [`EnvelopeKeys`].
    pub async fn reseal(&self) -> Result<Resealed, RefreshError> {
        let mut done = Resealed::default();
        let mut after = None;
        loop {
            let size = self.inner.config.page.max(1);
            let page = self.inner.store.all_credentials(after.as_deref(), size);
            let page = self.in_time(page).await?;
            done.left.extend(page.unreadable);
            for (account, stored) in page.logins {
                match self.reseal_one(&account, stored).await {
                    Ok(true) => done.resealed += 1,
                    Ok(false) => {}
                    Err(error @ RefreshError::Store(_)) => return Err(error),
                    Err(error) => {
                        tracing::error!(account = %account.id, %error, "credentials keep their old key");
                        done.left.push(account.id);
                    }
                }
            }
            after = page.next;
            if after.is_none() {
                return Ok(done);
            }
        }
    }

    /// Returns `false` when there is nothing to do.
    async fn reseal_one(
        &self,
        account: &Account,
        stored: StoredCredentials,
    ) -> Result<bool, RefreshError> {
        let (store, keys) = (&self.inner.store, &self.inner.keys);
        let owner = owner(account)?;
        let mut stored = Some(stored);
        let needs_reseal = |s: &StoredCredentials| {
            s.sealed.key_id() != keys.sealing_key_id()
                || (keys.write_format() == EnvelopeWriteFormat::V2 && !s.sealed.is_core_format())
        };
        while let Some(old) = stored.filter(needs_reseal) {
            // The content stays the same, so this is not the place to ask the guards.
            let credentials = keys.decrypt(&owner, &old.sealed)?;
            let new = keys.encrypt(&owner, &credentials)?;
            let replaced = store.replace_envelope(&owner, old.version, &new.envelope);
            if self.in_time(replaced).await? {
                return Ok(true);
            }
            // Other credentials have been stored since.
            stored = self.in_time(store.credentials(&owner)).await?;
        }
        Ok(false)
    }

    /// Starts no more refreshes, and waits until the results of the running ones are stored, but not
    /// longer than `limit`.
    ///
    /// Call it on shutdown, after the last request has ended. A request that still waits for the
    /// refresh of another replica gets [`RefreshError::Stopped`].
    ///
    /// A refresh that is cut off can cost the login. So `limit` should be as long as the shutdown
    /// allows, and the server should keep what [`Drained`] holds.
    pub async fn drain(&self, limit: Duration) -> Drained {
        let pending: Vec<Pending> = {
            let running = self.running();
            self.inner.closing.send_replace(true);
            running.refreshes.values().cloned().collect()
        };
        let ended = async {
            for mut pending in pending {
                // The task drops its sender at the very end.
                while pending.changed().await.is_ok() {}
            }
        };
        let _ = timeout(limit, ended).await;

        let running = self.running();
        let mut drained = Drained {
            unstored: running.unstored.values().cloned().collect(),
            unfinished: Vec::new(),
        };
        for refresh in &drained.unstored {
            let account = &refresh.ticket.account.id;
            tracing::error!(%account, "the gateway stops before the result of a token refresh is stored");
        }
        for key in running.refreshes.keys() {
            if !running.unstored.contains_key(key) {
                let account = key.0.id.clone();
                tracing::error!(%account, "the gateway stops before a token refresh has a result");
                drained.unfinished.push(account);
            }
        }
        drained
    }

    /// Stores a result that an earlier process could not store. See [`Drained::unstored`].
    ///
    /// It can be called at any time and more than once. A result that is out of date changes
    /// nothing, for example after a new login.
    pub async fn resume(
        &self,
        refresh: &UnstoredRefresh,
        now: DateTime<Utc>,
    ) -> Result<FinishRefresh, RefreshError> {
        let store = &self.inner.store;
        let stored = store.finish_refresh(&refresh.ticket, &refresh.result, now);
        Ok(self.in_time(stored).await?)
    }

    /// Verifies the cryptographic authenticity and metadata binding of a sealed
    /// [`UnstoredRefresh`] via [`EnvelopeKeys::open`] (delegating to
    /// `agent-identities-core::EnvelopeKeyring` for canonical v2 envelopes, with transparent v1
    /// legacy read support) before replaying it into the store.
    pub fn verify_unstored(&self, refresh: &UnstoredRefresh) -> Result<(), EnvelopeError> {
        if let RefreshResult::Renewed(sealed) = &refresh.result {
            let credentials = self.inner.keys.open(&refresh.ticket.account, sealed)?;
            if sealed.expires_at != credentials.expires_at() {
                return Err(EnvelopeError::CannotOpen);
            }
            let expected_fp = match &credentials {
                Credentials::OAuth(tokens) => tokens.refresh_token.as_ref().map(fingerprint),
                Credentials::ApiKey(_) => None,
            };
            if sealed.refresh_fingerprint != expected_fp {
                return Err(EnvelopeError::CannotOpen);
            }
        }
        Ok(())
    }

    async fn load(&self, owner: &AccountRef) -> Result<StoredCredentials, RefreshError> {
        let found = self.in_time(self.inner.store.credentials(owner)).await?;
        found.ok_or(RefreshError::NoCredentials)
    }

    /// The stored credentials, or newer ones if the access token has ended or ends soon.
    async fn current(
        &self,
        account: &Account,
        owner: &AccountRef,
        stored: &StoredCredentials,
        clock: Clock,
    ) -> Outcome {
        let current = self.open(owner, &stored.sealed, stored.version)?;
        let now = clock.now();
        // The end in the envelope counts, and not only its copy beside it.
        if !self.is_due(&owner.id, stored, now) && !current.ends_by(now) {
            return Ok(current);
        }
        let soon = add(now, self.inner.config.min_left);
        let renewed = match self.start(account, owner, stored, now) {
            Ok(_) if !current.ends_by(soon) => return Ok(current),
            Ok(pending) => outcome(pending, self.inner.config.request_timeout).await,
            Err(error) => Err(error),
        };
        let now = clock.now();
        match renewed {
            Ok(renewed) if !renewed.ends_by(now) => Ok(renewed),
            // A token that still works is better than an error.
            _ if !current.ends_by(now) => Ok(current),
            // Another login was stored during the refresh, and its access token has ended too.
            Ok(_) => Err(RefreshError::TokenEnded),
            Err(error) => Err(error),
        }
    }

    fn open(&self, owner: &AccountRef, sealed: &SealedCredentials, version: i64) -> Outcome {
        let credentials = self.inner.keys.open(owner, sealed)?;
        Ok(Access {
            kind: credentials.kind(),
            expires_at: credentials.expires_at(),
            version,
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

    /// Joins the refresh of this login that runs in this replica, or starts one.
    fn start(
        &self,
        account: &Account,
        owner: &AccountRef,
        stored: &StoredCredentials,
        now: DateTime<Utc>,
    ) -> Result<Pending, RefreshError> {
        if let Some(reason) = stored.token.as_ref().and_then(TokenUse::blocked) {
            return Err(RefreshError::LoginEnded(Some(reason)));
        }
        if let Some(until) = stored.refresh.retry_at.filter(|at| *at > now) {
            return Err(RefreshError::Waits { until });
        }
        let refresh_token = match self.inner.keys.open(owner, &stored.sealed)? {
            Credentials::OAuth(tokens) => tokens.refresh_token,
            Credentials::ApiKey(_) => None,
        }
        .ok_or(RefreshError::LoginEnded(None))?;
        let fingerprint = fingerprint(&refresh_token);
        if stored.sealed.refresh_fingerprint.as_ref() != Some(&fingerprint) {
            // The lock would protect another token than the one that is sent.
            return Err(EnvelopeError::CannotOpen.into());
        }
        let login = Login {
            account: account.clone(),
            owner: owner.clone(),
            version: stored.version,
            refresh_token,
            fingerprint,
        };

        let mut running = self.running();
        if let Some(pending) = running.refreshes.get(&login.key()) {
            return Ok(pending.clone());
        }
        if *self.inner.closing.borrow() {
            return Err(RefreshError::Stopped);
        }
        let (tell, pending) = watch::channel(None);
        running.refreshes.insert(login.key(), pending.clone());
        let manager = self.clone();
        let clock = Clock::starting(now);
        tokio::spawn(async move {
            let _entry = RunningEntry {
                manager: &manager,
                key: login.key(),
            };
            manager.refresh(&login, clock, &tell).await;
        });
        Ok(pending)
    }

    /// Refreshes a login, or waits for the replica that does. Tells the outcome as soon as it is
    /// known.
    async fn refresh(&self, login: &Login, clock: Clock, tell: &watch::Sender<Option<Outcome>>) {
        let account = &login.owner.id;
        let config = &self.inner.config;
        let attempt_id = match self.inner.keys.random_id() {
            Ok(id) => id,
            Err(error) => {
                tell.send_replace(Some(Err(error.into())));
                return;
            }
        };
        let start = RefreshStart {
            account: login.owner.clone(),
            attempt_id,
            holder: config.replica.clone(),
            replaces: login.version,
            fingerprint: login.fingerprint.clone(),
            lease: config.lease(),
            reusable_token: self.inner.refresher.reusable_token(&login.account),
        };
        let ended = |reason| Err(RefreshError::LoginEnded(reason));
        let outcome = loop {
            let begun = self.inner.store.begin_refresh(&start, clock.now());
            break match self.in_time(begun).await {
                Ok(BeginRefresh::Go(ticket)) => self.send(login, ticket, clock, tell).await,
                Ok(BeginRefresh::Newer(stored)) => {
                    self.open(&login.owner, &stored.sealed, stored.version)
                }
                Ok(BeginRefresh::Busy) => {
                    // This replica has sent nothing, so its shutdown need not wait for the other.
                    if self.closes_within(BUSY_POLL).await {
                        Err(RefreshError::Stopped)
                    } else {
                        continue;
                    }
                }
                Ok(BeginRefresh::Wait { until }) => Err(RefreshError::Waits { until }),
                Ok(BeginRefresh::CutOff { holder }) => {
                    tracing::error!(
                        %account,
                        replica = %holder,
                        "a token refresh was cut off, and only its result or a new login helps"
                    );
                    ended(Some(BlockReason::UnknownOutcome))
                }
                Ok(BeginRefresh::Blocked(reason)) => ended(Some(reason)),
                Ok(BeginRefresh::NotRenewable) => ended(None),
                Ok(BeginRefresh::Gone) => Err(RefreshError::NoCredentials),
                Err(error) => {
                    tracing::warn!(%account, %error, "a token refresh cannot start");
                    let maybe_locked = matches!(error, StoreError::Unavailable(_));
                    tell.send_replace(Some(Err(error.into())));
                    if maybe_locked {
                        self.give_back(login, start.attempt_id, clock, tell).await;
                    }
                    return;
                }
            };
        };
        tell.send_replace(Some(outcome));
    }

    /// Gives back a lock that may be taken, because only the answer of the store was lost. The token
    /// was not sent. Without this, the login would count as lost when the lock ends.
    async fn give_back(
        &self,
        login: &Login,
        attempt_id: String,
        clock: Clock,
        tell: &watch::Sender<Option<Outcome>>,
    ) {
        let mut refresh = UnstoredRefresh {
            ticket: RefreshTicket {
                account: login.owner.clone(),
                attempt_id,
                fingerprint: login.fingerprint.clone(),
                failures: 0,
            },
            result: RefreshResult::NotUsed {
                code: "not_sent".to_string(),
                retry_at: clock.now(),
            },
        };
        let _ = self.finish(&mut refresh, clock, tell).await;
    }

    /// Sends the refresh token and stores the result.
    async fn send(
        &self,
        login: &Login,
        ticket: RefreshTicket,
        clock: Clock,
        tell: &watch::Sender<Option<Outcome>>,
    ) -> Outcome {
        let account = &login.owner.id;
        let refresher = &self.inner.refresher;
        let answer = refresher.refresh(&login.account, &login.refresh_token);
        // Longer than any caller waits. The provider may have used the token already, and a late
        // answer then holds the only one that still works.
        let answer = timeout(self.inner.config.provider_timeout(), answer)
            .await
            .unwrap_or(Err(TIMED_OUT))
            .and_then(|mut tokens| {
                // Without a new refresh token, the old one stays valid (RFC 6749, section 6).
                tokens.refresh_token = tokens
                    .refresh_token
                    .filter(|token| !token.expose().trim().is_empty())
                    .or_else(|| Some(login.refresh_token.clone()));
                let keys = &self.inner.keys;
                keys.seal(&login.owner, &Credentials::OAuth(tokens))
                    .map_err(|_| UNUSABLE)
            });
        let result = match answer {
            Ok(sealed) => RefreshResult::Renewed(sealed),
            Err(failure) => self.failed(login, &ticket, failure, clock),
        };
        let mut refresh = UnstoredRefresh { ticket, result };
        let finished = self.finish(&mut refresh, clock, tell).await?;
        match (finished, refresh.result) {
            (FinishRefresh::Stored { version }, RefreshResult::Renewed(sealed)) => {
                tracing::info!(%account, version, "a login was refreshed");
                self.open(&login.owner, &sealed, version)
            }
            (FinishRefresh::Recorded, RefreshResult::NotUsed { code, retry_at }) => {
                tracing::warn!(%account, %code, until = %retry_at, "a token refresh failed");
                Err(RefreshError::Waits { until: retry_at })
            }
            (FinishRefresh::Recorded, RefreshResult::Lost { code, reason }) => {
                tracing::error!(
                    %account,
                    %code,
                    reason = reason.as_str(),
                    "a login has ended, and only a new login helps"
                );
                Err(RefreshError::LoginEnded(Some(reason)))
            }
            _ => {
                tracing::info!(%account, "a login changed during its refresh");
                let stored = self.load(&login.owner).await?;
                self.open(&login.owner, &stored.sealed, stored.version)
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
        let code = failure.code.to_string();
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

    /// Stores a result. It tries until the store takes it, because a new refresh token exists only
    /// here.
    ///
    /// An error that does not end by itself goes to the callers at once. This then tries again from
    /// time to time, because somebody can repair the cause while the gateway runs. When the gateway
    /// stops, it gives up, and [`OAuthRefreshManager::drain`] returns the result.
    async fn finish(
        &self,
        refresh: &mut UnstoredRefresh,
        clock: Clock,
        tell: &watch::Sender<Option<Outcome>>,
    ) -> Result<FinishRefresh, StoreError> {
        let account = refresh.ticket.account.id.clone();
        let key = (
            refresh.ticket.account.clone(),
            refresh.ticket.fingerprint.clone(),
        );
        let mut tries = 0;
        let finished = loop {
            let unstored = refresh.clone();
            self.running().unstored.insert(key.clone(), unstored);
            // Asked before the store, so there is one more try after the gateway starts to stop.
            let closing = *self.inner.closing.borrow();
            let store = &self.inner.store;
            let stored = store.finish_refresh(&refresh.ticket, &refresh.result, clock.now());
            let error = match self.in_time(stored).await {
                Ok(finished) => break finished,
                Err(error) => error,
            };
            tries += 1;
            tracing::error!(%account, tries, %error, "the result of a token refresh is not stored yet");
            match (&error, &refresh.result) {
                (StoreError::Unavailable(_), _) => sleep(STORE_RETRY.delay(tries)).await,
                (StoreError::Conflict(_), RefreshResult::Renewed(_)) => {
                    // Another account has the new refresh token, so this one needs its own login.
                    refresh.result = RefreshResult::Lost {
                        code: "shared_login".to_string(),
                        reason: BlockReason::RotatedOut,
                    };
                }
                _ if closing => return Err(error),
                _ => {
                    tell.send_replace(Some(Err(error.into())));
                    self.closes_within(REPAIR_RETRY).await;
                }
            }
        };
        self.running().unstored.remove(&key);
        Ok(finished)
    }

    /// Waits until the gateway stops, but not longer than `limit`. Returns `true` when it stops.
    async fn closes_within(&self, limit: Duration) -> bool {
        let mut closing = self.inner.closing.subscribe();
        let closed = timeout(limit, closing.wait_for(|closing| *closing)).await;
        closed.is_ok()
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

const TIMED_OUT: RefreshFailure = RefreshFailure {
    code: "timeout",
    token: TokenFate::Unknown,
};

const UNUSABLE: RefreshFailure = RefreshFailure {
    code: "unusable_tokens",
    token: TokenFate::Unknown,
};

fn owner(account: &Account) -> Result<AccountRef, RefreshError> {
    account.reference().ok_or_else(|| {
        let id = &account.id;
        StoreError::InvalidInput(format!(
            "account {id:?} has no uid, because it does not come from a store"
        ))
        .into()
    })
}

/// Waits for the outcome of a refresh, but not longer than `limit`.
async fn outcome(mut pending: Pending, limit: Duration) -> Outcome {
    match timeout(limit, pending.wait_for(Option::is_some)).await {
        Ok(Ok(told)) => told.clone().unwrap_or(Err(RefreshError::Stopped)),
        // The task has panicked.
        Ok(Err(_)) => Err(RefreshError::Stopped),
        Err(_) => Err(RefreshError::TimedOut),
    }
}

/// Ends the entry of a refresh, also when its task panics.
struct RunningEntry<'a> {
    manager: &'a OAuthRefreshManager,
    key: Key,
}

impl Drop for RunningEntry<'_> {
    fn drop(&mut self) {
        self.manager.running().refreshes.remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    use super::*;
    use crate::{InMemoryPoolStore, Pool, PoolStore, Strategy};

    struct NoopRefresher;

    #[async_trait]
    impl TokenRefresher for NoopRefresher {
        async fn refresh(
            &self,
            _account: &Account,
            _refresh_token: &Secret,
        ) -> Result<OAuthTokens, RefreshFailure> {
            Err(RefreshFailure::not_sent("unused"))
        }
    }

    fn test_key(fill: u8) -> Secret {
        Secret::new(STANDARD.encode([fill; 32]))
    }

    #[tokio::test]
    async fn reseal_respects_envelope_write_format() {
        let store = Arc::new(InMemoryPoolStore::new());
        let now = Utc::now();
        store
            .create_pool(
                &Pool::new("p1", ProviderKind::Anthropic, Strategy::Priority),
                now,
            )
            .await
            .expect("create pool");
        let account = Account::new(
            "acct-1",
            "p1",
            ProviderKind::Anthropic,
            CredentialKind::OAuth,
        );
        let creds = Credentials::OAuth(OAuthTokens {
            access_token: Secret::new("sk-ant-oat01-access-1"),
            refresh_token: Some(Secret::new("sk-ant-ort01-refresh-1")),
            expires_at: None,
        });

        let v1_keys = EnvelopeKeys::new("k1", &test_key(1)).expect("v1 keys");
        store
            .create_account_with_credential(&account, Some((&v1_keys, &creds)), now)
            .await
            .expect("create account");
        let stored_account = store
            .account("acct-1")
            .await
            .expect("read account")
            .expect("account present");
        let owner = stored_account.reference().expect("account ref");

        let v1_mgr = OAuthRefreshManager::new(
            store.clone(),
            Arc::new(NoopRefresher),
            v1_keys,
            RefreshConfig::default(),
        );

        let before = store
            .credentials(&owner)
            .await
            .expect("read")
            .expect("present");
        assert!(before.sealed.is_legacy_format());
        assert_eq!(before.sealed.key_id(), "k1");

        // Under V1 write format with the same key_id, reseal leaves v1 untouched.
        let r_v1 = v1_mgr.reseal().await.expect("reseal v1");
        assert_eq!(r_v1.resealed, 0);
        assert!(r_v1.left.is_empty());
        let after_v1 = store
            .credentials(&owner)
            .await
            .expect("read")
            .expect("present");
        assert!(after_v1.sealed.is_legacy_format());

        // Under V2 write format with the same key_id, reseal upgrades v1 -> v2.
        let v2_keys = EnvelopeKeys::new("k1", &test_key(1))
            .expect("v2 keys")
            .with_write_format(EnvelopeWriteFormat::V2);
        let v2_mgr = OAuthRefreshManager::new(
            store.clone(),
            Arc::new(NoopRefresher),
            v2_keys,
            RefreshConfig::default(),
        );
        let r_v2 = v2_mgr.reseal().await.expect("reseal v2");
        assert_eq!(r_v2.resealed, 1);
        assert!(r_v2.left.is_empty());
        let after_v2 = store
            .credentials(&owner)
            .await
            .expect("read")
            .expect("present");
        assert!(after_v2.sealed.is_core_format());
        assert_eq!(after_v2.sealed.key_id(), "k1");
    }
}
