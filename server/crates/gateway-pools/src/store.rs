use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_store::StoreError;

use crate::cooldown::{Cooldown, CooldownPolicy, Failure};
use crate::envelope::{Credentials, EnvelopeKeys, SealedCredentials};
use crate::model::{
    model_key, Account, AccountPatch, AccountRef, Pool, PoolPatch, PoolState, StoredAccount,
    StoredPool,
};
use crate::quota::{QuotaLimit, QuotaReading};
use crate::refresh_lock::{
    BeginRefresh, FinishRefresh, RefreshResult, RefreshStart, RefreshTicket, StoredCredentials,
};

/// SQL migration of this crate. It needs the tables of `gateway_store::INITIAL_SCHEMA_SQL`.
pub const POOLS_SCHEMA_SQL: &str = include_str!("../../../migrations/0002_pools_affinity.sql");

/// Shared state of pools and accounts.
///
/// The `record_*` calls name the account that served the request. They do nothing when it no longer
/// exists, because it may have been deleted while the request ran. A new account with the same id is
/// another account, and stays as it is. All other calls return [`StoreError::InvalidInput`] for an
/// unknown pool or account.
#[async_trait]
pub trait PoolStore: Send + Sync {
    /// Creates or changes a pool.
    async fn put_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<(), StoreError>;

    /// Creates a new pool atomically. Returns [`StoreError::Conflict`] if a pool with the same
    /// name already exists.
    async fn create_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<(), StoreError>;

    /// Updates an existing pool atomically. Returns `false` if the pool does not exist.
    async fn update_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<bool, StoreError>;

    /// Applies a partial update to an existing pool atomically inside a single transaction,
    /// leaving `None` fields unchanged. Returns `false` if the pool does not exist.
    async fn patch_pool(
        &self,
        name: &str,
        patch: &PoolPatch,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;

    /// Lists all pools in ascending name order.
    async fn list_pools(&self) -> Result<Vec<StoredPool>, StoreError>;

    /// Deletes a pool. Returns `false` if it did not exist.
    ///
    /// Returns [`StoreError::Conflict`] while the pool still holds accounts.
    async fn delete_pool(&self, pool: &str) -> Result<bool, StoreError>;

    /// Creates or changes an account. Credentials, cooldowns, and quota windows stay. Returns the
    /// account as it is stored now, with its uid.
    ///
    /// Returns [`StoreError::Conflict`] when `account` has the uid of an account that was deleted.
    async fn put_account(
        &self,
        account: &Account,
        now: DateTime<Utc>,
    ) -> Result<Account, StoreError>;

    /// Creates a new account and optionally seals and stores its initial credential inside a
    /// single atomic transaction.
    ///
    /// Returns [`StoreError::Conflict`] if an account with the same id already exists (or if the
    /// credential's refresh token conflicts). If credential sealing or persistence fails, the
    /// account creation is rolled back atomically.
    async fn create_account_with_credential(
        &self,
        account: &Account,
        credential: Option<(&EnvelopeKeys, &Credentials)>,
        now: DateTime<Utc>,
    ) -> Result<Account, StoreError>;

    /// Updates an existing account and optionally writes its sealed credentials inside a single
    /// atomic transaction.
    ///
    /// Returns `Ok(None)` if the account does not exist. If credential persistence fails, all
    /// metadata changes are rolled back atomically.
    async fn update_account_with_credential(
        &self,
        account: &Account,
        sealed: Option<&SealedCredentials>,
        now: DateTime<Utc>,
    ) -> Result<Option<Account>, StoreError>;

    /// Applies a partial update to an existing account and optionally seals and writes its new
    /// credential inside a single atomic transaction (`SELECT ... FOR UPDATE`), leaving `None`
    /// fields unchanged so concurrent partial updates never clobber each other.
    ///
    /// Returns `Ok(None)` if the account does not exist.
    async fn patch_account_with_credential(
        &self,
        account_id: &str,
        patch: &AccountPatch,
        credential: Option<(&EnvelopeKeys, &Credentials)>,
        now: DateTime<Utc>,
    ) -> Result<Option<Account>, StoreError>;

    /// The account that has this id now.
    async fn account(&self, account_id: &str) -> Result<Option<Account>, StoreError>;

    /// Lists all accounts with their live login, cooldown, and quota state, ordered by id.
    async fn list_accounts(&self, now: DateTime<Utc>) -> Result<Vec<StoredAccount>, StoreError>;

    /// Deletes an account and everything that belongs to it. Returns `false` if it did not exist.
    ///
    /// Only the memory of its refresh tokens stays, so that none of them is ever sent again.
    async fn delete_account(&self, account_id: &str) -> Result<bool, StoreError>;

    /// Clears all cooldowns of an account. Returns `true` if at least one active cooldown was
    /// cleared, and `false` if none was active.
    ///
    /// Returns [`StoreError::InvalidInput`] when the account does not exist.
    async fn clear_cooldown(
        &self,
        account_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;

    /// The pool with its accounts, or `None` if there is no such pool.
    ///
    /// It has only the cooldowns and quota windows that count for `model`. So its size depends on
    /// the number of accounts, and not on how many models the apps have ever asked for.
    async fn pool_state(
        &self,
        pool: &str,
        model: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<PoolState>, StoreError>;

    /// Rests the account, or one model of it. Returns the cooldown for this kind of failure.
    ///
    /// Returns `None` when nothing was recorded, because the provider refused credentials that have
    /// been replaced since.
    async fn record_failure(
        &self,
        failure: &Failure,
        policy: &CooldownPolicy,
        now: DateTime<Utc>,
    ) -> Result<Option<Cooldown>, StoreError>;

    /// Forgets failures from before `sent_at`, when the request that succeeded was sent.
    ///
    /// Later failures stay. A long request that ends well says nothing about them.
    async fn record_success(
        &self,
        account: &AccountRef,
        model: Option<&str>,
        sent_at: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Records what a request used, all of it or nothing.
    ///
    /// Counts `tokens` in every window of the account that has a limit for `model`. Stores
    /// `readings`, the quota use that the provider reported at `now`. An older reading never replaces
    /// a newer one.
    async fn record_usage(
        &self,
        account: &AccountRef,
        model: Option<&str>,
        tokens: i64,
        readings: &[QuotaReading],
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Sets or removes a token limit. Tokens that are already counted stay.
    async fn set_limit(&self, account_id: &str, limit: &QuotaLimit) -> Result<(), StoreError>;

    /// Gives the turn to the account that has waited longest. Returns `None` when other replicas
    /// give out turns for all of them right now.
    async fn take_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError>;

    /// Returns the id of the account that has waited longest without mutating turn state.
    async fn peek_next_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError>;
}

/// Some accounts with their credentials, in the order of their ids.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginPage {
    pub logins: Vec<(Account, StoredCredentials)>,
    /// Ids of accounts that this version of the gateway cannot read, for example because a newer
    /// version added their provider. They must not stop the other accounts.
    pub unreadable: Vec<String>,
    /// Pass this as `after` to get the next page. `None` when this is the last one.
    pub next: Option<String>,
}

/// Shared storage of sealed credentials, and the cluster-wide refresh lock.
///
/// Nothing here can read a token. A call for an [`AccountRef`] never touches another account that
/// has the same id now.
///
/// After [`StoreError::Unavailable`], a change can be stored or not, because only the answer may be
/// lost. After every other error, nothing has changed.
#[async_trait]
pub trait CredentialStore: Send + Sync {
    /// Stores a new login or key. Returns its version.
    ///
    /// Returns [`StoreError::Conflict`], and keeps the stored credentials, when another account has
    /// the same refresh token, or when the token was sent before and can be used up.
    async fn put_credentials(
        &self,
        account: &AccountRef,
        sealed: &SealedCredentials,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError>;

    /// The credentials of an account. `None` when it has none, or does not exist any more.
    async fn credentials(
        &self,
        account: &AccountRef,
    ) -> Result<Option<StoredCredentials>, StoreError>;

    /// Logins of enabled accounts that end before `before` and have a refresh token that can still
    /// be sent. Returns at most `limit` accounts with an id after `after`.
    async fn expiring(
        &self,
        before: DateTime<Utc>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError>;

    /// All accounts that have credentials. Returns at most `limit` accounts with an id after
    /// `after`.
    async fn all_credentials(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError>;

    /// Replaces the envelope of the credentials with this version. The content is the same, so
    /// nothing else changes. Returns `false` when other credentials are stored by now.
    async fn replace_envelope(
        &self,
        account: &AccountRef,
        version: i64,
        envelope: &[u8],
    ) -> Result<bool, StoreError>;

    /// Takes the right to refresh an account, in one atomic step.
    async fn begin_refresh(
        &self,
        start: &RefreshStart,
        now: DateTime<Utc>,
    ) -> Result<BeginRefresh, StoreError>;

    /// Stores the result of a refresh. It can be called again when the answer was lost.
    async fn finish_refresh(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: DateTime<Utc>,
    ) -> Result<FinishRefresh, StoreError>;
}

/// Ends a store call that takes too long. A call can hang while the database fails over.
pub(crate) async fn in_time<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, StoreError>>,
) -> Result<T, StoreError> {
    tokio::time::timeout(limit, call)
        .await
        .unwrap_or_else(|_| Err(StoreError::Unavailable("no answer in time".to_string())))
}

pub(crate) fn unknown_account(id: &str) -> StoreError {
    StoreError::InvalidInput(format!("account {id:?} does not exist"))
}

pub(crate) fn deleted_account(id: &str) -> StoreError {
    StoreError::Conflict(format!("account {id:?} was deleted since it was read"))
}

pub(crate) fn shared_login() -> StoreError {
    StoreError::Conflict("another account has the same refresh token".to_string())
}

/// Quota readings, each with the storage key of its model.
pub(crate) type KeyedReadings<'a> = Vec<(&'a QuotaReading, String)>;

/// Checks a whole usage report before any part of it is stored. Returns the storage key of `model`,
/// and every reading with the key of its own model.
pub(crate) fn check_usage<'a>(
    model: Option<&str>,
    tokens: i64,
    readings: &'a [QuotaReading],
) -> Result<(String, KeyedReadings<'a>), StoreError> {
    if tokens < 0 {
        return Err(StoreError::InvalidInput(
            "tokens must be 0 or more".to_string(),
        ));
    }
    let readings = readings.iter().map(|reading| {
        reading.validate()?;
        Ok((reading, model_key(reading.model.as_deref())?))
    });
    Ok((
        model_key(model)?,
        readings.collect::<Result<_, StoreError>>()?,
    ))
}

pub(crate) fn check_kind(
    account: &AccountRef,
    sealed: &SealedCredentials,
) -> Result<(), StoreError> {
    if account.auth_class != sealed.kind {
        return Err(StoreError::InvalidInput(format!(
            "account {:?} signs in with {}, not with {}",
            account.id,
            account.auth_class.as_str(),
            sealed.kind.as_str()
        )));
    }
    Ok(())
}
