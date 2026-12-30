//! Account pools that all replicas of the gateway share.
//!
//! - [`PoolScheduler`] chooses the account for a request. It keeps sessions on one account, rests
//!   accounts after failures, and keeps a reserve of their quota.
//! - [`OAuthRefreshManager`] keeps OAuth logins fresh, and sends every refresh token at most once.
//! - [`InMemoryPoolStore`] and [`PostgresPoolStore`] hold the shared state.
//!
//! ```
//! # use std::sync::Arc;
//! # use gateway_core::Track;
//! # use gateway_pools::*;
//! # async fn example(
//! #     store: Arc<PostgresPoolStore>, provider: Arc<dyn TokenRefresher>, keys: EnvelopeKeys,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let scheduler = PoolScheduler::new(store.clone(), store.clone(), SchedulerConfig::default());
//! let logins = OAuthRefreshManager::new(store, provider, keys, RefreshConfig::default());
//!
//! let mut request = SelectRequest::new("team", "my-app", Track::OAuthOfficialSdkCli, "request-1");
//! request.session = Some("conversation-7".to_string());
//! let sent_at = chrono::Utc::now();
//! let account = scheduler.select(&request, sent_at).await?.account;
//! let access = logins.access(&account, sent_at).await?;
//! // Send the request with `access.secret`. Then report how it went. The reference has the uid of
//! // the account, so a late report never reaches a new account with the same id.
//! let served_by = account.reference().ok_or("the account has no uid")?;
//! scheduler.report_success(&served_by, None, sent_at).await?;
//! # Ok(())
//! # }
//! ```
//!
//! A server also calls [`OAuthRefreshManager::refresh_due`] and [`AffinityStore::purge`] about once
//! a minute. When it stops, it calls [`OAuthRefreshManager::drain`] after the last request, and keeps
//! what could not be stored.

#![forbid(unsafe_code)]

mod affinity;
mod cooldown;
mod envelope;
mod hash;
mod memory;
mod model;
mod postgres;
mod quota;
mod refresh;
mod refresh_lock;
mod scheduler;
mod select;
mod store;
mod transaction;

pub use affinity::{AffinityStore, Binding, SessionKey};
pub use cooldown::{Backoff, Cooldown, CooldownPolicy, Failure, FailureKind};
pub use envelope::{
    Credentials, EnvelopeError, EnvelopeKeys, EnvelopeWriteFormat, OAuthTokens, SealedCredentials,
    Secret, ENV_ENVELOPE_FORMAT, ENV_ENVELOPE_KEYS, ENV_ENVELOPE_KEYS_FILE,
};
pub use memory::InMemoryPoolStore;
pub use model::{
    track_allows, Account, AccountPatch, AccountRef, AccountState, LoginState, Pool, PoolPatch,
    PoolState, StoredAccount, StoredPool, Strategy, MAX_MODEL_LEN, MAX_NAME_LEN,
};
pub use postgres::PostgresPoolStore;
pub use quota::{QuotaLimit, QuotaReading, QuotaUse, QuotaWindow, WindowKind};
pub use refresh::{
    Access, Drained, OAuthRefreshManager, RefreshConfig, RefreshError, RefreshFailure, Resealed,
    TokenFate, TokenRefresher, UnstoredRefresh,
};
pub use refresh_lock::{
    BeginRefresh, BlockReason, FinishRefresh, RefreshRecord, RefreshResult, RefreshStart,
    RefreshTicket, StoredCredentials, TokenState, TokenUse,
};
pub use scheduler::{
    DryRunCandidate, DryRunRequest, DryRunSelection, PoolScheduler, SchedulerConfig, SelectError,
    Selection,
};
pub use select::{SelectRequest, SkipReason, Skipped};
pub use store::{CredentialStore, LoginPage, PoolStore, POOLS_SCHEMA_SQL};
pub use transaction::PostgresLimits;
