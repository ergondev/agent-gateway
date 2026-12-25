//! Account pools that all replicas of the gateway share.

#![forbid(unsafe_code)]

mod affinity;
mod cooldown;
mod envelope;
mod hash;
mod memory;
mod model;
mod postgres;
mod quota;
mod refresh_lock;
mod scheduler;
mod select;
mod store;

pub use affinity::{AffinityStore, Binding, SessionKey};
pub use cooldown::{Backoff, Cooldown, CooldownPolicy, Failure, FailureKind};
pub use envelope::{
    Credentials, EnvelopeError, EnvelopeKeys, OAuthTokens, SealedCredentials, Secret,
};
pub use memory::InMemoryPoolStore;
pub use model::{
    track_allows, Account, AccountState, LoginState, Pool, PoolState, Strategy, MAX_MODEL_LEN,
    MAX_NAME_LEN,
};
pub use postgres::PostgresPoolStore;
pub use quota::{QuotaLimit, QuotaReading, QuotaUse, QuotaWindow, WindowKind};
pub use refresh_lock::{
    Attempt, BeginRefresh, Block, BlockReason, FinishRefresh, RefreshRecord, RefreshResult,
    RefreshStart, RefreshTicket, StoredCredentials,
};
pub use scheduler::{PoolScheduler, SchedulerConfig, SelectError, Selection};
pub use select::{SelectRequest, SkipReason, Skipped};
pub use store::{CredentialStore, PoolStore, POOLS_SCHEMA_SQL};
