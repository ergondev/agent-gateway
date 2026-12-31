#![forbid(unsafe_code)]

pub mod admin_auth;
pub mod memory;
pub mod postgres;
pub mod traits;

pub use admin_auth::{
    AdminAuthStore, AdminAuthStoreError, AdminIdentityRecord, AdminOidcPendingRecord, AdminRole,
    AdminSessionRecord, AdminUserRecord, IdentityMethod, InMemoryAdminAuthStore,
    PostgresAdminAuthStore, SessionPrecondition, UpdateAdminUserRequest, ADMIN_AUTH_SCHEMA_SQL,
    SYSTEM_ADMIN_TOKEN_USER_ID,
};
pub use gateway_core::{ModelPolicyMode, ParseModelPolicyModeError};
pub use memory::InMemoryStore;
pub use postgres::{
    build_rustls_connector, create_pool, normalize_postgres_url, validate_tls_policy,
    verify_postgres_ready, PostgresOptions, PostgresStore,
};
pub use traits::{
    AppTokenAuthRecord, AppTokenMetadata, AppTokenStore, StoreError, UpsertAppTokenRequest,
    UpsertAppTokenResult, UsageEvent, UsageLedgerStore, UsageQueryFilter, UsageSummaryRollup,
    DEFAULT_PROJECT_SCHEMA_SQL, INITIAL_SCHEMA_SQL, MODEL_POLICY_MODE_SCHEMA_SQL,
};
