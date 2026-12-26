use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool as ConnectionPool;
use gateway_store::{create_pool, PostgresOptions, StoreError};
use serde::de::DeserializeOwned;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::FromSql;
use tokio_postgres::Row;

use crate::affinity::{AffinityStore, Binding, SessionKey};
use crate::cooldown::{Cooldown, CooldownPolicy, Failure};
use crate::envelope::{Credentials, EnvelopeError, EnvelopeKeys, SealedCredentials};
use crate::model::{
    from_name, model_from_key, model_key, Account, AccountPatch, AccountRef, AccountState,
    LoginState, Pool, PoolPatch, PoolState, StoredAccount, StoredPool,
};
use crate::quota::{QuotaLimit, QuotaReading, QuotaUse, QuotaWindow};
use crate::refresh_lock::{
    begin, check_new_token, finish, login_state, new_login, BeginRefresh, FinishRefresh,
    RefreshRecord, RefreshResult, RefreshStart, RefreshTicket, StoredCredentials, TokenState,
    TokenUse,
};
use crate::store::{
    check_kind, check_usage, deleted_account, shared_login, unknown_account, CredentialStore,
    LoginPage, PoolStore, POOLS_SCHEMA_SQL,
};
use crate::transaction::{Connections, Params, PostgresLimits, Purpose, Tx};

/// Most bindings that one statement deletes. More would hold their locks for too long.
const DELETE_BATCH: i64 = 1000;

/// Most cooldowns that one failure reads, to find those that nothing depends on any more. Every
/// failure adds at most one, so the table shrinks all the same.
const FORGIVEN_BATCH: i64 = 100;

const ACCOUNT_COLUMNS: &str = "a.id, a.uid, a.pool_name, a.provider, a.engine, a.auth_class, \
     a.track, a.priority, a.weight, a.min_remaining_pct, a.enabled, a.tags";

/// How the refreshes of a login went, and what is known about its refresh token.
const REFRESH_COLUMNS: &str = "a.credentials_expires_at, a.refresh_fingerprint, \
     a.refresh_failures, a.refresh_retry_at, a.refresh_error, a.refreshed_at, a.refreshed_by, \
     t.attempt_id, t.holder, t.lease_expires_at, t.reusable, t.state, t.reported";

const LOGIN_TABLES: &str =
    "accounts a LEFT JOIN refresh_token_uses t ON t.fingerprint = a.refresh_fingerprint";

/// Shares pools, session bindings, and credentials between all replicas through PostgreSQL.
///
/// # Failover
///
/// Credentials and the refresh lock are written with `synchronous_commit = on`. This alone protects
/// only against the restart of a server. If the database can fail over to a standby, that standby
/// must be synchronous (`synchronous_standby_names`). Otherwise the new primary can miss the last
/// transactions. It then does not know that a refresh token was sent, and another replica sends it
/// again, which can end the login.
///
/// A restored backup does not know the tokens that were sent after it was made. So store new logins
/// after a restore, before the gateway uses the old ones.
#[derive(Clone)]
pub struct PostgresPoolStore {
    db: Connections,
}

impl PostgresPoolStore {
    /// Connects with the default TLS policy and time limits of `gateway-store`.
    pub fn from_url(database_url: &str) -> Result<Self, StoreError> {
        Self::from_url_with_options(database_url, &PostgresOptions::default())
    }

    /// Connects with the TLS policy and time limits of `gateway-store`. See
    /// [`gateway_store::create_pool`].
    pub fn from_url_with_options(
        database_url: &str,
        options: &PostgresOptions,
    ) -> Result<Self, StoreError> {
        Ok(Self::from_pool(create_pool(database_url, options)?))
    }

    /// Uses a pool that exists, for example to share it with other stores.
    ///
    /// Nothing checks this pool. Prefer [`PostgresPoolStore::from_url`], or set these:
    ///
    /// - TLS with a check of the certificate, unless the server runs on this host. Sealed
    ///   credentials cross this connection, and so does the password of the database.
    /// - Time limits to wait for, open, and check a connection.
    /// - `tcp_user_timeout`, for example with `?tcp_user_timeout=10000` in the URL. Otherwise a
    ///   connection to a host that is gone stays in the pool for many minutes.
    /// - At least two connections, so that calls that write leave one for reads.
    pub fn from_pool(pool: ConnectionPool) -> Self {
        Self {
            db: Connections::new(pool, PostgresLimits::default()),
        }
    }

    pub fn with_limits(self, limits: PostgresLimits) -> Self {
        Self {
            db: self.db.with_limits(limits),
        }
    }

    /// Creates the tables of this crate. Run `gateway_store::PostgresStore::run_migrations` first.
    ///
    /// Replicas that start together wait for each other. `CREATE TABLE IF NOT EXISTS` alone fails
    /// when two of them run it at the same time.
    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        const LOCK: &str = "SELECT pg_advisory_xact_lock(hashtext('agent-gateway:migrations'))";
        let migrate = async {
            let tx = self.db.begin(Purpose::Migration).await?;
            tx.batch(LOCK).await?;
            tx.batch(POOLS_SCHEMA_SQL).await?;
            tx.commit().await
        };
        migrate.await.map_err(|e| e.during("migration"))
    }

    /// Runs one statement in a transaction of its own.
    async fn one(
        &self,
        purpose: Purpose,
        what: &str,
        sql: &str,
        params: Params<'_>,
    ) -> Result<Vec<Row>, StoreError> {
        let [rows] = self
            .db
            .run(purpose, [(sql, params)])
            .await
            .map_err(|e| e.during(what))?;
        Ok(rows)
    }

    async fn transaction(&self, purpose: Purpose) -> Result<Tx, StoreError> {
        self.db.begin(purpose).await.map_err(|e| e.during("begin"))
    }

    /// Deletes bindings in small steps, so that no request waits long for one of them.
    async fn delete_bindings(
        &self,
        condition: &str,
        param: &(dyn tokio_postgres::types::ToSql + Sync),
    ) -> Result<u64, StoreError> {
        // `MATERIALIZED`: a plain subquery can run more than once, and would then delete more. All
        // replicas delete from time to time, and must not wait for each other.
        let sql = format!(
            "WITH batch AS MATERIALIZED ( \
                 SELECT session_key FROM session_affinity WHERE {condition} \
                 LIMIT {DELETE_BATCH} FOR UPDATE SKIP LOCKED) \
             DELETE FROM session_affinity s USING batch WHERE s.session_key = batch.session_key \
             RETURNING 1"
        );
        let mut deleted = 0;
        loop {
            let rows = self
                .one(Purpose::Write, "delete bindings", &sql, &[param])
                .await?
                .len();
            deleted += rows as u64;
            if (rows as i64) < DELETE_BATCH {
                return Ok(deleted);
            }
        }
    }

    /// Reads logins in the order of their account ids. In `condition`, `$1` is the last id of the page
    /// before, `$2` is the size of a page, and `more` starts at `$3`.
    async fn page(
        &self,
        what: &str,
        condition: &str,
        after: Option<&str>,
        limit: usize,
        more: Params<'_>,
    ) -> Result<LoginPage, StoreError> {
        // No account has an empty id.
        let after = after.unwrap_or_default();
        let size = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![&after, &size];
        params.extend(more);
        let sql = login_sql(&format!(
            "{condition} AND a.id COLLATE \"C\" > $1 ORDER BY a.id COLLATE \"C\" LIMIT $2"
        ));
        let rows = self.one(Purpose::Read, what, &sql, &params).await?;
        let mut page = LoginPage::default();
        for row in &rows {
            let id: String = get(row, "id")?;
            if rows.len() == limit {
                page.next = Some(id.clone());
            }
            match login_from(row) {
                Ok((account, Some(stored))) => page.logins.push((account, stored)),
                Ok((_, None)) => {}
                Err(_) => page.unreadable.push(id),
            }
        }
        Ok(page)
    }
}

#[async_trait]
impl PoolStore for PostgresPoolStore {
    async fn put_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<(), StoreError> {
        pool.validate()?;
        self.one(
            Purpose::Write,
            "put_pool",
            "INSERT INTO pools (name, provider, strategy, reserve_threshold_pct, enabled, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $6) \
             ON CONFLICT (name) DO UPDATE SET provider = EXCLUDED.provider, \
                 strategy = EXCLUDED.strategy, \
                 reserve_threshold_pct = EXCLUDED.reserve_threshold_pct, \
                 enabled = EXCLUDED.enabled, \
                 updated_at = EXCLUDED.updated_at",
            &[
                &pool.name,
                &pool.provider.as_str(),
                &pool.strategy.as_str(),
                &pool.reserve_threshold_pct.map(i32::from),
                &pool.enabled,
                &now,
            ],
        )
        .await?;
        Ok(())
    }

    async fn create_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<(), StoreError> {
        pool.validate()?;
        let rows = self
            .db
            .run(
                Purpose::Write,
                [(
                    "INSERT INTO pools (name, provider, strategy, reserve_threshold_pct, enabled, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $6) \
                     ON CONFLICT (name) DO NOTHING \
                     RETURNING 1",
                    &[
                        &pool.name,
                        &pool.provider.as_str(),
                        &pool.strategy.as_str(),
                        &pool.reserve_threshold_pct.map(i32::from),
                        &pool.enabled,
                        &now,
                    ],
                )],
            )
            .await
            .map_err(|e| {
                if e.is(&SqlState::UNIQUE_VIOLATION) {
                    StoreError::Conflict(format!("pool {:?} already exists", pool.name))
                } else {
                    e.during("create_pool")
                }
            })?;
        if rows[0].is_empty() {
            return Err(StoreError::Conflict(format!(
                "pool {:?} already exists",
                pool.name
            )));
        }
        Ok(())
    }

    async fn update_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<bool, StoreError> {
        pool.validate()?;
        let rows = self
            .one(
                Purpose::Write,
                "update_pool",
                "UPDATE pools \
                 SET provider = $2, strategy = $3, reserve_threshold_pct = $4, \
                     enabled = $5, updated_at = $6 \
                 WHERE name = $1 \
                 RETURNING 1",
                &[
                    &pool.name,
                    &pool.provider.as_str(),
                    &pool.strategy.as_str(),
                    &pool.reserve_threshold_pct.map(i32::from),
                    &pool.enabled,
                    &now,
                ],
            )
            .await?;
        Ok(!rows.is_empty())
    }

    async fn patch_pool(
        &self,
        name: &str,
        patch: &PoolPatch,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        patch.validate()?;
        let strategy = patch.strategy.map(|s| s.as_str());
        let set_threshold = patch.reserve_threshold_pct.is_some();
        let threshold = patch.reserve_threshold_pct.flatten().map(i32::from);
        let tx = self.transaction(Purpose::Write).await?;
        let locked = tx
            .query("SELECT 1 FROM pools WHERE name = $1 FOR UPDATE", &[&name])
            .await
            .map_err(|e| e.during("patch_pool"))?;
        if locked.is_empty() {
            return Ok(false);
        }
        let rows = tx
            .query(
                "UPDATE pools \
                 SET strategy = COALESCE($2, strategy), \
                     reserve_threshold_pct = CASE WHEN $3 THEN $4 ELSE reserve_threshold_pct END, \
                     enabled = COALESCE($5, enabled), \
                     updated_at = $6 \
                 WHERE name = $1 \
                 RETURNING 1",
                &[
                    &name,
                    &strategy,
                    &set_threshold,
                    &threshold,
                    &patch.enabled,
                    &now,
                ],
            )
            .await
            .map_err(|e| e.during("patch_pool"))?;
        tx.commit().await.map_err(|e| e.during("patch_pool"))?;
        Ok(!rows.is_empty())
    }

    async fn list_pools(&self) -> Result<Vec<StoredPool>, StoreError> {
        let rows = self
            .one(
                Purpose::Read,
                "list_pools",
                "SELECT name, provider, strategy, reserve_threshold_pct, enabled, created_at, updated_at \
                 FROM pools ORDER BY name COLLATE \"C\" ASC",
                &[],
            )
            .await?;
        let mut pools = Vec::with_capacity(rows.len());
        for row in &rows {
            match stored_pool_from(row) {
                Ok(pool) => pools.push(pool),
                Err(error) => {
                    let pool_name: String = row
                        .try_get("name")
                        .unwrap_or_else(|_| "<unknown>".to_string());
                    tracing::warn!(
                        pool = %pool_name,
                        %error,
                        "skipping unreadable pool row in list_pools"
                    );
                }
            }
        }
        Ok(pools)
    }

    async fn delete_pool(&self, pool: &str) -> Result<bool, StoreError> {
        let rows = self
            .db
            .run(
                Purpose::Write,
                [("DELETE FROM pools WHERE name = $1 RETURNING 1", &[&pool])],
            )
            .await
            .map_err(|e| {
                if e.is(&SqlState::FOREIGN_KEY_VIOLATION) {
                    StoreError::Conflict(format!(
                        "pool \"{pool}\" still holds accounts; move or delete them first"
                    ))
                } else {
                    e.during("delete_pool")
                }
            })?;
        Ok(!rows[0].is_empty())
    }

    async fn put_account(
        &self,
        account: &Account,
        now: DateTime<Utc>,
    ) -> Result<Account, StoreError> {
        account.validate()?;
        let tags: Vec<&str> = account.tags.iter().map(String::as_str).collect();
        let track = account.track.map(track_as_str);
        let tx = self.transaction(Purpose::Write).await?;
        let rows = tx
            .query(
                &format!(
                    "INSERT INTO accounts AS a (id, pool_name, provider, engine, auth_class, \
                         track, priority, weight, min_remaining_pct, enabled, tags, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12) \
                     ON CONFLICT (id) DO UPDATE SET pool_name = EXCLUDED.pool_name, \
                         engine = EXCLUDED.engine, \
                         track = COALESCE(EXCLUDED.track, a.track), \
                         priority = EXCLUDED.priority, \
                         weight = EXCLUDED.weight, \
                         min_remaining_pct = EXCLUDED.min_remaining_pct, \
                         enabled = EXCLUDED.enabled, tags = EXCLUDED.tags, \
                         updated_at = EXCLUDED.updated_at \
                     RETURNING {ACCOUNT_COLUMNS}"
                ),
                &[
                    &account.id,
                    &account.pool,
                    &account.provider.as_str(),
                    &account.engine,
                    &account.auth_class.as_str(),
                    &track,
                    &account.priority,
                    &i32::from(account.weight),
                    &account.min_remaining_pct.map(i32::from),
                    &account.enabled,
                    &tags,
                    &now,
                ],
            )
            .await
            .map_err(|e| {
                if e.is(&SqlState::FOREIGN_KEY_VIOLATION) {
                    StoreError::InvalidInput(format!("pool {:?} does not exist", account.pool))
                } else {
                    e.during("put_account")
                }
            })?;
        let stored = account_from(only(&rows, "put_account")?)?;
        // Without the commit, nothing changes. A new account has a new uid, so this also finds an
        // account that was deleted since it was read.
        account.check_same_identity(&stored)?;
        tx.commit().await.map_err(|e| e.during("put_account"))?;
        Ok(stored)
    }

    async fn create_account_with_credential(
        &self,
        account: &Account,
        credential: Option<(&EnvelopeKeys, &Credentials)>,
        now: DateTime<Utc>,
    ) -> Result<Account, StoreError> {
        account.validate()?;
        let tags: Vec<&str> = account.tags.iter().map(String::as_str).collect();
        let track = account.track.map(track_as_str);
        let purpose = if credential.is_some() {
            Purpose::Credentials
        } else {
            Purpose::Write
        };
        let tx = self.transaction(purpose).await?;
        let rows = tx
            .query(
                &format!(
                    "INSERT INTO accounts AS a (id, pool_name, provider, engine, auth_class, \
                         track, priority, weight, min_remaining_pct, enabled, tags, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12) \
                     ON CONFLICT (id) DO NOTHING \
                     RETURNING {ACCOUNT_COLUMNS}"
                ),
                &[
                    &account.id,
                    &account.pool,
                    &account.provider.as_str(),
                    &account.engine,
                    &account.auth_class.as_str(),
                    &track,
                    &account.priority,
                    &i32::from(account.weight),
                    &account.min_remaining_pct.map(i32::from),
                    &account.enabled,
                    &tags,
                    &now,
                ],
            )
            .await
            .map_err(|e| {
                if e.is(&SqlState::FOREIGN_KEY_VIOLATION) {
                    StoreError::InvalidInput(format!("pool {:?} does not exist", account.pool))
                } else if e.is(&SqlState::UNIQUE_VIOLATION) {
                    StoreError::Conflict(format!("account {:?} already exists", account.id))
                } else {
                    e.during("create_account_with_credential")
                }
            })?;
        let Some(row) = rows.first() else {
            return Err(StoreError::Conflict(format!(
                "account {:?} already exists",
                account.id
            )));
        };
        let stored = account_from(row)?;
        if let Some((keys, creds)) = credential {
            let account_ref = stored.reference().ok_or_else(|| {
                StoreError::Backend(format!("new account {:?} has no uid", stored.id))
            })?;
            let sealed = keys.seal(&account_ref, creds).map_err(|err| match err {
                EnvelopeError::Invalid(msg) => StoreError::InvalidInput(msg.to_string()),
                other => StoreError::Backend(format!("failed to seal credentials: {other}")),
            })?;
            check_kind(&account_ref, &sealed)?;
            let stored_creds = new_login(None, sealed.clone(), now);
            write_credentials(&tx, &stored.id, &stored_creds).await?;
            if let Some(fingerprint) = &sealed.refresh_fingerprint {
                let token = lock_token(&tx, fingerprint).await?;
                check_new_token(None, &sealed, token.as_ref())?;
            }
        }
        commit(tx).await?;
        Ok(stored)
    }

    async fn update_account_with_credential(
        &self,
        account: &Account,
        sealed: Option<&SealedCredentials>,
        now: DateTime<Utc>,
    ) -> Result<Option<Account>, StoreError> {
        account.validate()?;
        let tags: Vec<&str> = account.tags.iter().map(String::as_str).collect();
        let track = account.track.map(track_as_str);
        let purpose = if sealed.is_some() {
            Purpose::Credentials
        } else {
            Purpose::Write
        };
        let tx = self.transaction(purpose).await?;
        let rows = tx
            .query(
                &format!(
                    "UPDATE accounts AS a \
                     SET pool_name = $2, engine = $3, track = COALESCE($4, a.track), \
                         priority = $5, weight = $6, min_remaining_pct = $7, \
                         enabled = $8, tags = $9, updated_at = $10 \
                     WHERE a.id = $1 \
                     RETURNING {ACCOUNT_COLUMNS}"
                ),
                &[
                    &account.id,
                    &account.pool,
                    &account.engine,
                    &track,
                    &account.priority,
                    &i32::from(account.weight),
                    &account.min_remaining_pct.map(i32::from),
                    &account.enabled,
                    &tags,
                    &now,
                ],
            )
            .await
            .map_err(|e| {
                if e.is(&SqlState::FOREIGN_KEY_VIOLATION) {
                    StoreError::InvalidInput(format!("pool {:?} does not exist", account.pool))
                } else {
                    e.during("update_account_with_credential")
                }
            })?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let stored = account_from(row)?;
        account.check_same_identity(&stored)?;
        if let Some(sealed) = sealed {
            let account_ref = stored.reference().ok_or_else(|| {
                StoreError::Backend(format!("account {:?} has no uid", stored.id))
            })?;
            check_kind(&account_ref, sealed)?;
            let (_, current) = login(&tx, &account_ref)
                .await?
                .ok_or_else(|| deleted_account(&account.id))?;
            let stored_creds = new_login(current.as_ref(), sealed.clone(), now);
            write_credentials(&tx, &stored.id, &stored_creds).await?;
            if let Some(fingerprint) = &sealed.refresh_fingerprint {
                let token = lock_token(&tx, fingerprint).await?;
                check_new_token(current.as_ref(), sealed, token.as_ref())?;
            }
        }
        commit(tx).await?;
        Ok(Some(stored))
    }

    async fn patch_account_with_credential(
        &self,
        account_id: &str,
        patch: &AccountPatch,
        credential: Option<(&EnvelopeKeys, &Credentials)>,
        now: DateTime<Utc>,
    ) -> Result<Option<Account>, StoreError> {
        patch.validate()?;
        let purpose = if credential.is_some() {
            Purpose::Credentials
        } else {
            Purpose::Write
        };
        let tx = self.transaction(purpose).await?;
        let locked = tx
            .query(
                &format!("SELECT {ACCOUNT_COLUMNS} FROM accounts a WHERE a.id = $1 FOR UPDATE"),
                &[&account_id],
            )
            .await
            .map_err(|e| e.during("patch_account_with_credential"))?;
        let Some(row) = locked.first() else {
            return Ok(None);
        };
        let existing = account_from(row)?;
        if let Some(ref pool_name) = patch.pool {
            let pool_rows = tx
                .query("SELECT provider FROM pools WHERE name = $1", &[pool_name])
                .await
                .map_err(|e| e.during("patch_account_with_credential"))?;
            let Some(pool_row) = pool_rows.first() else {
                return Err(StoreError::InvalidInput(format!(
                    "pool \"{pool_name}\" does not exist"
                )));
            };
            let pool_provider: gateway_core::ProviderKind = named(pool_row, "provider")?;
            if pool_provider != existing.provider {
                return Err(StoreError::InvalidInput(format!(
                    "pool \"{pool_name}\" holds {} accounts, not {} accounts",
                    pool_provider.as_str(),
                    existing.provider.as_str()
                )));
            }
        }
        let rows = tx
            .query(
                &format!(
                    "UPDATE accounts AS a \
                     SET pool_name = COALESCE($2, a.pool_name), \
                         priority = COALESCE($3, a.priority), \
                         enabled = COALESCE($4, a.enabled), \
                         updated_at = $5 \
                     WHERE a.id = $1 \
                     RETURNING {ACCOUNT_COLUMNS}"
                ),
                &[
                    &account_id,
                    &patch.pool,
                    &patch.priority,
                    &patch.enabled,
                    &now,
                ],
            )
            .await
            .map_err(|e| {
                if e.is(&SqlState::FOREIGN_KEY_VIOLATION) {
                    StoreError::InvalidInput(format!(
                        "pool {:?} does not exist",
                        patch.pool.as_deref().unwrap_or(&existing.pool)
                    ))
                } else {
                    e.during("patch_account_with_credential")
                }
            })?;
        let stored = account_from(only(&rows, "patch_account_with_credential")?)?;
        if let Some((keys, creds)) = credential {
            let account_ref = stored.reference().ok_or_else(|| {
                StoreError::Backend(format!("account {:?} has no uid", stored.id))
            })?;
            let sealed = keys.seal(&account_ref, creds).map_err(|err| match err {
                EnvelopeError::Invalid(msg) => StoreError::InvalidInput(msg.to_string()),
                other => StoreError::Backend(format!("failed to seal credentials: {other}")),
            })?;
            check_kind(&account_ref, &sealed)?;
            let (_, current) = login(&tx, &account_ref)
                .await?
                .ok_or_else(|| deleted_account(account_id))?;
            let stored_creds = new_login(current.as_ref(), sealed.clone(), now);
            write_credentials(&tx, &stored.id, &stored_creds).await?;
            if let Some(fingerprint) = &sealed.refresh_fingerprint {
                let token = lock_token(&tx, fingerprint).await?;
                check_new_token(current.as_ref(), &sealed, token.as_ref())?;
            }
        }
        commit(tx).await?;
        Ok(Some(stored))
    }

    async fn account(&self, account_id: &str) -> Result<Option<Account>, StoreError> {
        let sql = format!("SELECT {ACCOUNT_COLUMNS} FROM accounts a WHERE a.id = $1");
        let rows = self
            .one(Purpose::Read, "account", &sql, &[&account_id])
            .await?;
        rows.first().map(account_from).transpose()
    }

    async fn list_accounts(&self, now: DateTime<Utc>) -> Result<Vec<StoredAccount>, StoreError> {
        let accounts_sql = format!(
            "SELECT {ACCOUNT_COLUMNS}, a.credentials IS NOT NULL AS stored, \
                 a.created_at, a.updated_at, {REFRESH_COLUMNS} \
             FROM {LOGIN_TABLES} ORDER BY a.id COLLATE \"C\" ASC"
        );
        let [accounts, cooldowns, windows] = self
            .db
            .run(
                Purpose::Read,
                [
                    (&accounts_sql, &[]),
                    ("SELECT * FROM account_cooldowns", &[]),
                    ("SELECT * FROM account_quota_windows", &[]),
                ],
            )
            .await
            .map_err(|e| e.during("list_accounts"))?;

        let mut stored = BTreeMap::<String, StoredAccount>::new();
        for row in &accounts {
            let state = match account_state_from(row, now) {
                Ok(state) => state,
                Err(error) => {
                    let account_id: String = row
                        .try_get("id")
                        .unwrap_or_else(|_| "<unknown>".to_string());
                    tracing::warn!(
                        account = %account_id,
                        %error,
                        "skipping unreadable account row in list_accounts"
                    );
                    continue;
                }
            };
            let id = state.account.id.clone();
            stored.insert(
                id,
                StoredAccount {
                    state,
                    created_at: get(row, "created_at")?,
                    updated_at: get(row, "updated_at")?,
                },
            );
        }
        for row in &cooldowns {
            let id: &str = get(row, "account_id")?;
            if let (Some(entry), Ok(cooldown)) = (stored.get_mut(id), cooldown_from(row)) {
                entry.state.cooldowns.push(cooldown);
            }
        }
        for row in &windows {
            let id: &str = get(row, "account_id")?;
            if let (Some(entry), Ok(window)) = (stored.get_mut(id), window_from(row)) {
                entry.state.windows.push(window);
            }
        }
        Ok(stored.into_values().collect())
    }

    async fn delete_account(&self, account_id: &str) -> Result<bool, StoreError> {
        // The account takes its bindings with it, but many of them would take too long at once.
        self.delete_bindings("account_id = $1", &account_id).await?;
        let sql = "DELETE FROM accounts WHERE id = $1 RETURNING 1";
        let deleted = self
            .one(Purpose::Write, "delete_account", sql, &[&account_id])
            .await?;
        Ok(!deleted.is_empty())
    }

    async fn clear_cooldown(
        &self,
        account_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let tx = self.transaction(Purpose::Write).await?;
        if !lock_account(&tx, account_id).await? {
            return Err(unknown_account(account_id));
        }
        let rows = tx
            .query(
                "DELETE FROM account_cooldowns WHERE account_id = $1 RETURNING cooldown_until",
                &[&account_id],
            )
            .await
            .map_err(|e| e.during("clear_cooldown"))?;
        let mut had_active = false;
        for row in &rows {
            let until: DateTime<Utc> = get(row, "cooldown_until")?;
            if until > now {
                had_active = true;
            }
        }
        tx.commit().await.map_err(|e| e.during("clear_cooldown"))?;
        Ok(had_active)
    }

    async fn pool_state(
        &self,
        pool: &str,
        model: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<PoolState>, StoreError> {
        // Nothing is stored for a name that no model can have.
        let model = model_key(model).unwrap_or_default();
        let accounts_sql = format!(
            "SELECT p.name, p.provider AS pool_provider, p.strategy, p.reserve_threshold_pct, \
                 p.enabled AS pool_enabled, {ACCOUNT_COLUMNS}, \
                 a.credentials IS NOT NULL AS stored, {REFRESH_COLUMNS} \
             FROM pools p LEFT JOIN ({LOGIN_TABLES}) ON a.pool_name = p.name \
             WHERE p.name = $1"
        );
        // A change between the queries does no harm: the next request sees it.
        let [accounts, cooldowns, windows] = self
            .db
            .run(
                Purpose::Read,
                [
                    (&accounts_sql, &[&pool]),
                    (
                        "SELECT c.* FROM account_cooldowns c \
                         JOIN accounts a ON a.id = c.account_id \
                         WHERE a.pool_name = $1 AND c.model IN ('', $2)",
                        &[&pool, &model],
                    ),
                    (
                        "SELECT w.* FROM account_quota_windows w \
                         JOIN accounts a ON a.id = w.account_id \
                         WHERE a.pool_name = $1 AND w.model IN ('', $2)",
                        &[&pool, &model],
                    ),
                ],
            )
            .await
            .map_err(|e| e.during("pool_state"))?;

        let Some(first) = accounts.first() else {
            return Ok(None);
        };
        let reserve: Option<i32> = get(first, "reserve_threshold_pct")?;
        let pool = Pool {
            name: get(first, "name")?,
            provider: named(first, "pool_provider")?,
            strategy: named(first, "strategy")?,
            // An admin tool writes this table too. A percent outside 1 to 100 means the nearest one.
            reserve_threshold_pct: reserve.map(|pct| pct.clamp(1, 100) as u8),
            enabled: get(first, "pool_enabled")?,
        };

        let mut states = BTreeMap::new();
        // One account that this version cannot read must not close the pool.
        let mut unreadable = BTreeSet::new();
        for row in &accounts {
            // A pool without accounts is one row without an account id.
            let Some(id) = get::<Option<String>>(row, "id")? else {
                continue;
            };
            match account_state_from(row, now) {
                Ok(state) => {
                    states.insert(id, state);
                }
                Err(error) => {
                    tracing::warn!(
                        account = %id,
                        %error,
                        "skipping unreadable account row in pool_state"
                    );
                    unreadable.insert(id);
                }
            }
        }
        for row in &cooldowns {
            let id: &str = get(row, "account_id")?;
            match (states.get_mut(id), cooldown_from(row)) {
                (Some(state), Ok(cooldown)) => state.cooldowns.push(cooldown),
                (Some(_), Err(_)) => {
                    unreadable.insert(id.to_string());
                }
                (None, _) => {}
            }
        }
        for row in &windows {
            let id: &str = get(row, "account_id")?;
            match (states.get_mut(id), window_from(row)) {
                (Some(state), Ok(window)) => state.windows.push(window),
                (Some(_), Err(_)) => {
                    unreadable.insert(id.to_string());
                }
                (None, _) => {}
            }
        }
        states.retain(|id, _| !unreadable.contains(id));
        Ok(Some(PoolState {
            pool,
            accounts: states.into_values().collect(),
            unreadable: unreadable.into_iter().collect(),
        }))
    }

    async fn record_failure(
        &self,
        failure: &Failure,
        policy: &CooldownPolicy,
        now: DateTime<Utc>,
    ) -> Result<Option<Cooldown>, StoreError> {
        let what = "record_failure";
        let key = model_key(failure.model.as_deref())?;
        let account = &failure.account;
        let id = &account.id;
        let reason = failure.kind.as_str();
        let tx = self.transaction(Purpose::Write).await?;
        let accounts = tx
            .query(
                &format!(
                    "SELECT a.credentials_stored_at FROM accounts a WHERE {SAME_ACCOUNT} \
                     FOR NO KEY UPDATE"
                ),
                &[
                    id,
                    &account.uid,
                    &account.provider.as_str(),
                    &account.auth_class.as_str(),
                ],
            )
            .await
            .map_err(|e| e.during(what))?;
        let Some(account) = accounts.first() else {
            return Ok(None);
        };
        if failure.is_about_old_credentials(get(account, "credentials_stored_at")?) {
            return Ok(None);
        }
        // The cooldown of this failure, and those that ended first.
        let rows = tx
            .query(
                "SELECT * FROM account_cooldowns WHERE account_id = $1 \
                 ORDER BY model = $2 AND reason = $3 DESC, cooldown_until LIMIT $4",
                &[id, &key, &reason, &(FORGIVEN_BATCH + 1)],
            )
            .await
            .map_err(|e| e.during(what))?;
        let mut current = None;
        let (mut models, mut reasons) = (Vec::<String>::new(), Vec::<&str>::new());
        for row in &rows {
            // A newer version of the gateway can know more reasons. They are not for this one.
            let Ok(cooldown) = cooldown_from(row) else {
                continue;
            };
            let model: String = get(row, "model")?;
            if model == key && cooldown.reason == failure.kind {
                current = Some(cooldown);
            } else if cooldown.is_forgiven(now, policy) {
                models.push(model);
                reasons.push(cooldown.reason.as_str());
            }
        }
        if !models.is_empty() {
            tx.query(
                "DELETE FROM account_cooldowns c USING unnest($2::text[], $3::text[]) f (model, reason) \
                 WHERE c.account_id = $1 AND c.model = f.model AND c.reason = f.reason",
                &[id, &models, &reasons],
            )
            .await
            .map_err(|e| e.during(what))?;
        }
        let mut cooldown = policy.after_failure(current.as_ref(), failure, now);
        cooldown.model = model_from_key(key.clone());
        tx.query(
            "INSERT INTO account_cooldowns \
                 (account_id, model, reason, cooldown_until, failures, last_failure_at) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (account_id, model, reason) DO UPDATE SET \
                 cooldown_until = EXCLUDED.cooldown_until, failures = EXCLUDED.failures, \
                 last_failure_at = EXCLUDED.last_failure_at",
            &[
                id,
                &key,
                &reason,
                &cooldown.until,
                &count(cooldown.failures),
                &cooldown.last_failure_at,
            ],
        )
        .await
        .map_err(|e| e.during(what))?;
        tx.commit().await.map_err(|e| e.during(what))?;
        Ok(Some(cooldown))
    }

    async fn record_success(
        &self,
        account: &AccountRef,
        model: Option<&str>,
        sent_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let key = model_key(model)?;
        // A locked row belongs to a failure that is being recorded now. It is newer than this
        // success, so there is no reason to wait for it. Two calls that wait can also block each
        // other. The cooldowns of a deleted account go away together with it. So one statement never
        // sees the old account with the cooldowns of a new one.
        let sql = format!(
            "DELETE FROM account_cooldowns WHERE (account_id, model, reason) IN ( \
                 SELECT account_id, model, reason FROM account_cooldowns \
                 WHERE account_id = (SELECT a.id FROM accounts a WHERE {SAME_ACCOUNT}) \
                   AND model IN ('', $5) AND last_failure_at < $6 \
                 FOR UPDATE SKIP LOCKED)"
        );
        self.one(
            Purpose::Write,
            "record_success",
            &sql,
            &[
                &account.id,
                &account.uid,
                &account.provider.as_str(),
                &account.auth_class.as_str(),
                &key,
                &sent_at,
            ],
        )
        .await?;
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
        let what = "record_usage";
        let (key, mut readings) = check_usage(model, tokens, readings)?;
        if tokens == 0 && readings.is_empty() {
            return Ok(());
        }
        let id = &account.id;
        let tx = self.transaction(Purpose::Write).await?;
        // This lock only keeps the account from being deleted. Reports and turns go on beside it.
        let accounts = tx
            .query(
                &format!("SELECT 1 FROM accounts a WHERE {SAME_ACCOUNT} FOR KEY SHARE"),
                &[
                    id,
                    &account.uid,
                    &account.provider.as_str(),
                    &account.auth_class.as_str(),
                ],
            )
            .await
            .map_err(|e| e.during(what))?;
        if accounts.is_empty() {
            return Ok(());
        }
        // Every replica locks the counted windows first, then the reported ones, and both in a fixed
        // order. So two of them never wait for each other.
        if tokens != 0 {
            count_tokens(&tx, id, &key, tokens, now).await?;
        }
        readings.sort_by(|(a, a_model), (b, b_model)| (a.kind, a_model).cmp(&(b.kind, b_model)));
        for (reading, model) in &readings {
            tx.query(
                "INSERT INTO account_quota_windows AS w \
                     (account_id, window_kind, model, source, resets_at, used_pct, read_at) \
                 VALUES ($1, $2, $3, 'reported', $4, $5, $6) \
                 ON CONFLICT (account_id, window_kind, model, source) DO UPDATE \
                 SET resets_at = EXCLUDED.resets_at, used_pct = EXCLUDED.used_pct, \
                     read_at = EXCLUDED.read_at \
                 WHERE w.read_at <= EXCLUDED.read_at",
                &[
                    id,
                    &reading.kind.as_str(),
                    model,
                    &reading.resets_at,
                    &reading.used_pct,
                    &now,
                ],
            )
            .await
            .map_err(|e| e.during(what))?;
        }
        tx.commit().await.map_err(|e| e.during(what))
    }

    async fn set_limit(&self, account_id: &str, limit: &QuotaLimit) -> Result<(), StoreError> {
        limit.validate()?;
        let model = model_key(limit.model.as_deref())?;
        let kind = limit.kind.as_str();
        let tx = self.transaction(Purpose::Write).await?;
        if !lock_account(&tx, account_id).await? {
            return Err(unknown_account(account_id));
        }
        match &limit.limit_tokens {
            Some(tokens) => {
                tx.query(
                    "INSERT INTO account_quota_windows \
                         (account_id, window_kind, model, source, used_tokens, limit_tokens) \
                     VALUES ($1, $2, $3, 'counted', 0, $4) \
                     ON CONFLICT (account_id, window_kind, model, source) DO UPDATE \
                     SET limit_tokens = EXCLUDED.limit_tokens",
                    &[&account_id, &kind, &model, tokens],
                )
                .await
            }
            None => {
                tx.query(
                    "DELETE FROM account_quota_windows \
                     WHERE account_id = $1 AND window_kind = $2 AND model = $3 \
                       AND source = 'counted'",
                    &[&account_id, &kind, &model],
                )
                .await
            }
        }
        .map_err(|e| e.during("set_limit"))?;
        tx.commit().await.map_err(|e| e.during("set_limit"))
    }

    async fn take_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError> {
        let rows = self
            .one(
                Purpose::Choice,
                "take_turn",
                "UPDATE accounts SET last_turn = nextval('account_turns') \
                 WHERE id = (SELECT id FROM accounts WHERE id = ANY($1) \
                             ORDER BY last_turn, id COLLATE \"C\" LIMIT 1 \
                             FOR NO KEY UPDATE SKIP LOCKED) \
                 RETURNING id",
                &[&account_ids],
            )
            .await?;
        rows.first().map(|row| get(row, "id")).transpose()
    }

    async fn peek_next_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError> {
        if account_ids.is_empty() {
            return Ok(None);
        }
        let rows = self
            .one(
                Purpose::Read,
                "peek_next_turn",
                "SELECT id FROM accounts WHERE id = ANY($1) \
                 ORDER BY last_turn, id COLLATE \"C\" LIMIT 1",
                &[&account_ids],
            )
            .await?;
        rows.first().map(|row| get(row, "id")).transpose()
    }
}

#[async_trait]
impl AffinityStore for PostgresPoolStore {
    async fn binding(
        &self,
        key: &SessionKey,
        now: DateTime<Utc>,
    ) -> Result<Option<Binding>, StoreError> {
        let rows = self
            .one(
                Purpose::Choice,
                "binding",
                "SELECT account_id, expires_at FROM session_affinity \
                 WHERE session_key = $1 AND expires_at > $2",
                &[&key.as_str(), &now],
            )
            .await?;
        rows.first().map(binding_from).transpose()
    }

    async fn bind(
        &self,
        key: &SessionKey,
        from: Option<&str>,
        to: &Binding,
        now: DateTime<Utc>,
    ) -> Result<Binding, StoreError> {
        // A binding that must stay is written back as it is. So the answer is always the binding
        // that holds now, in one atomic step. Renewals can arrive out of order, and an old one must
        // not make the session end earlier.
        const FREE: &str = "s.expires_at <= $5 OR s.account_id = $2 OR s.account_id = $4";
        let sql = format!(
            "INSERT INTO session_affinity AS s (session_key, account_id, expires_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (session_key) DO UPDATE SET \
                 account_id = CASE WHEN {FREE} THEN $2 ELSE s.account_id END, \
                 expires_at = CASE WHEN s.account_id = $2 THEN GREATEST(s.expires_at, $3) \
                                   WHEN {FREE} THEN $3 ELSE s.expires_at END \
             RETURNING account_id, expires_at"
        );
        let params: Params<'_> = &[&key.as_str(), &to.account_id, &to.expires_at, &from, &now];
        let [rows] = self
            .db
            .run(Purpose::Choice, [(&sql, params)])
            .await
            .map_err(|e| {
                if e.is(&SqlState::FOREIGN_KEY_VIOLATION) {
                    unknown_account(&to.account_id)
                } else {
                    e.during("bind")
                }
            })?;
        binding_from(only(&rows, "bind")?)
    }

    async fn purge(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        self.delete_bindings("expires_at <= $1", &now).await
    }
}

#[async_trait]
impl CredentialStore for PostgresPoolStore {
    async fn put_credentials(
        &self,
        account: &AccountRef,
        sealed: &SealedCredentials,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        check_kind(account, sealed)?;
        let tx = self.transaction(Purpose::Credentials).await?;
        lock_account(&tx, &account.id).await?;
        let (_, current) = login(&tx, account)
            .await?
            .ok_or_else(|| deleted_account(&account.id))?;
        let stored = new_login(current.as_ref(), sealed.clone(), now);
        // The unique index makes this wait for every account that gives the token away now. What is
        // known about the token must be read after that. Without the commit, nothing changes.
        write_credentials(&tx, &account.id, &stored).await?;
        if let Some(fingerprint) = &sealed.refresh_fingerprint {
            let token = lock_token(&tx, fingerprint).await?;
            check_new_token(current.as_ref(), sealed, token.as_ref())?;
        }
        commit(tx).await?;
        Ok(stored.version)
    }

    async fn credentials(
        &self,
        account: &AccountRef,
    ) -> Result<Option<StoredCredentials>, StoreError> {
        let rows = self
            .one(
                Purpose::Read,
                "credentials",
                &login_sql(SAME_ACCOUNT),
                &[
                    &account.id,
                    &account.uid,
                    &account.provider.as_str(),
                    &account.auth_class.as_str(),
                ],
            )
            .await?;
        let found = rows.first().map(login_from).transpose()?;
        Ok(found.and_then(|(_, stored)| stored))
    }

    async fn expiring(
        &self,
        before: DateTime<Utc>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        let condition = "a.enabled AND a.refresh_fingerprint IS NOT NULL \
             AND a.credentials_expires_at < $3 \
             AND (t.state IS NULL OR t.state IN ('sending', 'free'))";
        self.page("expiring", condition, after, limit, &[&before])
            .await
    }

    async fn all_credentials(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        let condition = "a.credentials IS NOT NULL";
        self.page("all_credentials", condition, after, limit, &[])
            .await
    }

    async fn replace_envelope(
        &self,
        account: &AccountRef,
        version: i64,
        envelope: &[u8],
    ) -> Result<bool, StoreError> {
        let replaced = self
            .one(
                Purpose::Credentials,
                "replace_envelope",
                "UPDATE accounts SET credentials = $4 \
                 WHERE id = $1 AND uid = $2 AND credentials_version = $3 \
                   AND credentials IS NOT NULL \
                 RETURNING 1",
                &[&account.id, &account.uid, &version, &envelope],
            )
            .await?;
        Ok(!replaced.is_empty())
    }

    async fn begin_refresh(
        &self,
        start: &RefreshStart,
        now: DateTime<Utc>,
    ) -> Result<BeginRefresh, StoreError> {
        let id = &start.account.id;
        let tx = self.transaction(Purpose::Credentials).await?;
        lock_account(&tx, id).await?;
        lock_token(&tx, &start.fingerprint).await?;
        // The login is read after the locks, so it is the latest one.
        let Some((_, Some(mut stored))) = login(&tx, &start.account).await? else {
            return Ok(BeginRefresh::Gone);
        };
        let answer = begin(&mut stored, start, now);
        if matches!(answer, BeginRefresh::Go(_) | BeginRefresh::CutOff { .. }) {
            if let Some(token) = &stored.token {
                write_token(&tx, &start.fingerprint, token, now).await?;
            }
            write_refresh(&tx, id, &stored.refresh).await?;
            commit(tx).await?;
        }
        Ok(answer)
    }

    async fn finish_refresh(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: DateTime<Utc>,
    ) -> Result<FinishRefresh, StoreError> {
        let id = &ticket.account.id;
        let tx = self.transaction(Purpose::Credentials).await?;
        lock_account(&tx, id).await?;
        let mut token = lock_token(&tx, &ticket.fingerprint).await?;
        // The account can be gone. What is known about the token changes all the same.
        let mut stored = login(&tx, &ticket.account)
            .await?
            .and_then(|(_, stored)| stored);
        let before = (stored.clone(), token.clone());
        let outcome = finish(stored.as_mut(), token.as_mut(), ticket, result, now);
        let (old, old_token) = &before;
        if token != *old_token {
            if let Some(token) = &token {
                write_token(&tx, &ticket.fingerprint, token, now).await?;
            }
        }
        if stored != *old {
            if let Some(new) = &stored {
                if old.as_ref().is_none_or(|old| old.version != new.version) {
                    write_credentials(&tx, id, new).await?;
                } else {
                    write_refresh(&tx, id, &new.refresh).await?;
                }
            }
        }
        commit(tx).await?;
        Ok(outcome)
    }
}

async fn commit(tx: Tx) -> Result<(), StoreError> {
    tx.commit().await.map_err(|e| e.during("commit"))
}

/// Locks an account until the transaction ends, so a change that depends on the stored state never
/// overlaps with another one. Returns `false` when there is no such account.
///
/// The lock must be a statement of its own. A statement that waits for a row lock still reads all
/// other rows as they were before the wait.
async fn lock_account(tx: &Tx, id: &str) -> Result<bool, StoreError> {
    let sql = "SELECT 1 FROM accounts WHERE id = $1 FOR NO KEY UPDATE";
    let rows = tx.query(sql, &[&id]).await;
    Ok(!rows.map_err(|e| e.during("lock account"))?.is_empty())
}

/// Adds tokens to every counted window of an account that limits the model with this key.
async fn count_tokens(
    tx: &Tx,
    id: &str,
    key: &str,
    tokens: i64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let what = "count tokens";
    let rows = tx
        .query(
            "SELECT * FROM account_quota_windows \
             WHERE account_id = $1 AND model IN ('', $2) AND source = 'counted' \
             ORDER BY window_kind, model FOR UPDATE",
            &[&id, &key],
        )
        .await
        .map_err(|e| e.during(what))?;
    for row in &rows {
        let mut window = window_from(row)?;
        window.add_tokens(tokens, now);
        let QuotaUse::Counted { used_tokens, .. } = window.usage else {
            continue;
        };
        tx.query(
            "UPDATE account_quota_windows SET used_tokens = $4, resets_at = $5 \
             WHERE account_id = $1 AND window_kind = $2 AND model = $3 AND source = 'counted'",
            &[
                &id,
                &window.kind.as_str(),
                &get::<&str>(row, "model")?,
                &used_tokens,
                &window.resets_at,
            ],
        )
        .await
        .map_err(|e| e.during(what))?;
    }
    Ok(())
}

/// Locks what is known about a refresh token until the transaction ends, and returns it. Always lock
/// the account first.
async fn lock_token(tx: &Tx, fingerprint: &str) -> Result<Option<TokenUse>, StoreError> {
    let sql = "SELECT * FROM refresh_token_uses WHERE fingerprint = $1 FOR UPDATE";
    let rows = tx.query(sql, &[&fingerprint]).await;
    let rows = rows.map_err(|e| e.during("lock token"))?;
    match rows.first() {
        Some(row) => token_from(row),
        None => Ok(None),
    }
}

/// Finds exactly this account, and not another one that has the same id now.
const SAME_ACCOUNT: &str = "a.id = $1 AND a.uid = $2 AND a.provider = $3 AND a.auth_class = $4";

fn login_sql(condition: &str) -> String {
    format!(
        "SELECT {ACCOUNT_COLUMNS}, a.credentials, a.credentials_version, a.credentials_stored_at, \
             {REFRESH_COLUMNS} \
         FROM {LOGIN_TABLES} WHERE {condition}"
    )
}

async fn login(
    tx: &Tx,
    account: &AccountRef,
) -> Result<Option<(Account, Option<StoredCredentials>)>, StoreError> {
    let rows = tx
        .query(
            &login_sql(SAME_ACCOUNT),
            &[
                &account.id,
                &account.uid,
                &account.provider.as_str(),
                &account.auth_class.as_str(),
            ],
        )
        .await
        .map_err(|e| e.during("credentials"))?;
    rows.first().map(login_from).transpose()
}

async fn write_credentials(
    tx: &Tx,
    id: &str,
    stored: &StoredCredentials,
) -> Result<(), StoreError> {
    let what = "write credentials";
    tx.query(
        "UPDATE accounts SET credentials = $2, credentials_version = $3, \
             credentials_stored_at = $4, credentials_expires_at = $5, refresh_fingerprint = $6 \
         WHERE id = $1",
        &[
            &id,
            &stored.sealed.envelope,
            &stored.version,
            &stored.stored_at,
            &stored.sealed.expires_at,
            &stored.sealed.refresh_fingerprint,
        ],
    )
    .await
    .map_err(|e| {
        if e.is(&SqlState::UNIQUE_VIOLATION) {
            shared_login()
        } else {
            e.during(what)
        }
    })?;
    write_refresh(tx, id, &stored.refresh).await?;
    // The provider refused the old credentials, not these.
    tx.query(
        "DELETE FROM account_cooldowns WHERE account_id = $1 AND reason = 'unauthorized'",
        &[&id],
    )
    .await
    .map_err(|e| e.during(what))?;
    Ok(())
}

async fn write_refresh(tx: &Tx, id: &str, record: &RefreshRecord) -> Result<(), StoreError> {
    tx.query(
        "UPDATE accounts SET refresh_failures = $2, refresh_retry_at = $3, refresh_error = $4, \
             refreshed_at = $5, refreshed_by = $6 \
         WHERE id = $1",
        &[
            &id,
            &count(record.failures),
            &record.retry_at,
            &record.last_error,
            &record.refreshed_at,
            &record.refreshed_by,
        ],
    )
    .await
    .map_err(|e| e.during("write refresh state"))?;
    Ok(())
}

async fn write_token(
    tx: &Tx,
    fingerprint: &str,
    token: &TokenUse,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    tx.query(
        "INSERT INTO refresh_token_uses (fingerprint, attempt_id, holder, lease_expires_at, \
             reusable, state, reported, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (fingerprint) DO UPDATE SET attempt_id = EXCLUDED.attempt_id, \
             holder = EXCLUDED.holder, lease_expires_at = EXCLUDED.lease_expires_at, \
             reusable = EXCLUDED.reusable, state = EXCLUDED.state, \
             reported = EXCLUDED.reported, updated_at = EXCLUDED.updated_at",
        &[
            &fingerprint,
            &token.attempt_id,
            &token.holder,
            &token.lease_expires_at,
            &token.reusable,
            &token.state.as_str(),
            &token.reported,
            &now,
        ],
    )
    .await
    .map_err(|e| e.during("write token"))?;
    Ok(())
}

fn track_as_str(track: gateway_core::Track) -> &'static str {
    match track {
        gateway_core::Track::DirectHttp => "direct_http",
        gateway_core::Track::OAuthOfficialSdkCli => "oauth_official_sdk_cli",
    }
}

fn account_from(row: &Row) -> Result<Account, StoreError> {
    let min_remaining_pct: Option<i32> = get(row, "min_remaining_pct")?;
    let track_raw: Option<&str> = get(row, "track")?;
    let track = track_raw
        .map(|name| from_name(name).ok_or_else(|| unknown_name("track", name)))
        .transpose()?;
    Ok(Account {
        id: get(row, "id")?,
        uid: Some(get(row, "uid")?),
        pool: get(row, "pool_name")?,
        provider: named(row, "provider")?,
        engine: get(row, "engine")?,
        auth_class: named(row, "auth_class")?,
        track,
        priority: get(row, "priority")?,
        weight: small(get(row, "weight")?, "weight")?,
        min_remaining_pct: min_remaining_pct
            .map(|pct| small(pct, "min_remaining_pct"))
            .transpose()?,
        enabled: get(row, "enabled")?,
        tags: get::<Vec<String>>(row, "tags")?.into_iter().collect(),
    })
}

fn account_state_from(row: &Row, now: DateTime<Utc>) -> Result<AccountState, StoreError> {
    let fingerprint: Option<&str> = get(row, "refresh_fingerprint")?;
    Ok(AccountState {
        account: account_from(row)?,
        login: if get(row, "stored")? {
            login_state(
                get(row, "credentials_expires_at")?,
                fingerprint.is_some(),
                token_from(row)?.as_ref(),
                &record_from(row)?,
                now,
            )
        } else {
            LoginState::default()
        },
        cooldowns: Vec::new(),
        windows: Vec::new(),
    })
}

fn stored_pool_from(row: &Row) -> Result<StoredPool, StoreError> {
    let reserve: Option<i32> = get(row, "reserve_threshold_pct")?;
    Ok(StoredPool {
        pool: Pool {
            name: get(row, "name")?,
            provider: named(row, "provider")?,
            strategy: named(row, "strategy")?,
            reserve_threshold_pct: reserve.map(|pct| pct.clamp(1, 100) as u8),
            enabled: get(row, "enabled")?,
        },
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

fn login_from(row: &Row) -> Result<(Account, Option<StoredCredentials>), StoreError> {
    let account = account_from(row)?;
    let Some(envelope) = get(row, "credentials")? else {
        return Ok((account, None));
    };
    let stored = StoredCredentials {
        sealed: SealedCredentials {
            kind: account.auth_class,
            envelope,
            expires_at: get(row, "credentials_expires_at")?,
            refresh_fingerprint: get(row, "refresh_fingerprint")?,
        },
        version: get(row, "credentials_version")?,
        stored_at: get(row, "credentials_stored_at")?,
        refresh: record_from(row)?,
        token: token_from(row)?,
    };
    Ok((account, Some(stored)))
}

fn record_from(row: &Row) -> Result<RefreshRecord, StoreError> {
    Ok(RefreshRecord {
        failures: small(get(row, "refresh_failures")?, "refresh_failures")?,
        retry_at: get(row, "refresh_retry_at")?,
        last_error: get(row, "refresh_error")?,
        refreshed_at: get(row, "refreshed_at")?,
        refreshed_by: get(row, "refreshed_by")?,
    })
}

/// All columns are NULL when the token was never sent.
fn token_from(row: &Row) -> Result<Option<TokenUse>, StoreError> {
    let Some(attempt_id) = get(row, "attempt_id")? else {
        return Ok(None);
    };
    let state: &str = get(row, "state")?;
    Ok(Some(TokenUse {
        attempt_id,
        holder: get(row, "holder")?,
        lease_expires_at: get(row, "lease_expires_at")?,
        reusable: get(row, "reusable")?,
        state: TokenState::from_name(state).ok_or_else(|| unknown_name("state", state))?,
        reported: get(row, "reported")?,
    }))
}

fn cooldown_from(row: &Row) -> Result<Cooldown, StoreError> {
    Ok(Cooldown {
        model: model_from_key(get(row, "model")?),
        reason: named(row, "reason")?,
        until: get(row, "cooldown_until")?,
        failures: small(get(row, "failures")?, "failures")?,
        last_failure_at: get(row, "last_failure_at")?,
    })
}

fn window_from(row: &Row) -> Result<QuotaWindow, StoreError> {
    let usage = match get(row, "used_pct")? {
        Some(used_pct) => QuotaUse::Reported {
            used_pct,
            read_at: get(row, "read_at")?,
        },
        None => QuotaUse::Counted {
            used_tokens: get(row, "used_tokens")?,
            limit_tokens: get(row, "limit_tokens")?,
        },
    };
    Ok(QuotaWindow {
        kind: named(row, "window_kind")?,
        model: model_from_key(get(row, "model")?),
        resets_at: get(row, "resets_at")?,
        usage,
    })
}

fn binding_from(row: &Row) -> Result<Binding, StoreError> {
    Ok(Binding {
        account_id: get(row, "account_id")?,
        expires_at: get(row, "expires_at")?,
    })
}

/// The row of a statement that always returns one.
fn only<'r>(rows: &'r [Row], what: &str) -> Result<&'r Row, StoreError> {
    rows.first()
        .ok_or_else(|| StoreError::Backend(format!("{what}: no row came back")))
}

fn get<'r, T: FromSql<'r>>(row: &'r Row, column: &str) -> Result<T, StoreError> {
    row.try_get(column)
        .map_err(|_| StoreError::Backend(format!("column {column} cannot be read")))
}

/// Reads a column that holds the name of an enum value.
fn named<T: DeserializeOwned>(row: &Row, column: &str) -> Result<T, StoreError> {
    let name: &str = get(row, column)?;
    from_name(name).ok_or_else(|| unknown_name(column, name))
}

fn unknown_name(column: &str, name: &str) -> StoreError {
    StoreError::Backend(format!("column {column} holds unknown name {name:?}"))
}

fn small<T: TryFrom<i32>>(value: i32, column: &str) -> Result<T, StoreError> {
    T::try_from(value)
        .map_err(|_| StoreError::Backend(format!("column {column} holds {value}, out of range")))
}

fn count(failures: u32) -> i32 {
    i32::try_from(failures).unwrap_or(i32::MAX)
}
