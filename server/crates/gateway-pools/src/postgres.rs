use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Object, Pool as ConnectionPool, PoolError, Transaction};
use gateway_store::StoreError;
use serde::de::DeserializeOwned;
use tokio_postgres::error::SqlState;
use tokio_postgres::{IsolationLevel, Row};

use crate::affinity::{AffinityStore, Binding, SessionKey};
use crate::cooldown::{Cooldown, CooldownPolicy, Failure};
use crate::envelope::SealedCredentials;
use crate::model::{
    from_name, model_from_key, model_key, Account, AccountState, LoginState, Pool, PoolState,
};
use crate::quota::{QuotaLimit, QuotaReading, QuotaUse, QuotaWindow};
use crate::refresh_lock::{
    begin, finish, new_login, Attempt, BeginRefresh, Block, FinishRefresh, RefreshRecord,
    RefreshResult, RefreshStart, RefreshTicket, StoredCredentials,
};
use crate::store::{
    check_kind, check_tokens, shared_login, unknown_account, CredentialStore, PoolStore,
    POOLS_SCHEMA_SQL,
};

const ACCOUNT_COLUMNS: &str = "a.id, a.pool_name, a.provider, a.engine, a.auth_class, a.priority, \
     a.weight, a.min_remaining_pct, a.enabled, a.tags";

const REFRESH_COLUMNS: &str = "r.attempt_id, r.holder, r.lease_expires_at, r.sent_fingerprint, \
     r.blocked_fingerprint, r.blocked_reason, r.failures, r.retry_at, r.refreshed_at, \
     r.last_error";

/// Shares pools, session bindings, and credentials between all replicas through Postgres.
#[derive(Clone)]
pub struct PostgresPoolStore {
    pool: ConnectionPool,
}

impl PostgresPoolStore {
    /// Set `tcp_user_timeout` for the connections of `pool`, for example with
    /// `?tcp_user_timeout=10000` in the database URL. Otherwise a connection to a host that is gone
    /// stays in the pool until the system gives up, which takes many minutes.
    pub fn from_pool(pool: ConnectionPool) -> Self {
        Self { pool }
    }

    /// Creates the tables of this crate. Run `gateway_store::PostgresStore::run_migrations` first.
    ///
    /// Replicas that start together wait for each other. `CREATE TABLE IF NOT EXISTS` alone fails
    /// when two of them run it at the same time.
    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(hashtext('agent-gateway:migrations'))")
            .await
            .map_err(|e| db_error("migration lock", &e))?;
        tx.batch_execute(POOLS_SCHEMA_SQL)
            .await
            .map_err(|e| db_error("migration", &e))?;
        commit(tx).await
    }

    async fn client(&self) -> Result<Object, StoreError> {
        self.pool.get().await.map_err(|e| match e {
            PoolError::Backend(e) => db_error("connect", &e),
            other => StoreError::Unavailable(format!("no database connection: {other}")),
        })
    }
}

#[async_trait]
impl PoolStore for PostgresPoolStore {
    async fn put_pool(&self, pool: &Pool, now: DateTime<Utc>) -> Result<(), StoreError> {
        pool.validate()?;
        self.client()
            .await?
            .execute(
                "INSERT INTO pools (name, provider, strategy, reserve_threshold_pct, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $5) \
                 ON CONFLICT (name) DO UPDATE SET provider = EXCLUDED.provider, \
                     strategy = EXCLUDED.strategy, \
                     reserve_threshold_pct = EXCLUDED.reserve_threshold_pct, \
                     updated_at = EXCLUDED.updated_at",
                &[
                    &pool.name,
                    &pool.provider.as_str(),
                    &pool.strategy.as_str(),
                    &pool.reserve_threshold_pct.map(i32::from),
                    &now,
                ],
            )
            .await
            .map_err(|e| db_error("put_pool", &e))?;
        Ok(())
    }

    async fn put_account(&self, account: &Account, now: DateTime<Utc>) -> Result<(), StoreError> {
        account.validate()?;
        let tags: Vec<&str> = account.tags.iter().map(String::as_str).collect();
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        let row = tx
            .query_one(
                &format!(
                    "INSERT INTO accounts AS a (id, pool_name, provider, engine, auth_class, \
                         priority, weight, min_remaining_pct, enabled, tags, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11) \
                     ON CONFLICT (id) DO UPDATE SET pool_name = EXCLUDED.pool_name, \
                         engine = EXCLUDED.engine, priority = EXCLUDED.priority, \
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
                if names_unknown_row(&e) {
                    StoreError::InvalidInput(format!("pool {:?} does not exist", account.pool))
                } else {
                    db_error("put_account", &e)
                }
            })?;
        // Without the commit, nothing changes.
        account.check_same_identity(&account_from(&row)?)?;
        commit(tx).await
    }

    async fn delete_account(&self, account_id: &str) -> Result<bool, StoreError> {
        let deleted = self
            .client()
            .await?
            .execute("DELETE FROM accounts WHERE id = $1", &[&account_id])
            .await
            .map_err(|e| db_error("delete_account", &e))?;
        Ok(deleted > 0)
    }

    async fn pool_state(
        &self,
        pool: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PoolState>, StoreError> {
        let client = self.client().await?;
        let accounts_sql = format!(
            "SELECT p.name, p.provider AS pool_provider, p.strategy, p.reserve_threshold_pct, \
                 {ACCOUNT_COLUMNS}, a.credentials IS NOT NULL AS stored, a.credentials_expires_at, \
                 a.refresh_fingerprint, {REFRESH_COLUMNS} \
             FROM pools p \
             LEFT JOIN accounts a ON a.pool_name = p.name \
             LEFT JOIN oauth_refresh_locks r ON r.account_id = a.id \
             WHERE p.name = $1"
        );
        // The queries run at the same time on one connection. A change between them does no harm:
        // the next request sees it.
        let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&pool];
        let (accounts, cooldowns, windows) = tokio::try_join!(
            client.query(&accounts_sql, params),
            client.query(
                "SELECT c.* FROM account_cooldowns c \
                 JOIN accounts a ON a.id = c.account_id WHERE a.pool_name = $1",
                params
            ),
            client.query(
                "SELECT w.* FROM account_quota_windows w \
                 JOIN accounts a ON a.id = w.account_id WHERE a.pool_name = $1",
                params
            ),
        )
        .map_err(|e| db_error("pool_state", &e))?;

        let Some(first) = accounts.first() else {
            return Ok(None);
        };
        let reserve: Option<i32> = first.get("reserve_threshold_pct");
        let pool = Pool {
            name: first.get("name"),
            provider: named(first, "pool_provider")?,
            strategy: named(first, "strategy")?,
            // An admin tool writes this table too. A percent outside 1 to 100 means the nearest one.
            reserve_threshold_pct: reserve.map(|pct| pct.clamp(1, 100) as u8),
        };

        let mut states = BTreeMap::new();
        // A pool without accounts is one row without an account id.
        for row in accounts
            .iter()
            .filter(|r| r.get::<_, Option<&str>>("id").is_some())
        {
            let account = account_from(row)?;
            let fingerprint: Option<&str> = row.get("refresh_fingerprint");
            let login = if row.get("stored") {
                refresh_from(row)?.login_state(row.get("credentials_expires_at"), fingerprint, now)
            } else {
                LoginState::default()
            };
            let state = AccountState {
                account,
                login,
                cooldowns: Vec::new(),
                windows: Vec::new(),
            };
            states.insert(state.account.id.clone(), state);
        }
        for row in &cooldowns {
            if let Some(state) = states.get_mut(row.get::<_, &str>("account_id")) {
                state.cooldowns.push(cooldown_from(row)?);
            }
        }
        for row in &windows {
            if let Some(state) = states.get_mut(row.get::<_, &str>("account_id")) {
                state.windows.push(window_from(row)?);
            }
        }
        Ok(Some(PoolState {
            pool,
            accounts: states.into_values().collect(),
        }))
    }

    async fn record_failure(
        &self,
        failure: &Failure,
        policy: &CooldownPolicy,
        now: DateTime<Utc>,
    ) -> Result<Option<Cooldown>, StoreError> {
        let key = model_key(failure.model.as_deref())?;
        let id = &failure.account_id;
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        if !lock_account(&tx, id).await? {
            return Ok(None);
        }
        let rows = tx
            .query(
                "SELECT a.credentials_stored_at, c.* FROM accounts a \
                 LEFT JOIN account_cooldowns c ON c.account_id = a.id WHERE a.id = $1",
                &[id],
            )
            .await
            .map_err(|e| db_error("record_failure", &e))?;
        let stored_at = rows.first().and_then(|r| r.get("credentials_stored_at"));
        if failure.is_about_old_credentials(stored_at) {
            return Ok(None);
        }
        let mut current = None;
        let mut forgiven: Vec<&str> = Vec::new();
        for row in &rows {
            // An account without cooldowns is one row without a model.
            let Some(model) = row.get("model") else {
                continue;
            };
            let cooldown = cooldown_from(row)?;
            if model == key {
                current = Some(cooldown);
            } else if cooldown.is_forgiven(now, policy) {
                forgiven.push(model);
            }
        }
        if !forgiven.is_empty() {
            tx.execute(
                "DELETE FROM account_cooldowns WHERE account_id = $1 AND model = ANY($2)",
                &[id, &forgiven],
            )
            .await
            .map_err(|e| db_error("record_failure", &e))?;
        }
        let mut cooldown = policy.after_failure(current.as_ref(), failure, now);
        cooldown.model = model_from_key(key.clone());
        tx.execute(
            "INSERT INTO account_cooldowns \
                 (account_id, model, reason, cooldown_until, failures, last_failure_at) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (account_id, model) DO UPDATE SET reason = EXCLUDED.reason, \
                 cooldown_until = EXCLUDED.cooldown_until, failures = EXCLUDED.failures, \
                 last_failure_at = EXCLUDED.last_failure_at",
            &[
                id,
                &key,
                &cooldown.reason.as_str(),
                &cooldown.until,
                &count(cooldown.failures),
                &cooldown.last_failure_at,
            ],
        )
        .await
        .map_err(|e| db_error("record_failure", &e))?;
        commit(tx).await?;
        Ok(Some(cooldown))
    }

    async fn record_success(
        &self,
        account_id: &str,
        model: Option<&str>,
        sent_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let key = model_key(model)?;
        // A locked row belongs to a failure that is being recorded now. It is newer than this
        // success, so there is no reason to wait for it. Two calls that wait can also block each
        // other.
        self.client()
            .await?
            .execute(
                "DELETE FROM account_cooldowns WHERE account_id = $1 AND model IN ( \
                     SELECT model FROM account_cooldowns \
                     WHERE account_id = $1 AND model IN ('', $2) AND last_failure_at < $3 \
                     FOR UPDATE SKIP LOCKED)",
                &[&account_id, &key, &sent_at],
            )
            .await
            .map_err(|e| db_error("record_success", &e))?;
        Ok(())
    }

    async fn record_readings(
        &self,
        account_id: &str,
        readings: &[QuotaReading],
        read_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let models = readings
            .iter()
            .map(|reading| {
                reading.validate()?;
                model_key(reading.model.as_deref())
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let client = self.client().await?;
        // One statement for each reading, so no replica ever holds one row and waits for another.
        for (reading, model) in readings.iter().zip(&models) {
            let written = client
                .execute(
                    "INSERT INTO account_quota_windows AS w \
                         (account_id, window_kind, model, source, resets_at, used_pct, read_at) \
                     VALUES ($1, $2, $3, 'reported', $4, $5, $6) \
                     ON CONFLICT (account_id, window_kind, model, source) DO UPDATE \
                     SET resets_at = EXCLUDED.resets_at, used_pct = EXCLUDED.used_pct, \
                         read_at = EXCLUDED.read_at \
                     WHERE w.read_at <= EXCLUDED.read_at",
                    &[
                        &account_id,
                        &reading.kind.as_str(),
                        model,
                        &reading.resets_at,
                        &reading.used_pct,
                        &read_at,
                    ],
                )
                .await;
            match written {
                Ok(_) => {}
                Err(e) if names_unknown_row(&e) => return Ok(()),
                Err(e) => return Err(db_error("record_readings", &e)),
            }
        }
        Ok(())
    }

    async fn set_limit(&self, account_id: &str, limit: &QuotaLimit) -> Result<(), StoreError> {
        limit.validate()?;
        let model = model_key(limit.model.as_deref())?;
        let kind = limit.kind.as_str();
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        if !lock_account(&tx, account_id).await? {
            return Err(unknown_account(account_id));
        }
        match &limit.limit_tokens {
            Some(tokens) => {
                tx.execute(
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
                tx.execute(
                    "DELETE FROM account_quota_windows \
                     WHERE account_id = $1 AND window_kind = $2 AND model = $3 \
                       AND source = 'counted'",
                    &[&account_id, &kind, &model],
                )
                .await
            }
        }
        .map_err(|e| db_error("set_limit", &e))?;
        commit(tx).await
    }

    async fn add_tokens(
        &self,
        account_id: &str,
        model: Option<&str>,
        tokens: i64,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        check_tokens(tokens)?;
        let key = model_key(model)?;
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        // The fixed order keeps two replicas from waiting for each other.
        let rows = tx
            .query(
                "SELECT * FROM account_quota_windows \
                 WHERE account_id = $1 AND model IN ('', $2) AND source = 'counted' \
                 ORDER BY window_kind, model FOR UPDATE",
                &[&account_id, &key],
            )
            .await
            .map_err(|e| db_error("add_tokens", &e))?;
        for row in &rows {
            let mut window = window_from(row)?;
            window.add_tokens(tokens, now);
            let QuotaUse::Counted { used_tokens, .. } = window.usage else {
                continue;
            };
            tx.execute(
                "UPDATE account_quota_windows SET used_tokens = $4, resets_at = $5 \
                 WHERE account_id = $1 AND window_kind = $2 AND model = $3 AND source = 'counted'",
                &[
                    &account_id,
                    &window.kind.as_str(),
                    &row.get::<_, &str>("model"),
                    &used_tokens,
                    &window.resets_at,
                ],
            )
            .await
            .map_err(|e| db_error("add_tokens", &e))?;
        }
        commit(tx).await
    }

    async fn take_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError> {
        let row = self
            .client()
            .await?
            .query_opt(
                "UPDATE accounts SET last_turn = nextval('account_turns') \
                 WHERE id = (SELECT id FROM accounts WHERE id = ANY($1) \
                             ORDER BY last_turn, id COLLATE \"C\" LIMIT 1 \
                             FOR NO KEY UPDATE SKIP LOCKED) \
                 RETURNING id",
                &[&account_ids],
            )
            .await
            .map_err(|e| db_error("take_turn", &e))?;
        Ok(row.map(|r| r.get("id")))
    }
}

#[async_trait]
impl AffinityStore for PostgresPoolStore {
    async fn binding(
        &self,
        key: &SessionKey,
        now: DateTime<Utc>,
    ) -> Result<Option<Binding>, StoreError> {
        let row = self
            .client()
            .await?
            .query_opt(
                "SELECT account_id, expires_at FROM session_affinity \
                 WHERE session_key = $1 AND expires_at > $2",
                &[&key.as_str(), &now],
            )
            .await
            .map_err(|e| db_error("binding", &e))?;
        Ok(row.as_ref().map(binding_from))
    }

    async fn bind(
        &self,
        key: &SessionKey,
        from: Option<&str>,
        to: &Binding,
        now: DateTime<Utc>,
    ) -> Result<Binding, StoreError> {
        // A binding that must stay is written back as it is. So the answer is always the binding
        // that holds now, in one atomic step.
        const FREE: &str = "s.expires_at <= $5 OR s.account_id = $2 OR s.account_id = $4";
        let row = self
            .client()
            .await?
            .query_one(
                &format!(
                    "INSERT INTO session_affinity AS s (session_key, account_id, expires_at) \
                     VALUES ($1, $2, $3) \
                     ON CONFLICT (session_key) DO UPDATE SET \
                         account_id = CASE WHEN {FREE} THEN $2 ELSE s.account_id END, \
                         expires_at = CASE WHEN {FREE} THEN $3 ELSE s.expires_at END \
                     RETURNING account_id, expires_at"
                ),
                &[&key.as_str(), &to.account_id, &to.expires_at, &from, &now],
            )
            .await
            .map_err(|e| {
                if names_unknown_row(&e) {
                    unknown_account(&to.account_id)
                } else {
                    db_error("bind", &e)
                }
            })?;
        Ok(binding_from(&row))
    }

    async fn purge(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        self.client()
            .await?
            .execute(
                // All replicas purge from time to time. They must not wait for each other.
                "DELETE FROM session_affinity WHERE session_key IN ( \
                     SELECT session_key FROM session_affinity WHERE expires_at <= $1 \
                     FOR UPDATE SKIP LOCKED)",
                &[&now],
            )
            .await
            .map_err(|e| db_error("purge", &e))
    }
}

#[async_trait]
impl CredentialStore for PostgresPoolStore {
    async fn put_credentials(
        &self,
        account_id: &str,
        sealed: &SealedCredentials,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        lock_account(&tx, account_id).await?;
        // The login is read after the lock, so it is the latest one.
        let (account, current) = login(&tx, account_id)
            .await?
            .ok_or_else(|| unknown_account(account_id))?;
        check_kind(&account, sealed)?;
        let stored = new_login(current, sealed.clone(), now);
        write_credentials(&tx, account_id, &stored).await?;
        write_refresh(&tx, account_id, &stored.refresh, now).await?;
        commit(tx).await?;
        Ok(stored.version)
    }

    async fn credentials(
        &self,
        account_id: &str,
    ) -> Result<Option<(Account, StoredCredentials)>, StoreError> {
        let client = self.client().await?;
        let found = login(&client, account_id).await?;
        Ok(found.and_then(|(account, stored)| Some((account, stored?))))
    }

    async fn expiring(
        &self,
        before: DateTime<Utc>,
    ) -> Result<Vec<(Account, StoredCredentials)>, StoreError> {
        let rows = self
            .client()
            .await?
            .query(
                &login_sql(
                    "a.enabled AND a.refresh_fingerprint IS NOT NULL \
                     AND a.credentials_expires_at < $1 ORDER BY a.id COLLATE \"C\"",
                ),
                &[&before],
            )
            .await
            .map_err(|e| db_error("expiring", &e))?;
        rows.iter()
            .filter_map(|row| match login_from(row) {
                Ok((account, stored)) => stored.map(|s| Ok((account, s))),
                Err(e) => Some(Err(e)),
            })
            .collect()
    }

    async fn begin_refresh(
        &self,
        start: &RefreshStart,
        now: DateTime<Utc>,
    ) -> Result<BeginRefresh, StoreError> {
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        lock_account(&tx, &start.account_id).await?;
        let Some((_, Some(mut stored))) = login(&tx, &start.account_id).await? else {
            return Ok(BeginRefresh::NotRenewable);
        };
        let answer = begin(&mut stored, start, now);
        if matches!(answer, BeginRefresh::Go(_) | BeginRefresh::CutOff { .. }) {
            write_refresh(&tx, &start.account_id, &stored.refresh, now).await?;
        }
        commit(tx).await?;
        Ok(answer)
    }

    async fn finish_refresh(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: DateTime<Utc>,
    ) -> Result<FinishRefresh, StoreError> {
        let id = &ticket.account_id;
        let mut client = self.client().await?;
        let tx = transaction(&mut client).await?;
        lock_account(&tx, id).await?;
        let Some((_, Some(mut stored))) = login(&tx, id).await? else {
            // The account was deleted during the refresh.
            return Ok(FinishRefresh::Superseded);
        };
        let version = stored.version;
        let outcome = finish(&mut stored, ticket, result, now);
        if stored.version != version {
            write_credentials(&tx, id, &stored).await?;
        }
        write_refresh(&tx, id, &stored.refresh, now).await?;
        commit(tx).await?;
        Ok(outcome)
    }
}

/// Starts a transaction in which every statement sees what is committed before it.
///
/// A replica can lose its network in the middle of a transaction. The server then ends it, so that
/// its locks do not stay. A healthy replica needs only milliseconds between two statements.
async fn transaction(client: &mut Object) -> Result<Transaction<'_>, StoreError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await
        .map_err(|e| db_error("begin", &e))?;
    tx.batch_execute("SET LOCAL idle_in_transaction_session_timeout = '5s'")
        .await
        .map_err(|e| db_error("begin", &e))?;
    Ok(tx)
}

async fn commit(tx: Transaction<'_>) -> Result<(), StoreError> {
    tx.commit().await.map_err(|e| db_error("commit", &e))
}

/// Locks an account until the transaction ends, so a change that depends on the stored state never
/// overlaps with another one. Returns `false` when there is no such account.
///
/// The lock must be a statement of its own. A statement that waits for a row lock still reads all
/// other rows as they were before the wait.
async fn lock_account(tx: &Transaction<'_>, id: &str) -> Result<bool, StoreError> {
    let row = tx
        .query_opt(
            "SELECT 1 FROM accounts WHERE id = $1 FOR NO KEY UPDATE",
            &[&id],
        )
        .await
        .map_err(|e| db_error("lock_account", &e))?;
    Ok(row.is_some())
}

fn login_sql(condition: &str) -> String {
    format!(
        "SELECT {ACCOUNT_COLUMNS}, a.credentials, a.credentials_version, a.credentials_stored_at, \
             a.credentials_expires_at, a.refresh_fingerprint, {REFRESH_COLUMNS} \
         FROM accounts a LEFT JOIN oauth_refresh_locks r ON r.account_id = a.id \
         WHERE {condition}"
    )
}

async fn login(
    client: &impl GenericClient,
    id: &str,
) -> Result<Option<(Account, Option<StoredCredentials>)>, StoreError> {
    client
        .query_opt(&login_sql("a.id = $1"), &[&id])
        .await
        .map_err(|e| db_error("credentials", &e))?
        .as_ref()
        .map(login_from)
        .transpose()
}

async fn write_credentials(
    tx: &Transaction<'_>,
    id: &str,
    stored: &StoredCredentials,
) -> Result<(), StoreError> {
    tx.execute(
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
    .map_err(|e| match e.code() {
        Some(&SqlState::UNIQUE_VIOLATION) => shared_login(),
        _ => db_error("write credentials", &e),
    })?;
    // The provider refused the old credentials, not these.
    tx.execute(
        "DELETE FROM account_cooldowns WHERE account_id = $1 AND reason = 'unauthorized'",
        &[&id],
    )
    .await
    .map_err(|e| db_error("write credentials", &e))?;
    Ok(())
}

async fn write_refresh(
    tx: &Transaction<'_>,
    id: &str,
    record: &RefreshRecord,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let attempt = record.attempt.as_ref();
    let block = record.block.as_ref();
    tx.execute(
        "INSERT INTO oauth_refresh_locks (account_id, attempt_id, holder, lease_expires_at, \
             sent_fingerprint, blocked_fingerprint, blocked_reason, failures, retry_at, \
             refreshed_at, last_error, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (account_id) DO UPDATE SET attempt_id = EXCLUDED.attempt_id, \
             holder = EXCLUDED.holder, lease_expires_at = EXCLUDED.lease_expires_at, \
             sent_fingerprint = EXCLUDED.sent_fingerprint, \
             blocked_fingerprint = EXCLUDED.blocked_fingerprint, \
             blocked_reason = EXCLUDED.blocked_reason, failures = EXCLUDED.failures, \
             retry_at = EXCLUDED.retry_at, refreshed_at = EXCLUDED.refreshed_at, \
             last_error = EXCLUDED.last_error, \
             updated_at = EXCLUDED.updated_at",
        &[
            &id,
            &attempt.map(|a| &a.id),
            &attempt.map(|a| &a.holder),
            &attempt.map(|a| a.lease_expires_at),
            &attempt.and_then(|a| a.sent_fingerprint.as_ref()),
            &block.map(|b| &b.fingerprint),
            &block.map(|b| b.reason.as_str()),
            &count(record.failures),
            &record.retry_at,
            &record.refreshed_at,
            &record.last_error,
            &now,
        ],
    )
    .await
    .map_err(|e| db_error("write refresh state", &e))?;
    Ok(())
}

fn account_from(row: &Row) -> Result<Account, StoreError> {
    let weight: i32 = row.get("weight");
    let min_remaining_pct: Option<i32> = row.get("min_remaining_pct");
    Ok(Account {
        id: row.get("id"),
        pool: row.get("pool_name"),
        provider: named(row, "provider")?,
        engine: row.get("engine"),
        auth_class: named(row, "auth_class")?,
        priority: row.get("priority"),
        weight: small(weight, "weight")?,
        min_remaining_pct: min_remaining_pct
            .map(|pct| small(pct, "min_remaining_pct"))
            .transpose()?,
        enabled: row.get("enabled"),
        tags: row.get::<_, Vec<String>>("tags").into_iter().collect(),
    })
}

fn login_from(row: &Row) -> Result<(Account, Option<StoredCredentials>), StoreError> {
    let account = account_from(row)?;
    let Some(envelope) = row.get("credentials") else {
        return Ok((account, None));
    };
    let stored = StoredCredentials {
        sealed: SealedCredentials {
            kind: account.auth_class,
            envelope,
            expires_at: row.get("credentials_expires_at"),
            refresh_fingerprint: row.get("refresh_fingerprint"),
        },
        version: row.get("credentials_version"),
        stored_at: row.get("credentials_stored_at"),
        refresh: refresh_from(row)?,
    };
    Ok((account, Some(stored)))
}

/// All columns are NULL when the account has no refresh record yet.
fn refresh_from(row: &Row) -> Result<RefreshRecord, StoreError> {
    let attempt = row
        .get::<_, Option<String>>("attempt_id")
        .map(|id| Attempt {
            id,
            holder: row.get("holder"),
            lease_expires_at: row.get("lease_expires_at"),
            sent_fingerprint: row.get("sent_fingerprint"),
        });
    let block = match row.get("blocked_fingerprint") {
        Some(fingerprint) => Some(Block {
            fingerprint,
            reason: named(row, "blocked_reason")?,
        }),
        None => None,
    };
    let failures: Option<i32> = row.get("failures");
    Ok(RefreshRecord {
        attempt,
        block,
        failures: small(failures.unwrap_or(0), "failures")?,
        retry_at: row.get("retry_at"),
        refreshed_at: row.get("refreshed_at"),
        last_error: row.get("last_error"),
    })
}

fn cooldown_from(row: &Row) -> Result<Cooldown, StoreError> {
    let failures: i32 = row.get("failures");
    Ok(Cooldown {
        model: model_from_key(row.get("model")),
        reason: named(row, "reason")?,
        until: row.get("cooldown_until"),
        failures: small(failures, "failures")?,
        last_failure_at: row.get("last_failure_at"),
    })
}

fn window_from(row: &Row) -> Result<QuotaWindow, StoreError> {
    let usage = match row.get("used_pct") {
        Some(used_pct) => QuotaUse::Reported {
            used_pct,
            read_at: row.get("read_at"),
        },
        None => QuotaUse::Counted {
            used_tokens: row.get("used_tokens"),
            limit_tokens: row.get("limit_tokens"),
        },
    };
    Ok(QuotaWindow {
        kind: named(row, "window_kind")?,
        model: model_from_key(row.get("model")),
        resets_at: row.get("resets_at"),
        usage,
    })
}

fn binding_from(row: &Row) -> Binding {
    Binding {
        account_id: row.get("account_id"),
        expires_at: row.get("expires_at"),
    }
}

/// Reads a column that holds the name of an enum value.
fn named<T: DeserializeOwned>(row: &Row, column: &str) -> Result<T, StoreError> {
    let name: &str = row.get(column);
    from_name(name)
        .ok_or_else(|| StoreError::Backend(format!("column {column} holds unknown name {name:?}")))
}

fn small<T: TryFrom<i32>>(value: i32, column: &str) -> Result<T, StoreError> {
    T::try_from(value)
        .map_err(|_| StoreError::Backend(format!("column {column} holds {value}, out of range")))
}

fn count(failures: u32) -> i32 {
    i32::try_from(failures).unwrap_or(i32::MAX)
}

/// True when a new row names a pool or an account that does not exist.
fn names_unknown_row(error: &tokio_postgres::Error) -> bool {
    error.code() == Some(&SqlState::FOREIGN_KEY_VIOLATION)
}

/// The message holds no values of the row. Postgres puts them in the detail, which is left out.
fn db_error(what: &str, error: &tokio_postgres::Error) -> StoreError {
    let Some(db) = error.as_db_error() else {
        return StoreError::Unavailable(format!("{what}: {error}"));
    };
    let code = db.code().code();
    let message = format!("{what}: {} ({code})", db.message());
    // Lost connection, a rollback by the server, too few resources, and shutdown or failover.
    let transient_class = ["08", "40", "53", "57"]
        .iter()
        .any(|class| code.starts_with(class));
    // A read-only standby, and a transaction that was idle for too long.
    if transient_class || matches!(code, "25006" | "25P03") {
        StoreError::Unavailable(message)
    } else {
        StoreError::Backend(message)
    }
}
