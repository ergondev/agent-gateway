use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::{Client, Pool, PoolError, Transaction};
use gateway_store::StoreError;
use tokio::sync::oneshot;
use tokio_postgres::error::SqlState;
use tokio_postgres::Row;

use super::{
    ClassBStore, IssueRequest, NewSession, RenewRequest, RevokedLease, SessionEnd, SessionUsage,
    StoredLogin, CLASS_B_SCHEMA_SQL,
};
use crate::crypto::SealedLogin;
use crate::engine::Engine;
use crate::error::ClassBError;
use crate::lease::{self, EndedBy, Lease, LeaseSlot, LeaseState, Revoker};
use crate::route_class::CooldownOrder;

/// Postgres [`ClassBStore`]. Every lease change locks the login row first and the lease row second.
#[derive(Clone)]
pub struct PostgresClassBStore {
    pool: Pool,
}

impl PostgresClassBStore {
    /// Set `tcp_user_timeout` for the connections of `pool`. Otherwise a connection to a host that
    /// is gone stays in the pool until the system gives up, which takes many minutes.
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool }
    }

    /// Runs the idempotent Class B migration.
    ///
    /// Replicas that start together wait for each other, because `CREATE TABLE IF NOT EXISTS` can
    /// fail when two of them run it at once. Every crate of the gateway uses the same lock.
    pub async fn run_migrations(&self) -> Result<(), ClassBError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_error)?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(hashtext('agent-gateway:migrations'))")
            .await
            .map_err(pg_error)?;
        tx.batch_execute(CLASS_B_SCHEMA_SQL)
            .await
            .map_err(pg_error)?;
        tx.commit().await.map_err(pg_error)
    }

    async fn client(&self) -> Result<Client, ClassBError> {
        self.pool.get().await.map_err(|err| match err {
            // The backend text can name hosts and users, so callers only learn that it is down.
            PoolError::Backend(err) => pg_error(err),
            other => StoreError::Unavailable(other.to_string()).into(),
        })
    }
}

fn db_error(code: &SqlState, message: &str) -> ClassBError {
    if *code == SqlState::UNIQUE_VIOLATION {
        return StoreError::Conflict("a concurrent change won".to_string()).into();
    }
    if *code == SqlState::LOCK_NOT_AVAILABLE {
        return ClassBError::NoLoginAvailable;
    }
    // The detail of a database error can quote row values. The code and message do not.
    StoreError::Backend(format!("{}: {message}", code.code())).into()
}

fn pg_error(err: tokio_postgres::Error) -> ClassBError {
    let Some(db) = err.as_db_error() else {
        return StoreError::Unavailable("postgres connection failed".to_string()).into();
    };
    db_error(db.code(), db.message())
}

fn corrupt(column: &str) -> ClassBError {
    StoreError::Backend(format!("unexpected value in column {column}")).into()
}

const LEASE_COLUMNS: &str =
    "lease_id, engine, account_id, holder, state, issued_at, expires_at, ended_at, ended_by";
const SEAL_COLUMNS: &str = "master_key_id, wrap_nonce, wrapped_key, payload_nonce, ciphertext";

fn lease_from_row(row: &Row) -> Result<Lease, ClassBError> {
    let engine: &str = row.get("engine");
    let state: &str = row.get("state");
    let ended_by: Option<&str> = row.get("ended_by");
    Ok(Lease {
        lease_id: row.get("lease_id"),
        engine: Engine::from_str(engine).map_err(|_| corrupt("engine"))?,
        account_id: row.get("account_id"),
        holder: row.get("holder"),
        state: LeaseState::parse(state).ok_or_else(|| corrupt("state"))?,
        issued_at: row.get("issued_at"),
        expires_at: row.get("expires_at"),
        ended_at: row.get("ended_at"),
        ended_by: ended_by
            .map(|raw| EndedBy::parse(raw).ok_or_else(|| corrupt("ended_by")))
            .transpose()?,
    })
}

fn sealed_from_row(row: &Row) -> SealedLogin {
    SealedLogin {
        key_id: row.get("master_key_id"),
        wrap_nonce: row.get("wrap_nonce"),
        wrapped_key: row.get("wrapped_key"),
        payload_nonce: row.get("payload_nonce"),
        ciphertext: row.get("ciphertext"),
    }
}

fn slot_from_row(row: &Row) -> LeaseSlot {
    LeaseSlot {
        lease_id: row.get("lease_id"),
        leased_until: row.get("leased_until"),
    }
}

async fn save_lease(tx: &Transaction<'_>, lease: &Lease) -> Result<(), ClassBError> {
    tx.execute(
        "UPDATE class_b_leases \
         SET state = $2, expires_at = $3, ended_at = $4, ended_by = $5 \
         WHERE lease_id = $1",
        &[
            &lease.lease_id,
            &lease.state.as_str(),
            &lease.expires_at,
            &lease.ended_at,
            &lease.ended_by.map(EndedBy::as_str),
        ],
    )
    .await
    .map_err(pg_error)?;
    Ok(())
}

async fn save_login(
    tx: &Transaction<'_>,
    lease: &Lease,
    slot: &LeaseSlot,
    updated: Option<&SealedLogin>,
) -> Result<(), ClassBError> {
    let engine = lease.engine.as_str();
    tx.execute(
        "UPDATE encrypted_credentials SET lease_id = $3, leased_until = $4 \
         WHERE engine = $1 AND account_id = $2",
        &[
            &engine,
            &lease.account_id,
            &slot.lease_id,
            &slot.leased_until,
        ],
    )
    .await
    .map_err(pg_error)?;
    if let Some(sealed) = updated {
        tx.execute(
            "UPDATE encrypted_credentials \
             SET master_key_id = $3, wrap_nonce = $4, wrapped_key = $5, payload_nonce = $6, \
                 ciphertext = $7, updated_at = clock_timestamp() \
             WHERE engine = $1 AND account_id = $2",
            &[
                &engine,
                &lease.account_id,
                &sealed.key_id,
                &sealed.wrap_nonce,
                &sealed.wrapped_key,
                &sealed.payload_nonce,
                &sealed.ciphertext,
            ],
        )
        .await
        .map_err(pg_error)?;
    }
    Ok(())
}

/// Locks the login row and then the lease row, and reads the database clock under those locks.
async fn lock_lease(
    tx: &Transaction<'_>,
    engine: Engine,
    lease_id: &str,
) -> Result<(Lease, LeaseSlot, DateTime<Utc>), ClassBError> {
    let login = tx
        .query_opt(
            "SELECT c.lease_id, c.leased_until FROM encrypted_credentials c \
             JOIN class_b_leases l ON l.engine = c.engine AND l.account_id = c.account_id \
             WHERE l.lease_id = $1 AND l.engine = $2 \
             FOR UPDATE OF c",
            &[&lease_id, &engine.as_str()],
        )
        .await
        .map_err(pg_error)?
        .ok_or(ClassBError::LeaseNotFound)?;
    let lease = tx
        .query_one(
            &format!("SELECT {LEASE_COLUMNS} FROM class_b_leases WHERE lease_id = $1 FOR UPDATE"),
            &[&lease_id],
        )
        .await
        .map_err(pg_error)?;
    let slot = slot_from_row(&login);
    Ok((lease_from_row(&lease)?, slot, database_now(tx).await?))
}

async fn database_now(tx: &Transaction<'_>) -> Result<DateTime<Utc>, ClassBError> {
    let row = tx
        .query_one("SELECT clock_timestamp() AS now", &[])
        .await
        .map_err(pg_error)?;
    Ok(row.get("now"))
}

/// Keeps named-account `FOR UPDATE` waits below `CustodyConfig::default().store_timeout` (10s).
const NAMED_ACCOUNT_LOCK_TIMEOUT_SQL: &str = "SET LOCAL lock_timeout = '5s'";

/// Leases a login in one transaction.
async fn issue_on(
    client: &mut Client,
    request: IssueRequest,
) -> Result<(Lease, SealedLogin), ClassBError> {
    let tx = client.transaction().await.map_err(pg_error)?;
    let engine = request.engine.as_str();
    let lock = if request.account_id.is_some() {
        tx.batch_execute(NAMED_ACCOUNT_LOCK_TIMEOUT_SQL)
            .await
            .map_err(pg_error)?;
        "FOR UPDATE"
    } else {
        "FOR UPDATE SKIP LOCKED"
    };
    let row = tx
        .query_opt(
            &format!(
                "SELECT account_id, lease_id, {SEAL_COLUMNS} FROM encrypted_credentials \
                 WHERE engine = $1 AND ($2::TEXT IS NULL OR account_id = $2) \
                   AND (leased_until IS NULL OR leased_until <= clock_timestamp()) \
                   AND (cooldown_until IS NULL OR cooldown_until <= clock_timestamp()) \
                 ORDER BY last_leased_at NULLS FIRST, account_id \
                 LIMIT 1 {lock}"
            ),
            &[&engine, &request.account_id],
        )
        .await
        .map_err(pg_error)?
        .ok_or(ClassBError::NoLoginAvailable)?;
    let now = database_now(&tx).await?;
    let previous: Option<String> = row.get("lease_id");
    if let Some(previous) = previous {
        tx.execute(
            "UPDATE class_b_leases SET state = 'expired', ended_at = $2, ended_by = 'expiry' \
             WHERE lease_id = $1 AND state = 'active'",
            &[&previous, &now],
        )
        .await
        .map_err(pg_error)?;
    }
    let (lease, slot) = lease::issue(
        request.lease_id,
        request.engine,
        row.get("account_id"),
        request.holder,
        request.ttl,
        now,
    )?;
    tx.execute(
        "INSERT INTO class_b_leases \
             (lease_id, engine, account_id, holder, state, issued_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &lease.lease_id,
            &engine,
            &lease.account_id,
            &lease.holder,
            &lease.state.as_str(),
            &lease.issued_at,
            &lease.expires_at,
        ],
    )
    .await
    .map_err(pg_error)?;
    tx.execute(
        "UPDATE encrypted_credentials \
         SET lease_id = $3, leased_until = $4, last_leased_at = $5 \
         WHERE engine = $1 AND account_id = $2",
        &[
            &engine,
            &lease.account_id,
            &slot.lease_id,
            &slot.leased_until,
            &now,
        ],
    )
    .await
    .map_err(pg_error)?;
    tx.commit().await.map_err(pg_error)?;
    Ok((lease, sealed_from_row(&row)))
}

/// Ends a lease in one transaction.
async fn revoke_on(
    client: &mut Client,
    engine: Engine,
    lease_id: &str,
    revoker: &Revoker,
    updated: Option<SealedLogin>,
) -> Result<RevokedLease, ClassBError> {
    let tx = client.transaction().await.map_err(pg_error)?;
    let (mut lease, mut slot, now) = lock_lease(&tx, engine, lease_id).await?;
    let accepts_login = lease::revoke(&mut lease, &mut slot, revoker, now)?;
    let updated = updated.filter(|_| accepts_login);
    save_lease(&tx, &lease).await?;
    save_login(&tx, &lease, &slot, updated.as_ref()).await?;
    tx.commit().await.map_err(pg_error)?;
    Ok(RevokedLease {
        lease,
        login_stored: updated.is_some(),
    })
}

fn count(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[async_trait]
impl ClassBStore for PostgresClassBStore {
    async fn enrol(&self, login: StoredLogin, end_active_lease: bool) -> Result<(), ClassBError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_error)?;
        let engine = login.engine.as_str();
        let sealed = &login.sealed;
        // The insert takes the row lock even when two owners enrol the same new account at once.
        let current = tx
            .query_one(
                "INSERT INTO encrypted_credentials \
                     (engine, account_id, master_key_id, wrap_nonce, wrapped_key, payload_nonce, ciphertext) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (engine, account_id) DO UPDATE SET engine = EXCLUDED.engine \
                 RETURNING lease_id, leased_until",
                &[
                    &engine,
                    &login.account_id,
                    &sealed.key_id,
                    &sealed.wrap_nonce,
                    &sealed.wrapped_key,
                    &sealed.payload_nonce,
                    &sealed.ciphertext,
                ],
            )
            .await
            .map_err(pg_error)?;
        let now = database_now(&tx).await?;
        let mut slot = slot_from_row(&current);
        if !slot.is_free(now) && !end_active_lease {
            return Err(ClassBError::LoginInUse);
        }
        if let Some(old_id) = slot.lease_id.clone() {
            let row = tx
                .query_one(
                    &format!(
                        "SELECT {LEASE_COLUMNS} FROM class_b_leases WHERE lease_id = $1 FOR UPDATE"
                    ),
                    &[&old_id],
                )
                .await
                .map_err(pg_error)?;
            let mut old = lease_from_row(&row)?;
            if old.is_live(now) {
                lease::revoke(&mut old, &mut slot, &Revoker::Operator, now)?;
            } else {
                lease::supersede(&mut old, now);
            }
            save_lease(&tx, &old).await?;
        }
        tx.execute(
            "UPDATE encrypted_credentials \
             SET master_key_id = $3, wrap_nonce = $4, wrapped_key = $5, payload_nonce = $6, \
                 ciphertext = $7, lease_id = NULL, leased_until = NULL, \
                 cooldown_until = NULL, updated_at = clock_timestamp() \
             WHERE engine = $1 AND account_id = $2",
            &[
                &engine,
                &login.account_id,
                &sealed.key_id,
                &sealed.wrap_nonce,
                &sealed.wrapped_key,
                &sealed.payload_nonce,
                &sealed.ciphertext,
            ],
        )
        .await
        .map_err(pg_error)?;
        tx.commit().await.map_err(pg_error)
    }

    async fn issue_lease(
        &self,
        request: IssueRequest,
    ) -> Result<(Lease, SealedLogin), ClassBError> {
        let mut client = self.client().await?;
        let (answer, caller) = oneshot::channel();
        // The caller can stop waiting while the database commits. This task goes on without it and
        // ends a lease that nobody received.
        tokio::spawn(async move {
            let Err(Ok((lease, _))) = answer.send(issue_on(&mut client, request).await) else {
                return;
            };
            let holder = Revoker::Holder(lease.holder);
            let ended = revoke_on(&mut client, lease.engine, &lease.lease_id, &holder, None).await;
            if let Err(err) = ended {
                tracing::error!(lease_id = %lease.lease_id, error = %err, "cannot end a lease that nobody received");
            }
        });
        caller.await.unwrap_or_else(|_| {
            let message = "the store stopped before it answered".to_string();
            Err(StoreError::Unavailable(message).into())
        })
    }

    async fn find_lease(
        &self,
        engine: Engine,
        lease_id: &str,
    ) -> Result<Option<Lease>, ClassBError> {
        let row = self
            .client()
            .await?
            .query_opt(
                &format!(
                    "SELECT {LEASE_COLUMNS} FROM class_b_leases \
                     WHERE lease_id = $1 AND engine = $2"
                ),
                &[&lease_id, &engine.as_str()],
            )
            .await
            .map_err(pg_error)?;
        row.as_ref().map(lease_from_row).transpose()
    }

    async fn find_login(
        &self,
        engine: Engine,
        account_id: &str,
    ) -> Result<Option<SealedLogin>, ClassBError> {
        let row = self
            .client()
            .await?
            .query_opt(
                &format!(
                    "SELECT {SEAL_COLUMNS} FROM encrypted_credentials \
                     WHERE engine = $1 AND account_id = $2"
                ),
                &[&engine.as_str(), &account_id],
            )
            .await
            .map_err(pg_error)?;
        Ok(row.as_ref().map(sealed_from_row))
    }

    async fn renew_lease(&self, request: RenewRequest) -> Result<Lease, ClassBError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_error)?;
        let (mut lease, mut slot, now) = lock_lease(&tx, request.engine, &request.lease_id).await?;
        lease::renew(
            &mut lease,
            &mut slot,
            &request.holder,
            request.ttl,
            request.max_lifetime,
            now,
        )?;
        save_lease(&tx, &lease).await?;
        save_login(&tx, &lease, &slot, request.updated.as_ref()).await?;
        tx.commit().await.map_err(pg_error)?;
        Ok(lease)
    }

    async fn revoke_lease(
        &self,
        engine: Engine,
        lease_id: &str,
        revoker: &Revoker,
        updated: Option<SealedLogin>,
    ) -> Result<RevokedLease, ClassBError> {
        let mut client = self.client().await?;
        revoke_on(&mut client, engine, lease_id, revoker, updated).await
    }

    async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError> {
        let seconds = order.duration().num_milliseconds() as f64 / 1000.0;
        self.client()
            .await?
            .execute(
                "UPDATE encrypted_credentials \
                 SET cooldown_until = GREATEST( \
                     cooldown_until, clock_timestamp() + make_interval(secs => $3)) \
                 WHERE engine = $1 AND account_id = $2",
                &[&order.engine().as_str(), &order.account_id(), &seconds],
            )
            .await
            .map_err(pg_error)?;
        Ok(())
    }

    async fn logins_on_other_keys(
        &self,
        active_key_id: &str,
    ) -> Result<Vec<StoredLogin>, ClassBError> {
        let rows = self
            .client()
            .await?
            .query(
                &format!(
                    "SELECT engine, account_id, {SEAL_COLUMNS} FROM encrypted_credentials \
                     WHERE master_key_id <> $1 ORDER BY engine, account_id"
                ),
                &[&active_key_id],
            )
            .await
            .map_err(pg_error)?;
        rows.iter()
            .map(|row| {
                let engine: &str = row.get("engine");
                Ok(StoredLogin {
                    engine: Engine::from_str(engine).map_err(|_| corrupt("engine"))?,
                    account_id: row.get("account_id"),
                    sealed: sealed_from_row(row),
                })
            })
            .collect()
    }

    async fn replace_key_wrap(
        &self,
        old: &StoredLogin,
        new: &SealedLogin,
    ) -> Result<bool, ClassBError> {
        let changed = self
            .client()
            .await?
            .execute(
                "UPDATE encrypted_credentials \
                 SET master_key_id = $3, wrap_nonce = $4, wrapped_key = $5 \
                 WHERE engine = $1 AND account_id = $2 AND wrapped_key = $6 AND payload_nonce = $7",
                &[
                    &old.engine.as_str(),
                    &old.account_id,
                    &new.key_id,
                    &new.wrap_nonce,
                    &new.wrapped_key,
                    &old.sealed.wrapped_key,
                    &old.sealed.payload_nonce,
                ],
            )
            .await
            .map_err(pg_error)?;
        Ok(changed == 1)
    }

    async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError> {
        let attribution = &session.attribution;
        self.client()
            .await?
            .execute(
                "INSERT INTO runner_sessions \
                     (session_id, lease_id, engine, account_id, model, app_name, project_id, \
                      issue_id, agent_id, client_session_id, state) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'running')",
                &[
                    &session.session_id,
                    &session.lease_id,
                    &session.engine.as_str(),
                    &session.account_id,
                    &session.model,
                    &attribution.app_name,
                    &attribution.project,
                    &attribution.issue,
                    &attribution.agent,
                    &attribution.session,
                ],
            )
            .await
            .map_err(pg_error)?;
        Ok(())
    }

    async fn finish_session(
        &self,
        session_id: &str,
        end: SessionEnd,
        usage: SessionUsage,
    ) -> Result<(), ClassBError> {
        self.client()
            .await?
            .execute(
                "UPDATE runner_sessions \
                 SET state = $2, error_code = $3, input_tokens = $4, output_tokens = $5, \
                     reasoning_tokens = $6, cache_read_tokens = $7, cache_write_tokens = $8, \
                     ended_at = clock_timestamp() \
                 WHERE session_id = $1 AND state = 'running'",
                &[
                    &session_id,
                    &end.state(),
                    &end.error_code(),
                    &count(usage.input_tokens),
                    &count(usage.output_tokens),
                    &count(usage.reasoning_tokens),
                    &count(usage.cache_read_tokens),
                    &count(usage.cache_write_tokens),
                ],
            )
            .await
            .map_err(pg_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_not_available_maps_to_no_login_available() {
        assert_eq!(SqlState::LOCK_NOT_AVAILABLE.code(), "55P03");
        let err = db_error(
            &SqlState::LOCK_NOT_AVAILABLE,
            "canceling statement due to lock timeout",
        );
        assert!(matches!(err, ClassBError::NoLoginAvailable));
    }
}
