//! Transactions with time limits that the database server keeps.
//!
//! A caller can stop waiting at any time. The server does not see that, and goes on with the
//! statement. If the connection went back to the pool at once, the next caller would wait behind the
//! statement of another one. So the server ends every statement by itself, and a connection goes back
//! only when its transaction is over.

use std::sync::Arc;
use std::time::Duration;

use deadpool_postgres::{Object, Pool as ConnectionPool, PoolError, TimeoutType};
use futures_util::future::{join, join_all, try_join_all};
use gateway_store::StoreError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::Row;

/// Longest time to end the transaction of a caller that has left. It is longer than the default
/// limits, so it ends only connections that are lost, or that wait for a synchronous standby.
const CLEAN_UP: Duration = Duration::from_secs(30);

/// Time that a migration waits for the migration of another replica.
const MIGRATION_LOCK: Duration = Duration::from_secs(60);

/// Time limits that the server keeps for the statements of [`crate::PostgresPoolStore`].
///
/// Keep this order: `idle`, `lock`, `statement`, and then `store_timeout` of
/// [`crate::SchedulerConfig`] and [`crate::RefreshConfig`]. So whoever waits for a lock gets it when
/// the replica that holds it is gone, and a statement ends before its caller leaves. For the same
/// reason, keep `affinity` shorter than `affinity_timeout` of [`crate::SchedulerConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresLimits {
    /// The server ends a transaction that gets no statement for this long. The replica has lost its
    /// network, and its locks must not stay.
    pub idle: Duration,
    /// Longest wait for a row or a table that another transaction has locked.
    pub lock: Duration,
    /// Longest time of one statement.
    pub statement: Duration,
    /// The same for a statement that only helps to choose an account: the binding of a session, or a
    /// turn. A request waits for it, but it can do without the answer.
    pub affinity: Duration,
}

impl Default for PostgresLimits {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(5),
            lock: Duration::from_secs(7),
            statement: Duration::from_secs(8),
            affinity: Duration::from_millis(40),
        }
    }
}

/// What a transaction is for. It decides about the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// Reads anything. It never waits for another transaction.
    Read,
    /// Writes pools, accounts, cooldowns, and quota windows.
    Write,
    /// Helps to choose an account: sessions and turns. A request can do without it.
    Choice,
    /// Credentials and the refresh lock. They must survive a failover.
    Credentials,
    Migration,
}

impl PostgresLimits {
    fn begin(&self, purpose: Purpose) -> String {
        // 0 would mean that there is no limit.
        let ms = |limit: Duration| limit.as_millis().clamp(1, i32::MAX as u128);
        let (lock, statement) = match purpose {
            Purpose::Read | Purpose::Write | Purpose::Credentials => {
                (ms(self.lock), ms(self.statement))
            }
            Purpose::Choice => (ms(self.affinity), ms(self.affinity)),
            // A new index on a big table takes its time.
            Purpose::Migration => (ms(MIGRATION_LOCK), 0),
        };
        let durability = match purpose {
            // `on` waits for the disk, and for the synchronous standby if there is one. Without it, a
            // failover could forget that a refresh token was sent.
            Purpose::Credentials => "; SET LOCAL synchronous_commit = on",
            // A binding that a crash loses is made again, and a lost turn does no harm.
            Purpose::Choice => "; SET LOCAL synchronous_commit = off",
            Purpose::Read | Purpose::Write | Purpose::Migration => "",
        };
        format!(
            "BEGIN ISOLATION LEVEL READ COMMITTED; \
             SET LOCAL idle_in_transaction_session_timeout = {idle}; \
             SET LOCAL lock_timeout = {lock}; \
             SET LOCAL statement_timeout = {statement}{durability}",
            idle = ms(self.idle),
        )
    }
}

/// Parameters of a statement.
pub(crate) type Params<'a> = &'a [&'a (dyn ToSql + Sync)];

/// The connection pool, and the limits for its use.
#[derive(Clone)]
pub(crate) struct Connections {
    pool: ConnectionPool,
    limits: PostgresLimits,
    /// Calls that write can wait for a locked row, or for a synchronous standby. Together they use at
    /// most half of the connections. So the reads that every request needs always go on.
    writers: Arc<Semaphore>,
    /// The same for sessions and turns, in the other half. None of them holds a connection for longer
    /// than [`PostgresLimits::affinity`], so a read never waits long for them.
    choices: Arc<Semaphore>,
}

impl Connections {
    pub(crate) fn new(pool: ConnectionPool, limits: PostgresLimits) -> Self {
        let half = (pool.status().max_size / 2).max(1);
        Self {
            pool,
            limits,
            writers: Arc::new(Semaphore::new(half)),
            choices: Arc::new(Semaphore::new(half)),
        }
    }

    pub(crate) fn with_limits(self, limits: PostgresLimits) -> Self {
        Self { limits, ..self }
    }

    /// Starts a transaction in which every statement sees what is committed before it.
    pub(crate) async fn begin(&self, purpose: Purpose) -> Result<Tx, DbError> {
        let tx = self.connect(purpose).await?;
        tx.batch(&self.limits.begin(purpose)).await?;
        Ok(tx)
    }

    /// Runs statements in a transaction of their own, and returns the rows of each. None of them can
    /// use the answer of another one.
    ///
    /// It needs only two round trips. The end of the transaction does not wait for the client, so its
    /// locks are held for a very short time.
    pub(crate) async fn run<const N: usize>(
        &self,
        purpose: Purpose,
        statements: [(&str, Params<'_>); N],
    ) -> Result<[Vec<Row>; N], DbError> {
        let mut tx = self.connect(purpose).await?;
        let client = tx.client()?;
        // The futures are polled in order, and each one sends its message at the first poll.
        let begin = self.limits.begin(purpose);
        let prepare = try_join_all(statements.iter().map(|(sql, _)| client.prepare(sql)));
        let (begun, prepared) = join(client.batch_execute(&begin), prepare).await;
        begun?;
        let prepared = prepared?;
        let queries = prepared
            .iter()
            .zip(&statements)
            .map(|(statement, (_, params))| client.query(statement, params));
        let (answers, ended) = join(join_all(queries), client.batch_execute("COMMIT")).await;
        // After a failed statement, the server has rolled back.
        tx.is_over();

        let mut rows = [const { Vec::new() }; N];
        for (rows, answer) in rows.iter_mut().zip(answers) {
            *rows = answer?;
        }
        ended?;
        Ok(rows)
    }

    async fn connect(&self, purpose: Purpose) -> Result<Tx, DbError> {
        let share = match purpose {
            Purpose::Read | Purpose::Migration => None,
            Purpose::Write | Purpose::Credentials => Some((&self.writers, self.limits.statement)),
            Purpose::Choice => Some((&self.choices, self.limits.affinity)),
        };
        let permit = match share {
            None => None,
            Some((share, limit)) => {
                let permit = timeout(limit, share.clone().acquire_owned()).await;
                permit
                    .map_err(|_| PoolError::Timeout(TimeoutType::Wait))?
                    .ok()
            }
        };
        Ok(Tx {
            client: Some(self.pool.get().await?),
            permit,
        })
    }
}

/// A transaction that is open. Without [`Tx::commit`], nothing changes.
pub(crate) struct Tx {
    /// `None` when the transaction is over.
    client: Option<Object>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Tx {
    fn client(&self) -> Result<&Object, DbError> {
        self.client.as_ref().ok_or(DbError::Lost)
    }

    pub(crate) async fn batch(&self, sql: &str) -> Result<(), DbError> {
        Ok(self.client()?.batch_execute(sql).await?)
    }

    pub(crate) async fn query(&self, sql: &str, params: Params<'_>) -> Result<Vec<Row>, DbError> {
        Ok(self.client()?.query(sql, params).await?)
    }

    pub(crate) async fn commit(mut self) -> Result<(), DbError> {
        self.batch("COMMIT").await?;
        self.is_over();
        Ok(())
    }

    /// Gives the connection back to the pool.
    fn is_over(&mut self) {
        self.client = None;
    }
}

impl Drop for Tx {
    /// Ends the transaction in the background when its caller has left or got an error. The
    /// connection keeps its place in the pool until then. So the server never has more connections of
    /// this replica than the pool allows.
    fn drop(&mut self) {
        let Some(client) = self.client.take() else {
            return;
        };
        let permit = self.permit.take();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            drop(Object::take(client));
            return;
        };
        runtime.spawn(async move {
            let ended = timeout(CLEAN_UP, client.batch_execute("ROLLBACK")).await;
            if !matches!(ended, Ok(Ok(()))) {
                // This closes the connection.
                drop(Object::take(client));
            }
            drop(permit);
        });
    }
}

/// A problem with the database, before it becomes a [`StoreError`].
#[derive(Debug)]
pub(crate) enum DbError {
    NoConnection(PoolError),
    Postgres(tokio_postgres::Error),
    Lost,
}

impl From<PoolError> for DbError {
    fn from(error: PoolError) -> Self {
        match error {
            PoolError::Backend(error) => Self::Postgres(error),
            other => Self::NoConnection(other),
        }
    }
}

impl From<tokio_postgres::Error> for DbError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Postgres(error)
    }
}

impl DbError {
    pub(crate) fn is(&self, state: &SqlState) -> bool {
        matches!(self, Self::Postgres(error) if error.code() == Some(state))
    }

    /// The message holds no values of a row. PostgreSQL puts them in the detail, which is left out.
    ///
    /// [`StoreError::Unavailable`] means that the same call can work later. Every other error stays
    /// until somebody repairs its cause, for example a missing table or a wrong password.
    pub(crate) fn during(self, what: &str) -> StoreError {
        let error = match self {
            Self::NoConnection(error) => {
                return StoreError::Unavailable(format!("{what}: no database connection: {error}"))
            }
            Self::Lost => {
                return StoreError::Unavailable(format!("{what}: the transaction is over"))
            }
            Self::Postgres(error) => error,
        };
        let Some(db) = error.as_db_error() else {
            return StoreError::Unavailable(format!("{what}: {error}"));
        };
        let code = db.code().code();
        let message = format!("{what}: {} ({code})", db.message());
        if is_transient(code) {
            StoreError::Unavailable(message)
        } else {
            StoreError::Backend(message)
        }
    }
}

fn is_transient(code: &str) -> bool {
    // Lost connection, a rollback by the server, too few resources, and shutdown, failover, or a
    // time limit.
    let class = ["08", "40", "53", "57"];
    // A read-only standby, a transaction that was idle for too long, and a lock that was not free in
    // time.
    class.iter().any(|class| code.starts_with(class)) || matches!(code, "25006" | "25P03" | "55P03")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_transaction_has_limits() {
        let limits = PostgresLimits {
            affinity: Duration::ZERO,
            statement: Duration::MAX,
            ..PostgresLimits::default()
        };
        let begin = |purpose| limits.begin(purpose);
        for purpose in [Purpose::Read, Purpose::Write, Purpose::Credentials] {
            assert!(begin(purpose).contains("SET LOCAL lock_timeout = 7000;"));
            assert!(begin(purpose).contains("SET LOCAL statement_timeout = 2147483647"));
        }
        // 0 is not a short limit but none at all.
        assert!(begin(Purpose::Choice).contains("SET LOCAL statement_timeout = 1;"));
        for (purpose, setting) in [
            (Purpose::Write, None),
            (Purpose::Choice, Some("synchronous_commit = off")),
            (Purpose::Credentials, Some("synchronous_commit = on")),
        ] {
            let sql = begin(purpose);
            assert_eq!(sql.contains("synchronous_commit"), setting.is_some());
            assert!(sql.contains(setting.unwrap_or_default()), "{sql}");
        }
    }

    #[test]
    fn a_statement_ends_before_its_caller_leaves() {
        let limits = PostgresLimits::default();
        let scheduler = crate::SchedulerConfig::default();
        let refresh = crate::RefreshConfig::default();
        assert!(limits.idle < limits.lock && limits.lock < limits.statement);
        assert!(limits.statement < scheduler.store_timeout.min(refresh.store_timeout));
        assert!(limits.affinity < scheduler.affinity_timeout);
        assert!(refresh.store_timeout < refresh.store_margin);
    }

    #[test]
    fn only_a_problem_that_can_end_by_itself_is_transient() {
        for code in [
            "08006", "40001", "40P01", "53300", "57014", "57P01", "57P03", "25006", "25P03",
            "55P03",
        ] {
            assert!(is_transient(code), "{code}");
        }
        for code in [
            "23505", "23514", "28P01", "3D000", "42501", "42703", "42P01", "P0001",
        ] {
            assert!(!is_transient(code), "{code}");
        }
    }
}
