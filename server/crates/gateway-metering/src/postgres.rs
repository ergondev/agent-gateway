use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::{Object, Pool, PoolError};
use gateway_store::StoreError;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout, Instant};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::{Json, ToSql};
use tokio_postgres::Row;

use crate::day::IctDay;
use crate::efficiency::{
    EfficiencyOutcomeFilter, EfficiencyOutcomeRecord, EfficiencyOutcomeStore, NewEfficiencyOutcome,
    VerificationOutcome,
};
use crate::ledger::{DailyUsage, LedgerStore, NewTurn, Receipt};
use crate::lock;
use crate::policy::{Caps, Charge};
use crate::report::{
    Dimension, LedgerCursor, LedgerRow, TimeBucket, UsageFilter, UsageQuery, UsageRollup,
};
use crate::runaway::{
    Circuit, Event, Figures, RunawayLimits, RunawayStore, Scope, ScopeFilter, ScopeState,
    StoredScope,
};
use crate::usage::Usage;

/// The tables of this crate. They do not depend on the other migrations.
pub const METERING_SCHEMA_SQL: &str = include_str!("../../../migrations/0004_metering_runaway.sql");

/// Verification and quality outcomes table for weighted efficiency scoring.
pub const EFFICIENCY_SCHEMA_SQL: &str =
    include_str!("../../../migrations/0009_efficiency_outcomes.sql");

/// An arbitrary number that names the advisory lock of the migration.
const MIGRATION_LOCK: i64 = 0x6167_775f_6d65_7465;

/// How long migration DDL waits for a table lock before failing so it does not stall writes indefinitely.
const MIGRATION_LOCK_TIMEOUT: &str = "5s";

/// Tables created by [`METERING_SCHEMA_SQL`] and [`EFFICIENCY_SCHEMA_SQL`].
const EXPECTED_TABLES: &[&str] = &[
    "usage_ledger_v2",
    "app_daily_usage_ict",
    "runaway_circuit_states",
    "efficiency_outcomes",
];

/// Indexes created by [`METERING_SCHEMA_SQL`] and [`EFFICIENCY_SCHEMA_SQL`].
const EXPECTED_INDEXES: &[&str] = &[
    "idx_usage_ledger_v2_admitted",
    "idx_usage_ledger_v2_app_admitted",
    "idx_usage_ledger_v2_project_issue_admitted",
    "idx_usage_ledger_v2_session_admitted",
    "idx_usage_ledger_v2_unsettled_admitted",
    "idx_runaway_circuit_states_session",
    "idx_runaway_circuit_states_expires",
    "idx_efficiency_outcomes_recorded",
    "idx_efficiency_outcomes_app_recorded",
    "idx_efficiency_outcomes_provider_model_recorded",
    "idx_efficiency_outcomes_ledger_id_unique",
];

const SCHEMA_READY_SQL: &str = "\
    SELECT (
        SELECT COUNT(*) FROM pg_tables
        WHERE schemaname = current_schema() AND tablename = ANY($1)
    ) = $2 AND (
        SELECT COUNT(*) FROM pg_indexes
        WHERE schemaname = current_schema() AND indexname = ANY($3)
    ) = $4";

/// How often a change of a runaway state starts again because another replica was first.
const STATE_RACES: u64 = 100;

/// How many old runaway states one statement deletes. Many of them together can take longer than a statement may.
const PRUNE_ROWS: i64 = 10_000;

type Param<'a> = &'a (dyn ToSql + Sync);

/// Keeps the ledger and the runaway state in Postgres, which all replicas share.
///
/// The turns of one app use at most half of the connections of a pool, so that a busy app does not hold back the others.
/// A report over many turns can take long. Give the reports a store with a small pool of its own.
#[derive(Clone)]
pub struct PostgresMeteringStore {
    pool: Pool,
    /// How long the store waits for the answer to a statement.
    answer_timeout: Duration,
    apps: Arc<Gates>,
    /// The changes of one scope wait here for each other, so that only replicas race in Postgres.
    scopes: Arc<Gates>,
}

/// Semaphores with names. Each one exists only while somebody uses it.
#[derive(Default)]
struct Gates(Mutex<HashMap<String, Weak<Semaphore>>>);

impl Gates {
    async fn enter(&self, name: &str, places: usize) -> OwnedSemaphorePermit {
        let gate = self.gate(name, places);
        gate.acquire_owned().await.expect("nobody closes a gate")
    }

    fn gate(&self, name: &str, places: usize) -> Arc<Semaphore> {
        let mut gates = lock(&self.0);
        if let Some(gate) = gates.get(name).and_then(Weak::upgrade) {
            return gate;
        }
        if gates.len() == gates.capacity() {
            // Clients choose the names of sessions, so the unused ones must not stay.
            gates.retain(|_, gate| gate.strong_count() > 0);
        }
        let gate = Arc::new(Semaphore::new(places));
        gates.insert(name.to_string(), Arc::downgrade(&gate));
        gate
    }
}

/// A connection of the pool, with the place that it takes in the share of an app.
struct Connection {
    /// It is `None` only when the connection goes back.
    client: Option<Object>,
    place: Option<OwnedSemaphorePermit>,
    /// When Postgres got the statement that it works on.
    busy_since: Option<Instant>,
    answer_timeout: Duration,
    runtime: Handle,
}

impl Connection {
    /// Runs a statement that each connection prepares once.
    async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, StoreError> {
        self.run(async |client| {
            let statement = client.prepare_cached(sql).await?;
            client.query(&statement, params).await
        })
        .await
    }

    /// Runs a report. Its text depends on the filter, so no connection keeps it.
    async fn report(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, StoreError> {
        self.run(async |client| client.query(sql, params).await)
            .await
    }

    async fn run<T>(
        &mut self,
        statement: impl AsyncFnOnce(&mut Object) -> Result<T, tokio_postgres::Error>,
    ) -> Result<T, StoreError> {
        let client = self.client.as_mut().expect("the connection is in use");
        self.busy_since = Some(Instant::now());
        let answer = timeout(self.answer_timeout, statement(client)).await;
        let answer = answer
            .map_err(|_| StoreError::Unavailable("Postgres did not answer in time".to_string()))?;
        self.busy_since = None;
        answer.map_err(pg_error)
    }
}

impl Drop for Connection {
    /// Postgres goes on with a statement when nobody waits for it. The next user of the connection would wait behind it, so
    /// the connection and its place stay in use until the answer comes, or until its time is over.
    fn drop(&mut self) {
        let (client, place) = (self.client.take(), self.place.take());
        if let (Some(client), Some(since)) = (client, self.busy_since) {
            let time_left = self.answer_timeout.saturating_sub(since.elapsed());
            self.runtime.spawn(async move {
                // The answers come in order. An error means that the connection is closed, and the pool finds that out.
                let answer = timeout(time_left, client.batch_execute("")).await;
                if answer.is_err() {
                    // The pool cannot see that a connection is silent, so this one must not go back.
                    drop(Object::take(client));
                }
                drop(place);
            });
        }
    }
}

impl PostgresMeteringStore {
    /// Create the pool with [`gateway_store::create_pool`]. It checks the TLS policy and sets the time limits of the pool. A pool
    /// that comes from elsewhere needs a `tcp_user_timeout` or `RecyclingMethod::Verified`, so that a connection that went
    /// silent while nobody used it goes away.
    ///
    /// No turn starts while Postgres does not answer, and each one waits as long as these limits allow:
    ///
    /// - The time limits of the pool. Its wait limit also ends the wait for the other turns of the same app.
    /// - [`PostgresMeteringStore::with_answer_timeout`].
    /// - The `statement_timeout` of the connections. Make it shorter than the answer timeout. Postgres then stops a slow
    ///   statement itself. Without it, Postgres goes on with each statement that the store gave up. Such a statement keeps a
    ///   connection that the pool does not count, so a long lock can use up all connections of the server. And a turn that
    ///   never started can keep its reservation until the end of its ICT day.
    pub fn from_pool(pool: Pool) -> Self {
        Self {
            pool,
            answer_timeout: Duration::from_secs(30),
            apps: Arc::default(),
            scopes: Arc::default(),
        }
    }

    /// Changes how long the store waits for the answer to a statement. Without this, it waits 30 seconds.
    ///
    /// After that time the call fails and the store closes the connection. A report over many turns can need longer.
    ///
    /// Keep it shorter than a third of [`RunawayLimits::lease_secs`] for the store of the breaker. The background work of the
    /// breaker gives up a call after that time. The connection of the call then stays in use until the answer timeout is
    /// over, and the next call takes another one.
    pub fn with_answer_timeout(self, answer_timeout: Duration) -> Self {
        Self {
            answer_timeout,
            ..self
        }
    }

    /// Creates the tables and the indexes that do not exist. Replicas can run it at the same time.
    ///
    /// When every expected table and index exists, it skips the advisory lock and all schema DDL, so a replica can start
    /// while the others serve turns. When DDL must run, `statement_timeout` is disabled for the transaction and
    /// `lock_timeout` is bounded so a waiting replica cannot queue production writes indefinitely. Both settings are local
    /// to the transaction and reset automatically when it ends.
    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        let mut client = self.pool.get().await.map_err(pool_error)?;
        if schema_is_ready(&client).await? {
            return Ok(());
        }
        let transaction = client.transaction().await.map_err(pg_error)?;
        transaction
            .batch_execute("SET LOCAL statement_timeout = 0")
            .await
            .map_err(pg_error)?;
        // Without the lock, two replicas that create the same table make one of them fail.
        transaction
            .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .await
            .map_err(pg_error)?;
        if schema_is_ready(&transaction).await? {
            return transaction.commit().await.map_err(pg_error);
        }
        let lock_timeout = format!("SET LOCAL lock_timeout = '{MIGRATION_LOCK_TIMEOUT}'");
        transaction
            .batch_execute(&lock_timeout)
            .await
            .map_err(pg_error)?;
        transaction
            .batch_execute(METERING_SCHEMA_SQL)
            .await
            .map_err(pg_error)?;
        transaction
            .batch_execute(EFFICIENCY_SCHEMA_SQL)
            .await
            .map_err(pg_error)?;
        transaction.commit().await.map_err(pg_error)
    }

    async fn connect(&self) -> Result<Connection, StoreError> {
        Ok(Connection {
            client: Some(self.pool.get().await.map_err(pool_error)?),
            place: None,
            busy_since: None,
            answer_timeout: self.answer_timeout,
            runtime: Handle::current(),
        })
    }

    /// Takes a connection from the share of an app.
    async fn connect_for(&self, app_id: &str) -> Result<Connection, StoreError> {
        let places = (self.pool.status().max_size / 2).max(1);
        let place = self.enter(&self.apps, app_id, places).await?;
        let mut connection = self.connect().await?;
        connection.place = Some(place);
        Ok(connection)
    }

    /// Waits for a place at a gate, but not longer than for a connection of the pool.
    async fn enter(
        &self,
        gates: &Gates,
        name: &str,
        places: usize,
    ) -> Result<OwnedSemaphorePermit, StoreError> {
        let enter = gates.enter(name, places);
        let Some(limit) = self.pool.timeouts().wait else {
            return Ok(enter.await);
        };
        timeout(limit, enter).await.map_err(|_| {
            StoreError::Unavailable(format!("too many turns of \"{name}\" wait for Postgres"))
        })
    }
}

fn pool_error(error: PoolError) -> StoreError {
    StoreError::Unavailable(format!("no Postgres connection: {error}"))
}

async fn schema_is_ready(
    client: &impl deadpool_postgres::GenericClient,
) -> Result<bool, StoreError> {
    let expected_tables = EXPECTED_TABLES.len() as i64;
    let expected_indexes = EXPECTED_INDEXES.len() as i64;
    let row = client
        .query_one(
            SCHEMA_READY_SQL,
            &[
                &EXPECTED_TABLES,
                &expected_tables,
                &EXPECTED_INDEXES,
                &expected_indexes,
            ],
        )
        .await
        .map_err(pg_error)?;
    Ok(row.get(0))
}

fn pg_error(error: tokio_postgres::Error) -> StoreError {
    let cause = error.source();
    let offline = error.is_closed() || cause.is_some_and(|cause| cause.is::<std::io::Error>());
    // The statement ran into the time limit of its connection.
    let too_slow = error.code() == Some(&SqlState::QUERY_CANCELED);
    let cause = cause.map_or_else(String::new, |cause| format!(": {cause}"));
    let message = format!("Postgres {error}{cause}");
    if offline || too_slow {
        StoreError::Unavailable(message)
    } else {
        StoreError::Backend(message)
    }
}

/// Adds two amounts and stops at the largest BIGINT, because an overflow would fail each later change of the row.
macro_rules! sum {
    ($a:literal, $b:literal) => {
        concat!(
            "LEAST(",
            $a,
            "::NUMERIC + ",
            $b,
            ", 9223372036854775807)::BIGINT"
        )
    };
}

/// Mirrors [`Caps::refuse_turn`].
const RESERVE: &str = concat!(
    "WITH day AS ( \
         INSERT INTO app_daily_usage_ict AS d (app_id, ict_day, reserved_usd_micros, reserved_tokens) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (app_id, ict_day) DO UPDATE \
         SET reserved_usd_micros = ",
    sum!("d.reserved_usd_micros", "EXCLUDED.reserved_usd_micros"),
    ", reserved_tokens = ",
    sum!("d.reserved_tokens", "EXCLUDED.reserved_tokens"),
    " WHERE ($5::BIGINT IS NULL OR \
             d.settled_usd_micros::NUMERIC + d.reserved_usd_micros + GREATEST(EXCLUDED.reserved_usd_micros, 1) <= $5) \
           AND ($6::BIGINT IS NULL OR \
             d.settled_tokens::NUMERIC + d.reserved_tokens + GREATEST(EXCLUDED.reserved_tokens, 1) <= $6) \
         RETURNING app_id, ict_day, $3::BIGINT AS usd_micros, $4::BIGINT AS tokens \
     ) \
     INSERT INTO usage_ledger_v2 ( \
         app_id, ict_day, reserved_usd_micros, reserved_tokens, admitted_at, project, issue_id, \
         agent_id, session_id, provider, account_id, model, modality, track \
     ) \
     SELECT app_id, ict_day, usd_micros, tokens, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16 FROM day \
     RETURNING id"
);

/// Mirrors [`Caps::refuse_more`]. It locks the ledger row before the day, as `SETTLE` does, so they cannot deadlock.
const RAISE: &str = concat!(
    "WITH turn AS ( \
         SELECT id, app_id, ict_day, \
                GREATEST($2::BIGINT - reserved_usd_micros, 0) AS more_usd_micros, \
                GREATEST($3::BIGINT - reserved_tokens, 0) AS more_tokens \
         FROM usage_ledger_v2 WHERE id = $1 AND settled_at IS NULL \
         FOR UPDATE \
     ), day AS ( \
         UPDATE app_daily_usage_ict AS d \
         SET reserved_usd_micros = ",
    sum!("d.reserved_usd_micros", "turn.more_usd_micros"),
    ", reserved_tokens = ",
    sum!("d.reserved_tokens", "turn.more_tokens"),
    " FROM turn \
         WHERE d.app_id = turn.app_id AND d.ict_day = turn.ict_day \
           AND ($4::BIGINT IS NULL OR turn.more_usd_micros = 0 OR \
             d.settled_usd_micros::NUMERIC + d.reserved_usd_micros + turn.more_usd_micros <= $4) \
           AND ($5::BIGINT IS NULL OR turn.more_tokens = 0 OR \
             d.settled_tokens::NUMERIC + d.reserved_tokens + turn.more_tokens <= $5) \
         RETURNING turn.id, turn.more_usd_micros, turn.more_tokens \
     ) \
     UPDATE usage_ledger_v2 AS u \
     SET reserved_usd_micros = u.reserved_usd_micros + day.more_usd_micros, \
         reserved_tokens = u.reserved_tokens + day.more_tokens \
     FROM day WHERE u.id = day.id \
     RETURNING u.id"
);

static SETTLE: LazyLock<String> = LazyLock::new(|| {
    let usage: String = Usage::COLUMNS
        .iter()
        .zip(11..)
        .map(|(column, number)| format!(", {column} = ${number}"))
        .collect();
    let zero_usage: String = Usage::COLUMNS
        .iter()
        .map(|column| format!(" AND {column} = 0"))
        .collect();
    format!(
        "WITH prior AS ( \
             SELECT id, app_id, ict_day, settled_at, reserved_usd_micros, reserved_tokens, \
                    COALESCE(cost_usd_micros, 0) AS old_usd_micros, charged_tokens AS old_tokens \
             FROM usage_ledger_v2 \
             WHERE id = $1 \
               AND ( \
                   settled_at IS NULL \
                   OR (estimated = TRUE AND status_code IS NULL{zero_usage} AND ($9::BOOLEAN = FALSE OR $10::INTEGER IS NOT NULL)) \
               ) \
             FOR UPDATE \
         ), turn AS ( \
             UPDATE usage_ledger_v2 AS u \
             SET settled_at = $2, provider = $3, account_id = $4, model = $5, cost_usd_micros = $6, \
                 charged_tokens = $7, unpriced = $8, estimated = $9, status_code = $10{usage} \
             FROM prior \
             WHERE u.id = prior.id \
             RETURNING prior.app_id, prior.ict_day, \
                       CASE WHEN prior.settled_at IS NULL THEN prior.reserved_usd_micros ELSE 0 END AS release_usd, \
                       CASE WHEN prior.settled_at IS NULL THEN prior.reserved_tokens ELSE 0 END AS release_tokens, \
                       CASE WHEN prior.settled_at IS NULL THEN 0 ELSE prior.old_usd_micros END AS old_usd, \
                       CASE WHEN prior.settled_at IS NULL THEN 0 ELSE prior.old_tokens END AS old_tokens, \
                       COALESCE(u.cost_usd_micros, 0) AS new_usd, u.charged_tokens AS new_tokens \
         ) \
         UPDATE app_daily_usage_ict AS d \
         SET reserved_usd_micros = GREATEST(d.reserved_usd_micros - turn.release_usd, 0), \
             reserved_tokens = GREATEST(d.reserved_tokens - turn.release_tokens, 0), \
             settled_usd_micros = LEAST(GREATEST(d.settled_usd_micros::NUMERIC - turn.old_usd + turn.new_usd, 0), 9223372036854775807)::BIGINT, \
             settled_tokens = LEAST(GREATEST(d.settled_tokens::NUMERIC - turn.old_tokens + turn.new_tokens, 0), 9223372036854775807)::BIGINT \
         FROM turn WHERE d.app_id = turn.app_id AND d.ict_day = turn.ict_day \
         RETURNING d.app_id"
    )
});

/// The conditions of a report and their values.
#[derive(Default)]
struct Conditions<'a> {
    sql: Vec<String>,
    params: Vec<Param<'a>>,
}

impl<'a> Conditions<'a> {
    fn of(filter: &'a UsageFilter) -> Self {
        let mut conditions = Self::default();
        if let Some(since) = &filter.since {
            conditions.push("admitted_at >=", since);
        }
        if let Some(until) = &filter.until {
            conditions.push("admitted_at <", until);
        }
        for (field, value) in &filter.matches {
            conditions.push(&format!("{} =", field.as_str()), value);
        }
        conditions
    }

    /// Mirrors [`Scope::covers`].
    fn covered_by(scope: &'a Scope) -> Self {
        let mut conditions = Self::default();
        conditions.push("app_id =", &scope.app_id);
        if let Some(session_id) = &scope.session_id {
            conditions.push("session_id =", session_id);
        }
        if let Some(agent_id) = &scope.agent_id {
            conditions.push("agent_id =", agent_id);
        }
        conditions
    }

    fn push(&mut self, condition: &str, value: Param<'a>) {
        self.params.push(value);
        self.sql.push(format!("{condition} ${}", self.params.len()));
    }

    fn to_sql(&self) -> String {
        if self.sql.is_empty() {
            return "TRUE".to_string();
        }
        self.sql.join(" AND ")
    }
}

fn read_usage(row: &Row) -> Usage {
    Usage::from_array(Usage::COLUMNS.map(|column| row.get::<_, i64>(column).max(0) as u64))
}

fn read_ledger_row(row: &Row) -> LedgerRow {
    LedgerRow {
        id: row.get("id"),
        admitted_at: row.get("admitted_at"),
        ict_day: IctDay::from_date(row.get("ict_day")),
        settled_at: row.get("settled_at"),
        app_id: row.get("app_id"),
        project: row.get("project"),
        issue_id: row.get("issue_id"),
        agent_id: row.get("agent_id"),
        session_id: row.get("session_id"),
        provider: row.get("provider"),
        account_id: row.get("account_id"),
        model: row.get("model"),
        modality: row.get("modality"),
        track: row.get("track"),
        usage: read_usage(row),
        cost_usd_micros: row.get("cost_usd_micros"),
        charged_tokens: row.get("charged_tokens"),
        unpriced: row.get("unpriced"),
        estimated: row.get("estimated"),
        reserved_usd_micros: row.get("reserved_usd_micros"),
        reserved_tokens: row.get("reserved_tokens"),
        status_code: row.get("status_code"),
    }
}

#[async_trait]
impl LedgerStore for PostgresMeteringStore {
    async fn reserve(&self, turn: &NewTurn, caps: &Caps) -> Result<Option<i64>, StoreError> {
        // The statement checks the use of the day only when the day has a row.
        if caps.refuse_turn(Charge::default(), turn.reserved).is_some() {
            return Ok(None);
        }
        let to = &turn.attribution;
        let params: [Param; 16] = [
            &to.app_id,
            &IctDay::of(turn.admitted_at).date(),
            &turn.reserved.usd_micros,
            &turn.reserved.tokens,
            &caps.usd_micros,
            &caps.tokens,
            &turn.admitted_at,
            &to.project,
            &to.issue_id,
            &to.agent_id,
            &to.session_id,
            &to.provider.as_str(),
            &to.account_id,
            &to.model,
            &to.modality.as_str(),
            &to.track_name(),
        ];
        let mut connection = self.connect_for(&to.app_id).await?;
        let rows = connection.query(RESERVE, &params).await?;
        Ok(rows.first().map(|row| row.get("id")))
    }

    async fn raise(
        &self,
        app_id: &str,
        id: i64,
        to: Charge,
        caps: &Caps,
    ) -> Result<bool, StoreError> {
        let params: [Param; 5] = [
            &id,
            &to.usd_micros,
            &to.tokens,
            &caps.usd_micros,
            &caps.tokens,
        ];
        let mut connection = self.connect_for(app_id).await?;
        let rows = connection.query(RAISE, &params).await?;
        Ok(!rows.is_empty())
    }

    async fn settle(&self, app_id: &str, id: i64, receipt: &Receipt) -> Result<bool, StoreError> {
        let usage = receipt
            .usage
            .to_array()
            .map(|amount| i64::try_from(amount).unwrap_or(i64::MAX));
        let head: [Param; 10] = [
            &id,
            &receipt.settled_at,
            &receipt.provider.as_str(),
            &receipt.account_id,
            &receipt.model,
            &receipt.cost_usd_micros,
            &receipt.charged_tokens,
            &receipt.unpriced,
            &receipt.estimated,
            &receipt.status_code.map(i32::from),
        ];
        let params: Vec<Param> = head
            .into_iter()
            .chain(usage.iter().map(|amount| amount as Param))
            .collect();
        let mut connection = self.connect_for(app_id).await?;
        let rows = connection.query(&SETTLE, &params).await?;
        Ok(!rows.is_empty())
    }

    async fn daily_usage(&self, app_id: &str, day: IctDay) -> Result<DailyUsage, StoreError> {
        let mut connection = self.connect_for(app_id).await?;
        let rows = connection
            .query(
                "SELECT settled_usd_micros, settled_tokens, reserved_usd_micros, reserved_tokens \
                 FROM app_daily_usage_ict WHERE app_id = $1 AND ict_day = $2",
                &[&app_id, &day.date()],
            )
            .await?;
        Ok(rows.first().map_or_else(DailyUsage::default, |row| {
            let charge = |usd_micros, tokens| Charge {
                usd_micros: row.get(usd_micros),
                tokens: row.get(tokens),
            };
            DailyUsage {
                settled: charge("settled_usd_micros", "settled_tokens"),
                reserved: charge("reserved_usd_micros", "reserved_tokens"),
            }
        }))
    }

    async fn rollup(&self, query: &UsageQuery) -> Result<Vec<UsageRollup>, StoreError> {
        let conditions = Conditions::of(&query.filter);
        let bucket = match query.bucket {
            None => "NULL::TIMESTAMPTZ",
            Some(TimeBucket::Hour) => "date_trunc('hour', admitted_at, 'UTC')",
            Some(TimeBucket::Day) => "ict_day::TIMESTAMP AT TIME ZONE 'UTC' - INTERVAL '7 hours'",
        };
        let fields: String = query
            .group_by
            .iter()
            .map(|field| format!(", {}", field.as_str()))
            .collect();
        let sums: String = Usage::COLUMNS
            .iter()
            .chain(&["cost_usd_micros", "charged_tokens"])
            .map(|column| {
                format!(
                    ", LEAST(COALESCE(SUM({column}), 0), 9223372036854775807)::BIGINT AS {column}"
                )
            })
            .collect();
        let sql = format!(
            "SELECT {bucket} AS bucket_start{fields}, \
                    COUNT(*) AS turns, \
                    COUNT(*) FILTER (WHERE settled_at IS NULL) AS open_turns, \
                    COUNT(*) FILTER (WHERE unpriced) AS unpriced_turns, \
                    COUNT(*) FILTER (WHERE estimated) AS estimated_turns{sums} \
             FROM usage_ledger_v2 WHERE {} \
             GROUP BY bucket_start{fields}",
            conditions.to_sql()
        );
        let mut connection = self.connect().await?;
        let rows = connection.report(&sql, &conditions.params).await?;
        let mut rollups: Vec<_> = rows
            .iter()
            .map(|row| UsageRollup {
                bucket_start: row.get("bucket_start"),
                group: query
                    .group_by
                    .iter()
                    .map(|field: &Dimension| (*field, row.get(field.as_str())))
                    .collect(),
                turns: row.get("turns"),
                open_turns: row.get("open_turns"),
                unpriced_turns: row.get("unpriced_turns"),
                estimated_turns: row.get("estimated_turns"),
                usage: read_usage(row),
                cost_usd_micros: row.get("cost_usd_micros"),
                charged_tokens: row.get("charged_tokens"),
            })
            .collect();
        // The order of text in Postgres depends on the collation of the database.
        rollups.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        Ok(rollups)
    }

    async fn rows(
        &self,
        filter: &UsageFilter,
        after: Option<LedgerCursor>,
        limit: u32,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        let mut conditions = Conditions::of(filter);
        if let Some(after) = &after {
            conditions.push("(admitted_at, id) < (", &after.admitted_at);
            conditions.params.push(&after.id);
            let last = conditions.sql.last_mut().expect("a condition was added");
            last.push_str(&format!(", ${})", conditions.params.len()));
        }
        let sql = format!(
            "SELECT * FROM usage_ledger_v2 WHERE {} \
             ORDER BY admitted_at DESC, id DESC LIMIT {limit}",
            conditions.to_sql()
        );
        let mut connection = self.connect().await?;
        let rows = connection.report(&sql, &conditions.params).await?;
        Ok(rows.iter().map(read_ledger_row).collect())
    }

    async fn reap_abandoned(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        Ok(self.reap_abandoned_rows(older_than, now).await?.len() as u64)
    }

    async fn reap_abandoned_rows(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<Vec<LedgerRow>, StoreError> {
        const REAP_ABANDONED: &str = "WITH reaped AS ( \
                UPDATE usage_ledger_v2 \
                SET settled_at = $2, \
                    estimated = TRUE, \
                    cost_usd_micros = reserved_usd_micros, \
                    charged_tokens = reserved_tokens \
                WHERE settled_at IS NULL \
                  AND admitted_at < $1 \
                RETURNING * \
            ), \
            totals AS ( \
                SELECT app_id, \
                       ict_day, \
                       COALESCE(SUM(reserved_usd_micros), 0)::BIGINT AS charge_usd, \
                       COALESCE(SUM(reserved_tokens), 0)::BIGINT AS charge_tokens \
                FROM reaped \
                GROUP BY app_id, ict_day \
            ), \
            updated_days AS ( \
                UPDATE app_daily_usage_ict d \
                SET reserved_usd_micros = GREATEST(0, d.reserved_usd_micros - t.charge_usd), \
                    reserved_tokens = GREATEST(0, d.reserved_tokens - t.charge_tokens), \
                    settled_usd_micros = LEAST(d.settled_usd_micros::NUMERIC + t.charge_usd, 9223372036854775807)::BIGINT, \
                    settled_tokens = LEAST(d.settled_tokens::NUMERIC + t.charge_tokens, 9223372036854775807)::BIGINT \
                FROM totals t \
                WHERE d.app_id = t.app_id \
                  AND d.ict_day = t.ict_day \
            ) \
            SELECT * FROM reaped";
        let mut connection = self.connect().await?;
        let rows = connection
            .query(REAP_ABANDONED, &[&older_than, &now])
            .await?;
        Ok(rows.iter().map(read_ledger_row).collect())
    }
}

/// Adds the row of a scope. A row that another replica made first stays as it is.
const INSERT_STATE: &str = "INSERT INTO runaway_circuit_states \
         (scope_key, state, open_until, exempt_until, expires_at, updated_at, app_id, session_id, agent_id) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
     ON CONFLICT (scope_key) DO NOTHING \
     RETURNING version";

/// Each write gets a new number from the sequence, and no number comes back. So a change that began before a reset cannot
/// replace the row of a turn that started after it. The row never expires earlier than a write before this one said, because
/// a withdrawal needs it for one lease.
const UPDATE_STATE: &str = "UPDATE runaway_circuit_states \
     SET state = $2, open_until = $3, exempt_until = $4, expires_at = GREATEST(expires_at, $5), updated_at = $6, \
         version = DEFAULT \
     WHERE scope_key = $1 AND version = $7 \
     RETURNING version";

/// Adds up the scopes of each session. It mirrors [`Figures::of_session`] and reads the JSON form of [`ScopeState`].
const SESSION_FIGURES: &str = "SELECT app_id, session_id, \
         LEAST(SUM(used.turns), 9223372036854775807)::BIGINT AS turns, \
         LEAST(SUM(used.tokens), 9223372036854775807)::BIGINT AS tokens, \
         LEAST(SUM(used.usd_micros), 9223372036854775807)::BIGINT AS usd_micros, \
         SUM(running.turns)::BIGINT AS active_turns \
     FROM UNNEST($1::TEXT[], $2::TEXT[]) AS wanted (app_id, session_id) \
     JOIN runaway_circuit_states AS s USING (app_id, session_id) \
     CROSS JOIN LATERAL ( \
         SELECT COALESCE(SUM((slice ->> 'turns')::NUMERIC), 0) AS turns, \
                COALESCE(SUM((slice ->> 'tokens')::NUMERIC), 0) AS tokens, \
                COALESCE(SUM((slice ->> 'usd_micros')::NUMERIC), 0) AS usd_micros \
         FROM JSONB_PATH_QUERY(s.state, '$.window[*]') AS slice \
         WHERE (slice ->> 'start')::TIMESTAMPTZ > $3 AND (s.open_until IS NULL OR s.open_until > $5) \
     ) AS used \
     CROSS JOIN LATERAL ( \
         SELECT COUNT(*) AS turns FROM JSONB_PATH_QUERY(s.state, '$.running.*') AS turn \
         WHERE (turn ->> 'seen_at')::TIMESTAMPTZ > $4 \
     ) AS running \
     GROUP BY app_id, session_id";

fn read_state(row: &Row) -> Result<ScopeState, StoreError> {
    row.try_get("state")
        .map(|Json(state)| state)
        .map_err(|error| StoreError::Backend(format!("cannot read a runaway state: {error}")))
}

fn read_scope(row: &Row) -> Result<StoredScope, StoreError> {
    Ok(StoredScope {
        scope: Scope {
            app_id: row.get("app_id"),
            session_id: row.get("session_id"),
            agent_id: row.get("agent_id"),
        },
        state: read_state(row)?,
        updated_at: row.get("updated_at"),
    })
}

/// Reads many scopes. A state from a newer version must not hide the others.
fn read_good_scopes(rows: &[Row]) -> Vec<StoredScope> {
    let log = |error: &StoreError| tracing::error!(%error, "skipped a scope");
    rows.iter()
        .filter_map(|row| read_scope(row).inspect_err(log).ok())
        .collect()
}

#[async_trait]
impl RunawayStore for PostgresMeteringStore {
    async fn apply(
        &self,
        scope: &Scope,
        event: &Event,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Option<Circuit>, StoreError> {
        let key = scope.key();
        let app_id = &scope.app_id;
        // A queue of turns must not hold back an administrator, or the sign of life of the turns that run.
        let is_urgent = matches!(event, Event::Open(_) | Event::Alive { .. });
        let _place = if is_urgent {
            None
        } else {
            Some(self.enter(&self.scopes, &key, 1).await?)
        };
        for race in 0..STATE_RACES {
            // The change gives its connection back while it waits for the next attempt.
            if race > 0 {
                sleep(Duration::from_millis(race.min(20))).await;
            }
            let mut connection = if is_urgent {
                self.connect().await?
            } else {
                self.connect_for(app_id).await?
            };
            let read = "SELECT state, version FROM runaway_circuit_states WHERE scope_key = $1";
            let rows = connection.query(read, &[&key]).await?;
            let old = rows.first().map(read_state).transpose()?;
            let old = old.unwrap_or_default();
            let mut state = old.clone();
            let circuit = state.apply(event, limits, now);
            // A new version stops the start that got lost, so the row must also stay until that start can no longer come.
            let is_withdrawal = matches!(event, Event::Withdraw { .. });
            if state == old && !is_withdrawal {
                return Ok(circuit);
            }
            let mut expires_at = state.expires_at(limits, now);
            if is_withdrawal {
                expires_at = expires_at.max(now + limits.lease());
            }
            let (stored, open_until) = (Json(&state), state.open_until());
            let exempt_until = state.exempt_until();
            let mut params: Vec<Param> =
                vec![&key, &stored, &open_until, &exempt_until, &expires_at, &now];
            let version: Option<i64> = rows.first().map(|row| row.get("version"));
            let written = if let Some(version) = &version {
                params.push(version);
                connection.query(UPDATE_STATE, &params).await?
            } else {
                params.extend([app_id as Param, &scope.session_id, &scope.agent_id]);
                connection.query(INSERT_STATE, &params).await?
            };
            if !written.is_empty() {
                return Ok(circuit);
            }
        }
        Err(StoreError::Unavailable(format!(
            "the runaway state of \"{key}\" changes too fast"
        )))
    }

    async fn covering(
        &self,
        scope: &Scope,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        let mut connection = self.connect_for(&scope.app_id).await?;
        let rows = connection
            .query(
                "SELECT * FROM runaway_circuit_states \
                 WHERE scope_key = ANY($1) AND (open_until > $2 OR exempt_until > $2)",
                &[&scope.covering_keys(), &now],
            )
            .await?;
        rows.iter().map(read_scope).collect()
    }

    async fn session_figures(
        &self,
        sessions: &[Scope],
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<(Scope, Figures)>, StoreError> {
        let app_ids: Vec<_> = sessions.iter().map(|session| &session.app_id).collect();
        let session_ids: Vec<_> = sessions.iter().map(|session| &session.session_id).collect();
        let window_start = now - limits.window();
        let lease_start = now - limits.lease();
        let params: [Param; 5] = [&app_ids, &session_ids, &window_start, &lease_start, &now];
        let mut connection = self.connect().await?;
        let rows = connection.query(SESSION_FIGURES, &params).await?;
        let read = |row: &Row| {
            let session = Scope {
                app_id: row.get("app_id"),
                session_id: row.get("session_id"),
                agent_id: None,
            };
            let sum = |column| row.get::<_, i64>(column).max(0) as u64;
            let figures = Figures {
                turns: sum("turns"),
                tokens: sum("tokens"),
                usd_micros: sum("usd_micros"),
                active_turns: sum("active_turns"),
                ..Figures::default()
            };
            (session, figures)
        };
        Ok(rows.iter().map(read).collect())
    }

    async fn stopped(
        &self,
        keys: &[String],
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        let mut connection = self.connect().await?;
        let rows = connection
            .query(
                "SELECT * FROM runaway_circuit_states WHERE scope_key = ANY($1) AND open_until > $2",
                &[&keys, &now],
            )
            .await?;
        Ok(read_good_scopes(&rows))
    }

    async fn reset(
        &self,
        scope: &Scope,
        exempt_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let covered = Conditions::covered_by(scope);
        let delete = format!(
            "DELETE FROM runaway_circuit_states WHERE {}",
            covered.to_sql()
        );
        let mut connection = self.connect().await?;
        let reset = connection.run(async |client| {
            let transaction = client.transaction().await?;
            let deleted = transaction.execute(&delete, &covered.params).await?;
            if let Some(until) = &exempt_until {
                let state = ScopeState::exempt(*until);
                let none = None::<DateTime<Utc>>;
                // A turn can have made the row again after the delete. An exemption does not need its figures.
                let sql = INSERT_STATE.replace(
                    "DO NOTHING",
                    "DO UPDATE SET state = EXCLUDED.state, open_until = NULL, version = DEFAULT, \
                     exempt_until = EXCLUDED.exempt_until, expires_at = EXCLUDED.expires_at, \
                     updated_at = EXCLUDED.updated_at",
                );
                let params: [Param; 9] = [
                    &scope.key(),
                    &Json(&state),
                    &none,
                    until,
                    until,
                    &now,
                    &scope.app_id,
                    &scope.session_id,
                    &scope.agent_id,
                ];
                transaction.query(&sql, &params).await?;
            }
            transaction.commit().await?;
            Ok(deleted)
        });
        Ok(reset.await? > 0)
    }

    async fn scopes(
        &self,
        filter: &ScopeFilter,
        after: Option<&str>,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredScope>, StoreError> {
        let limit = limit as usize;
        let mut page = Vec::new();
        let mut after = after.map(str::to_string);
        let mut connection = self.connect().await?;
        // A short page is the end of the list, so the scopes that this version cannot read must not make it short.
        while page.len() < limit {
            let missing = limit - page.len();
            let rows = connection
                .query(
                    "SELECT * FROM runaway_circuit_states \
                     WHERE ($1::TEXT IS NULL OR app_id = $1) AND ($2::TEXT IS NULL OR scope_key > $2) \
                       AND (NOT $3 OR open_until > $4) \
                     ORDER BY scope_key LIMIT $5",
                    &[
                        &filter.app_id,
                        &after,
                        &filter.stopped,
                        &now,
                        &(missing as i64),
                    ],
                )
                .await?;
            page.extend(read_good_scopes(&rows));
            if rows.len() < missing {
                break;
            }
            after = rows.last().map(|row| row.get("scope_key"));
        }
        Ok(page)
    }

    async fn prune(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        // It skips a row that somebody changes at this moment.
        let delete = "WITH old AS ( \
                 SELECT scope_key FROM runaway_circuit_states WHERE expires_at <= $1 \
                 LIMIT $2 FOR UPDATE SKIP LOCKED \
             ), deleted AS ( \
                 DELETE FROM runaway_circuit_states AS s USING old WHERE s.scope_key = old.scope_key \
             ) \
             SELECT COUNT(*) AS found FROM old";
        let mut connection = self.connect().await?;
        loop {
            let rows = connection.query(delete, &[&now, &PRUNE_ROWS]).await?;
            let found: i64 = rows.first().map_or(0, |row| row.get("found"));
            if found < PRUNE_ROWS {
                return Ok(());
            }
        }
    }
}

#[async_trait]
impl EfficiencyOutcomeStore for PostgresMeteringStore {
    async fn record_outcome(
        &self,
        outcome: &NewEfficiencyOutcome,
    ) -> Result<EfficiencyOutcomeRecord, StoreError> {
        let normalized = outcome
            .validate_and_normalize()
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
        let mut connection = self.connect().await?;
        let outcome_str = normalized.outcome.as_str();
        let rows = if normalized.ledger_id.is_some() {
            // Atomically verify the referenced usage_ledger_v2 row exists and belongs to app_id,
            // and upsert by ledger_id so retries never inflate outcome counts.
            connection
                .query(
                    "WITH verified AS (
                         SELECT id FROM usage_ledger_v2
                         WHERE id = $1 AND app_id = $2
                     )
                     INSERT INTO efficiency_outcomes (
                         ledger_id, app_id, project, issue_id, session_id,
                         provider, model, task_type, outcome, verification_score,
                         rework_count, recorded_at
                     )
                     SELECT verified.id, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
                     FROM verified
                     ON CONFLICT (ledger_id) WHERE ledger_id IS NOT NULL DO UPDATE SET
                         project = EXCLUDED.project,
                         issue_id = EXCLUDED.issue_id,
                         session_id = EXCLUDED.session_id,
                         provider = EXCLUDED.provider,
                         model = EXCLUDED.model,
                         task_type = EXCLUDED.task_type,
                         outcome = EXCLUDED.outcome,
                         verification_score = EXCLUDED.verification_score,
                         rework_count = EXCLUDED.rework_count,
                         recorded_at = EXCLUDED.recorded_at
                     WHERE efficiency_outcomes.app_id = EXCLUDED.app_id
                     RETURNING id, ledger_id, app_id, project, issue_id, session_id,
                               provider, model, task_type, outcome, verification_score,
                               rework_count, recorded_at",
                    &[
                        &normalized.ledger_id,
                        &normalized.app_id,
                        &normalized.project,
                        &normalized.issue_id,
                        &normalized.session_id,
                        &normalized.provider,
                        &normalized.model,
                        &normalized.task_type,
                        &outcome_str,
                        &normalized.verification_score,
                        &normalized.rework_count,
                        &normalized.recorded_at,
                    ],
                )
                .await?
        } else {
            connection
                .query(
                    "INSERT INTO efficiency_outcomes (
                         ledger_id, app_id, project, issue_id, session_id,
                         provider, model, task_type, outcome, verification_score,
                         rework_count, recorded_at
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                     RETURNING id, ledger_id, app_id, project, issue_id, session_id,
                               provider, model, task_type, outcome, verification_score,
                               rework_count, recorded_at",
                    &[
                        &normalized.ledger_id,
                        &normalized.app_id,
                        &normalized.project,
                        &normalized.issue_id,
                        &normalized.session_id,
                        &normalized.provider,
                        &normalized.model,
                        &normalized.task_type,
                        &outcome_str,
                        &normalized.verification_score,
                        &normalized.rework_count,
                        &normalized.recorded_at,
                    ],
                )
                .await?
        };
        let Some(row) = rows.first() else {
            if normalized.ledger_id.is_some() {
                return Err(StoreError::InvalidInput(
                    crate::efficiency::INVALID_LEDGER_ID_MESSAGE.into(),
                ));
            }
            return Err(StoreError::Backend(
                "INSERT efficiency_outcomes returned no row".into(),
            ));
        };
        read_efficiency_outcome_row(row)
    }

    async fn list_outcomes(
        &self,
        filter: &EfficiencyOutcomeFilter,
        limit: u32,
    ) -> Result<Vec<EfficiencyOutcomeRecord>, StoreError> {
        let mut connection = self.connect().await?;
        let limit_i64 = i64::from(limit);
        let rows = connection
            .query(
                "SELECT id, ledger_id, app_id, project, issue_id, session_id,
                        provider, model, task_type, outcome, verification_score,
                        rework_count, recorded_at
                 FROM efficiency_outcomes
                 WHERE ($1::TIMESTAMPTZ IS NULL OR recorded_at >= $1)
                   AND ($2::TIMESTAMPTZ IS NULL OR recorded_at < $2)
                   AND ($3::TEXT IS NULL OR app_id = $3)
                   AND ($4::TEXT IS NULL OR provider = $4)
                   AND ($5::TEXT IS NULL OR model = $5)
                   AND ($6::TEXT IS NULL OR project = $6)
                   AND ($7::TEXT IS NULL OR task_type = $7)
                 ORDER BY recorded_at DESC, id DESC
                 LIMIT $8",
                &[
                    &filter.since,
                    &filter.until,
                    &filter.app_id,
                    &filter.provider,
                    &filter.model,
                    &filter.project,
                    &filter.task_type,
                    &limit_i64,
                ],
            )
            .await?;
        rows.iter().map(read_efficiency_outcome_row).collect()
    }
}

fn read_efficiency_outcome_row(row: &Row) -> Result<EfficiencyOutcomeRecord, StoreError> {
    let raw_outcome: String = row.get("outcome");
    let outcome = VerificationOutcome::parse(&raw_outcome).ok_or_else(|| {
        StoreError::Backend(format!("unknown efficiency outcome \"{raw_outcome}\""))
    })?;
    Ok(EfficiencyOutcomeRecord {
        id: row.get("id"),
        ledger_id: row.get("ledger_id"),
        app_id: row.get("app_id"),
        project: row.get("project"),
        issue_id: row.get("issue_id"),
        session_id: row.get("session_id"),
        provider: row.get("provider"),
        model: row.get("model"),
        task_type: row.get("task_type"),
        outcome,
        verification_score: row.get("verification_score"),
        rework_count: row.get("rework_count"),
        recorded_at: row.get("recorded_at"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_gate_exists_only_while_somebody_uses_it() {
        let gates = Gates::default();
        let first = gates.enter("s", 1).await;
        assert!(gates.gate("s", 1).try_acquire().is_err());
        assert!(gates.gate("other", 1).try_acquire().is_ok());
        for session in 0..10_000 {
            drop(gates.enter(&session.to_string(), 1).await);
        }
        assert!(lock(&gates.0).len() < 100);
        // The one in use is still the same.
        assert!(gates.gate("s", 1).try_acquire().is_err());
        drop(first);
        assert!(gates.gate("s", 1).try_acquire().is_ok());
    }

    #[test]
    fn expected_schema_lists_match_migration_sql() {
        fn names_after<'a>(sql: &'a str, prefix: &str) -> Vec<&'a str> {
            let mut found = Vec::new();
            for line in sql.lines() {
                if let Some(rest) = line.trim().strip_prefix(prefix) {
                    if let Some(name) = rest.split([' ', '(']).next() {
                        found.push(name);
                    }
                }
            }
            found
        }

        let mut sql_tables = names_after(METERING_SCHEMA_SQL, "CREATE TABLE IF NOT EXISTS ");
        sql_tables.extend(names_after(
            EFFICIENCY_SCHEMA_SQL,
            "CREATE TABLE IF NOT EXISTS ",
        ));
        let mut sql_indexes = names_after(METERING_SCHEMA_SQL, "CREATE INDEX IF NOT EXISTS ");
        sql_indexes.extend(names_after(
            EFFICIENCY_SCHEMA_SQL,
            "CREATE INDEX IF NOT EXISTS ",
        ));
        sql_indexes.extend(names_after(
            EFFICIENCY_SCHEMA_SQL,
            "CREATE UNIQUE INDEX IF NOT EXISTS ",
        ));
        assert_eq!(sql_tables, EXPECTED_TABLES);
        assert_eq!(sql_indexes, EXPECTED_INDEXES);
    }
}
