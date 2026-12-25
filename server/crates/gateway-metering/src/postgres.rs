use std::error::Error;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::{Object, Pool, PoolError};
use gateway_store::StoreError;
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};
use tokio_postgres::types::{Json, ToSql};
use tokio_postgres::Row;

use crate::day::IctDay;
use crate::ledger::{DailyUsage, LedgerStore, NewTurn, Receipt};
use crate::policy::{Caps, Charge};
use crate::report::{
    Dimension, LedgerCursor, LedgerRow, TimeBucket, UsageFilter, UsageQuery, UsageRollup,
};
use crate::runaway::{Circuit, Event, RunawayLimits, RunawayStore, Scope, ScopeState, ScopeStatus};
use crate::usage::Usage;

/// The tables of this crate. They do not depend on the other migrations.
pub const METERING_SCHEMA_SQL: &str = include_str!("../../../migrations/0004_metering_runaway.sql");

/// An arbitrary number that names the advisory lock of the migration.
const MIGRATION_LOCK: i64 = 0x6167_775f_6d65_7465;

/// How often a change of a runaway state starts again because another replica was first.
const STATE_RACES: u64 = 100;

/// How long a turn waits for the other turns of its scope in this process. While Postgres does not answer, each of them
/// can need all of its time limit.
const SCOPE_WAIT: Duration = Duration::from_secs(1);

type Param<'a> = &'a (dyn ToSql + Sync);

/// Keeps the ledger and the runaway state in Postgres, which all replicas share.
#[derive(Clone)]
pub struct PostgresMeteringStore {
    pool: Pool,
    /// The turns of one scope wait here for each other, so that only replicas race in Postgres. Scopes share the locks.
    /// Without a lock, a turn is still correct, but it can need more attempts.
    scope_locks: Arc<[Mutex<()>; 64]>,
}

impl PostgresMeteringStore {
    /// Give the pool and its connections time limits. No turn starts while Postgres does not answer, and each one waits
    /// as long as they allow.
    pub fn from_pool(pool: Pool) -> Self {
        Self {
            pool,
            scope_locks: Arc::new(std::array::from_fn(|_| Mutex::default())),
        }
    }

    fn scope_lock(&self, key: &str) -> &Mutex<()> {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        &self.scope_locks[hasher.finish() as usize % self.scope_locks.len()]
    }

    /// Creates the tables when they do not exist. Replicas can run it at the same time.
    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await.map_err(pg_error)?;
        // Without the lock, two replicas that create the same table make one of them fail.
        transaction
            .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .await
            .map_err(pg_error)?;
        transaction
            .batch_execute(METERING_SCHEMA_SQL)
            .await
            .map_err(pg_error)?;
        transaction.commit().await.map_err(pg_error)
    }

    async fn client(&self) -> Result<Object, StoreError> {
        self.pool.get().await.map_err(pool_error)
    }

    /// Runs a statement of the request path. Each connection prepares it once.
    async fn query(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, StoreError> {
        let client = self.client().await?;
        let statement = client.prepare_cached(sql).await.map_err(pg_error)?;
        client.query(&statement, params).await.map_err(pg_error)
    }

    /// Runs a report. Its text depends on the filter, so no connection keeps it.
    async fn report(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, StoreError> {
        let client = self.client().await?;
        client.query(sql, params).await.map_err(pg_error)
    }
}

fn pool_error(error: PoolError) -> StoreError {
    StoreError::Unavailable(format!("no Postgres connection: {error}"))
}

fn pg_error(error: tokio_postgres::Error) -> StoreError {
    let cause = error.source();
    let offline = error.is_closed() || cause.is_some_and(|cause| cause.is::<std::io::Error>());
    let cause = cause.map_or_else(String::new, |cause| format!(": {cause}"));
    let message = format!("Postgres {error}{cause}");
    if offline {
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

const SETTLE: &str = concat!(
    "WITH turn AS ( \
         UPDATE usage_ledger_v2 \
         SET settled_at = $2, provider = $3, account_id = $4, model = $5, cost_usd_micros = $6, \
             estimated = $7, status_code = $8, input_tokens = $11, output_tokens = $12, \
             cache_read_tokens = $13, cache_write_tokens = $14, reasoning_tokens = $15, \
             tts_characters = $16, audio_input_ms = $17, audio_output_ms = $18, \
             audio_input_tokens = $19, audio_output_tokens = $20 \
         WHERE id = $1 AND settled_at IS NULL \
         RETURNING app_id, ict_day, reserved_usd_micros, reserved_tokens \
     ) \
     UPDATE app_daily_usage_ict AS d \
     SET reserved_usd_micros = GREATEST(d.reserved_usd_micros - turn.reserved_usd_micros, 0), \
         reserved_tokens = GREATEST(d.reserved_tokens - turn.reserved_tokens, 0), \
         settled_usd_micros = ",
    sum!("d.settled_usd_micros", "$9::BIGINT"),
    ", settled_tokens = ",
    sum!("d.settled_tokens", "$10::BIGINT"),
    " FROM turn WHERE d.app_id = turn.app_id AND d.ict_day = turn.ict_day \
     RETURNING d.app_id"
);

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
        let rows = self.query(RESERVE, &params).await?;
        Ok(rows.first().map(|row| row.get("id")))
    }

    async fn raise(&self, id: i64, to: Charge, caps: &Caps) -> Result<bool, StoreError> {
        let params: [Param; 5] = [
            &id,
            &to.usd_micros,
            &to.tokens,
            &caps.usd_micros,
            &caps.tokens,
        ];
        Ok(!self.query(RAISE, &params).await?.is_empty())
    }

    async fn settle(&self, id: i64, receipt: &Receipt) -> Result<bool, StoreError> {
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
            &receipt.estimated,
            &receipt.status_code.map(i32::from),
            &receipt.charge.usd_micros,
            &receipt.charge.tokens,
        ];
        let params: Vec<Param> = head
            .into_iter()
            .chain(usage.iter().map(|amount| amount as Param))
            .collect();
        Ok(!self.query(SETTLE, &params).await?.is_empty())
    }

    async fn daily_usage(&self, app_id: &str, day: IctDay) -> Result<DailyUsage, StoreError> {
        let rows = self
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
            .chain(&["cost_usd_micros"])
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
                    COUNT(*) FILTER (WHERE settled_at IS NOT NULL AND cost_usd_micros IS NULL) AS unpriced_turns, \
                    COUNT(*) FILTER (WHERE estimated) AS estimated_turns{sums} \
             FROM usage_ledger_v2 WHERE {} \
             GROUP BY bucket_start{fields}",
            conditions.to_sql()
        );
        let rows = self.report(&sql, &conditions.params).await?;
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
        let rows = self.report(&sql, &conditions.params).await?;
        Ok(rows.iter().map(read_ledger_row).collect())
    }
}

fn read_scope(row: &Row) -> Result<Scope, StoreError> {
    let key: String = row.get("scope_key");
    Scope::from_key(&key)
        .ok_or_else(|| StoreError::Backend(format!("invalid runaway scope key \"{key}\"")))
}

fn read_state(row: &Row) -> Result<ScopeState, StoreError> {
    row.try_get("state")
        .map(|Json(state)| state)
        .map_err(|error| StoreError::Backend(format!("invalid runaway state: {error}")))
}

fn read_circuits(rows: &[Row]) -> Result<Vec<(Scope, Circuit)>, StoreError> {
    let mut circuits = Vec::new();
    for row in rows {
        if let Some(circuit) = read_state(row)?.circuit() {
            circuits.push((read_scope(row)?, circuit.clone()));
        }
    }
    Ok(circuits)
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
        let _turn = timeout(SCOPE_WAIT, self.scope_lock(&key).lock()).await;
        for race in 0..STATE_RACES {
            // No connection waits for another replica, so one busy scope cannot use all connections of the pool.
            if race > 0 {
                sleep(Duration::from_millis(race.min(20))).await;
            }
            let rows = self
                .query(
                    "SELECT state, version FROM runaway_circuit_states WHERE scope_key = $1",
                    &[&key],
                )
                .await?;
            let (old, version) = match rows.first() {
                Some(row) => (read_state(row)?, row.get("version")),
                None => (ScopeState::default(), None::<i64>),
            };
            let mut state = old.clone();
            let circuit = state.apply(event, limits, now);
            if state == old {
                return Ok(circuit);
            }
            let params: [Param; 6] = [
                &key,
                &Json(&state),
                &state.circuit().map(|circuit| circuit.open_until),
                &state.expires_at(limits, now),
                &now,
                &version,
            ];
            // No version is equal to null, so a new row never replaces the row of another replica.
            let written = self
                .query(
                    "INSERT INTO runaway_circuit_states AS s \
                         (scope_key, state, open_until, expires_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (scope_key) DO UPDATE \
                     SET state = EXCLUDED.state, open_until = EXCLUDED.open_until, \
                         expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at, \
                         version = EXCLUDED.version \
                     WHERE s.version = $6 \
                     RETURNING s.version",
                    &params,
                )
                .await?;
            if !written.is_empty() {
                return Ok(circuit);
            }
        }
        Err(StoreError::Conflict(format!(
            "the runaway state of \"{key}\" changes too fast, try again"
        )))
    }

    async fn covering_circuit(
        &self,
        scope: &Scope,
        now: DateTime<Utc>,
    ) -> Result<Option<(Scope, Circuit)>, StoreError> {
        let rows = self
            .query(
                "SELECT scope_key, state FROM runaway_circuit_states \
                 WHERE scope_key = ANY($1) AND open_until > $2 \
                 ORDER BY open_until DESC, scope_key COLLATE \"C\" LIMIT 1",
                &[&scope.covering_keys(), &now],
            )
            .await?;
        Ok(read_circuits(&rows)?.pop())
    }

    async fn open_circuits(&self, now: DateTime<Utc>) -> Result<Vec<(Scope, Circuit)>, StoreError> {
        let rows = self
            .query(
                "SELECT scope_key, state FROM runaway_circuit_states WHERE open_until > $1",
                &[&now],
            )
            .await?;
        read_circuits(&rows)
    }

    async fn scopes(
        &self,
        limits: &RunawayLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<ScopeStatus>, StoreError> {
        let rows = self
            .query(
                "SELECT scope_key, state, updated_at FROM runaway_circuit_states \
                 ORDER BY scope_key COLLATE \"C\"",
                &[],
            )
            .await?;
        rows.iter()
            .map(|row| {
                Ok(ScopeStatus::new(
                    read_scope(row)?,
                    read_state(row)?,
                    row.get("updated_at"),
                    limits,
                    now,
                ))
            })
            .collect()
    }

    async fn prune(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        self.query(
            "DELETE FROM runaway_circuit_states WHERE expires_at <= $1",
            &[&now],
        )
        .await?;
        Ok(())
    }
}
