//! The `agent-gateway` Postgres database, inside one transaction.

use std::collections::BTreeMap;
use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::ModelPolicyMode;
use gateway_store::INITIAL_SCHEMA_SQL;
use serde::Serialize;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, IsolationLevel, Row, Transaction};

use crate::digest::Digest;
use crate::error::{target_pg, MigrateError};
use crate::target::{unissued_token_hash, Entity, EntityKind, EntityState, ImportedUsage, Target};
use crate::usage::{UsageRecord, UsageTotals};

const IMPORT_SCHEMA_SQL: &str = include_str!("../migrations/0001_legacy_import.sql");
/// Key of the advisory lock that keeps two imports apart: "agwmigr" in ASCII.
const LOCK_KEY: i64 = 0x61_67_77_6d_69_67_72;
/// Shared migration lock key matching `gateway-store`, `gateway-pools`, and `gateway-runner`.
const MIGRATION_LOCK_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtext('agent-gateway:migrations'))";

const TABLES_SQL: &str = "\
    SELECT to_regclass('app_tokens') IS NOT NULL AND to_regclass('pools') IS NOT NULL \
           AND to_regclass('provider_accounts') IS NOT NULL \
           AND to_regclass('usage_ledger') IS NOT NULL, \
           to_regclass('legacy_import_usage') IS NOT NULL \
           AND to_regclass('legacy_import_entities') IS NOT NULL";

/// The columns of a `UsageRecord`, from `usage_ledger` as `l` and `legacy_import_usage` as `i`.
macro_rules! usage_columns {
    () => {
        "l.created_at, l.app_name, l.project_id, l.session_id, l.provider, l.model, l.track, \
         l.input_tokens, l.output_tokens, l.cached_tokens, l.status_code, l.latency_ms, \
         i.legacy_provider, i.account, i.requested_model, i.client, i.status, \
         i.cache_write_tokens, i.cache_write_1h_tokens, i.reasoning_tokens, i.cost_usd_micros"
    };
}

const IMPORTED_USAGE_SQL: &str = concat!(
    "SELECT i.ledger_id, i.source_ts, i.fingerprint, \
         (SELECT to_jsonb(r)::text FROM (SELECT ",
    usage_columns!(),
    ") r WHERE l.id IS NOT NULL), \
         COALESCE(num_nonnulls(l.issue_id, l.agent_id) > 0 OR l.voice_usd_micros <> 0, false) \
     FROM legacy_import_usage i LEFT JOIN usage_ledger l ON l.id = i.ledger_id \
     WHERE i.source_ts = ANY($1)"
);

const INSERT_USAGE_SQL: &str = "\
    WITH input AS MATERIALIZED ( \
        SELECT nextval(pg_get_serial_sequence('usage_ledger', 'id')::regclass) AS ledger_id, r.* \
        FROM jsonb_to_recordset($1::text::jsonb) AS r( \
            fingerprint text, created_at timestamptz, app_name text, project_id text, \
            session_id text, provider text, model text, track text, input_tokens bigint, \
            output_tokens bigint, cached_tokens bigint, status_code integer, latency_ms bigint, \
            legacy_provider text, account text, requested_model text, client text, status text, \
            cache_write_tokens bigint, cache_write_1h_tokens bigint, reasoning_tokens bigint, \
            cost_usd_micros bigint) \
    ), ledger AS ( \
        INSERT INTO usage_ledger ( \
            id, created_at, app_name, project_id, session_id, provider, model, track, \
            input_tokens, output_tokens, cached_tokens, status_code, latency_ms) \
        SELECT ledger_id, created_at, app_name, project_id, session_id, provider, model, track, \
            input_tokens, output_tokens, cached_tokens, status_code, latency_ms \
        FROM input \
    ), provenance AS ( \
        INSERT INTO legacy_import_usage ( \
            ledger_id, source_ts, fingerprint, legacy_provider, account, requested_model, client, \
            status, cache_write_tokens, cache_write_1h_tokens, reasoning_tokens, cost_usd_micros) \
        SELECT ledger_id, created_at, decode(fingerprint, 'hex'), legacy_provider, account, \
            requested_model, client, status, cache_write_tokens, cache_write_1h_tokens, \
            reasoning_tokens, cost_usd_micros \
        FROM input \
    ) \
    SELECT ledger_id FROM input";

const READ_USAGE_SQL: &str = concat!(
    "SELECT to_jsonb(r)::text FROM (SELECT ",
    usage_columns!(),
    " FROM legacy_import_usage i JOIN usage_ledger l ON l.id = i.ledger_id \
      WHERE i.ledger_id = ANY($1)) r"
);

const TOTALS_SQL: &str = "\
    SELECT count(*), COALESCE(sum(l.input_tokens), 0)::bigint, \
        COALESCE(sum(l.output_tokens), 0)::bigint, COALESCE(sum(l.cached_tokens), 0)::bigint, \
        COALESCE(sum(i.cost_usd_micros), 0)::bigint, \
        count(*) FILTER (WHERE i.cost_usd_micros IS NULL \
            AND (l.input_tokens > 0 OR l.output_tokens > 0 OR l.cached_tokens > 0)) \
    FROM legacy_import_usage i JOIN usage_ledger l ON l.id = i.ledger_id";

const MARK_ENTITY_SQL: &str = "\
    INSERT INTO legacy_import_entities (kind, key, fingerprint) VALUES ($1, $2, $3) \
    ON CONFLICT (kind, key) DO UPDATE SET fingerprint = EXCLUDED.fingerprint, imported_at = NOW()";

pub struct PostgresTarget<'a> {
    tx: Transaction<'a>,
    apply: bool,
    has_gateway_tables: bool,
    has_import_tables: bool,
}

#[derive(Serialize)]
struct UsageInput<'a> {
    fingerprint: String,
    #[serde(flatten)]
    record: &'a UsageRecord,
}

impl<'a> PostgresTarget<'a> {
    /// Opens the target for a dry run. The database itself refuses every write in this transaction.
    pub async fn open_read_only(client: &'a mut Client) -> Result<Self, MigrateError> {
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(|err| target_pg("cannot start the transaction", &err))?;
        disable_timeouts(&tx).await?;
        Self::new(tx, false).await
    }

    /// Creates missing tables and opens the target for writing.
    ///
    /// The tables are a part of the import transaction, so a rolled back import leaves none of them.
    /// Tables that exist already are not changed, so a running gateway can keep writing to them.
    pub async fn open(client: &'a mut Client) -> Result<Self, MigrateError> {
        let tx = Self::locked(client).await?;
        let failed = |err| target_pg("cannot create the tables", &err);
        let (has_gateway_tables, has_import_tables) = existing_tables(&tx).await?;
        if !has_gateway_tables {
            tx.batch_execute(MIGRATION_LOCK_SQL).await.map_err(failed)?;
            tx.batch_execute(INITIAL_SCHEMA_SQL).await.map_err(failed)?;
        }
        if !has_import_tables {
            tx.batch_execute(IMPORT_SCHEMA_SQL).await.map_err(failed)?;
        }
        Self::new(tx, true).await
    }

    async fn locked(client: &mut Client) -> Result<Transaction<'_>, MigrateError> {
        let failed = |err| target_pg("cannot start the transaction", &err);
        let tx = client.transaction().await.map_err(failed)?;
        disable_timeouts(&tx).await?;
        let row = tx
            .query_one("SELECT pg_try_advisory_xact_lock($1)", &[&LOCK_KEY])
            .await
            .map_err(failed)?;
        if !row.get::<_, bool>(0) {
            return Err(MigrateError::Target(
                "another import into this database is running".to_string(),
            ));
        }
        Ok(tx)
    }

    async fn new(tx: Transaction<'a>, apply: bool) -> Result<Self, MigrateError> {
        let (has_gateway_tables, has_import_tables) = existing_tables(&tx).await?;
        Ok(Self {
            tx,
            apply,
            has_gateway_tables,
            has_import_tables,
        })
    }

    pub async fn commit(self) -> Result<(), MigrateError> {
        self.tx
            .commit()
            .await
            .map_err(|err| target_pg("cannot commit", &err))
    }

    async fn query(
        &self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
        doing: &str,
    ) -> Result<Vec<Row>, MigrateError> {
        self.tx
            .query(sql, params)
            .await
            .map_err(|err| target_pg(&format!("cannot {doing}"), &err))
    }

    async fn execute(
        &self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
        doing: &str,
    ) -> Result<(), MigrateError> {
        self.tx
            .execute(sql, params)
            .await
            .map(|_| ())
            .map_err(|err| target_pg(&format!("cannot {doing}"), &err))
    }

    async fn mark(&self, entity: &Entity) -> Result<(), MigrateError> {
        self.execute(
            MARK_ENTITY_SQL,
            &[
                &entity.kind().as_str(),
                &entity.key(),
                &entity.fingerprint().as_bytes(),
            ],
            "record an imported entity",
        )
        .await
    }
}

/// The transaction waits while the source is read, so it must not time out.
async fn disable_timeouts(tx: &Transaction<'_>) -> Result<(), MigrateError> {
    tx.batch_execute(
        "SET LOCAL statement_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0",
    )
    .await
    .map_err(|err| target_pg("cannot start the transaction", &err))
}

async fn existing_tables(tx: &Transaction<'_>) -> Result<(bool, bool), MigrateError> {
    let row = tx
        .query_one(TABLES_SQL, &[])
        .await
        .map_err(|err| target_pg("cannot look up the tables", &err))?;
    Ok((row.get(0), row.get(1)))
}

fn digest(row: &Row, column: usize) -> Result<Digest, MigrateError> {
    Digest::from_slice(row.get(column))
        .ok_or_else(|| MigrateError::Target("a stored fingerprint is not valid".to_string()))
}

fn usage_record(json: &str) -> Result<UsageRecord, MigrateError> {
    serde_json::from_str(json)
        .map_err(|_| MigrateError::Target("cannot decode stored usage".to_string()))
}

#[async_trait]
impl Target for PostgresTarget<'_> {
    async fn imported_rows(&mut self) -> Result<i64, MigrateError> {
        if !self.has_import_tables {
            return Ok(0);
        }
        let sql = "SELECT count(*) FROM legacy_import_usage";
        let rows = self.query(sql, &[], "count the imported usage").await?;
        Ok(rows.first().map_or(0, |row| row.get(0)))
    }

    async fn imported_usage(
        &mut self,
        times: &[DateTime<Utc>],
    ) -> Result<Vec<ImportedUsage>, MigrateError> {
        if !(self.has_gateway_tables && self.has_import_tables) {
            return Ok(Vec::new());
        }
        self.query(IMPORTED_USAGE_SQL, &[&times], "read the imported usage")
            .await?
            .iter()
            .map(|row| {
                Ok(ImportedUsage {
                    ledger_id: row.get(0),
                    source_ts: row.get(1),
                    written: digest(row, 2)?,
                    stored: row
                        .get::<_, Option<&str>>(3)
                        .map(usage_record)
                        .transpose()?,
                    has_foreign_values: row.get(4),
                })
            })
            .collect()
    }

    async fn insert_usage(&mut self, rows: &[UsageRecord]) -> Result<Vec<Digest>, MigrateError> {
        let input: Vec<UsageInput<'_>> = rows
            .iter()
            .map(|record| UsageInput {
                fingerprint: record.fingerprint().to_hex(),
                record,
            })
            .collect();
        let json = serde_json::to_string(&input)
            .map_err(|err| MigrateError::Target(format!("cannot encode usage rows: {err}")))?;
        let ids: Vec<i64> = self
            .query(INSERT_USAGE_SQL, &[&json], "insert usage")
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        self.query(READ_USAGE_SQL, &[&ids], "read inserted usage")
            .await?
            .iter()
            .map(|row| usage_record(row.get(0)).map(|record| record.fingerprint()))
            .collect()
    }

    async fn remove_usage(&mut self, ledger_ids: &[i64]) -> Result<(), MigrateError> {
        for sql in [
            "DELETE FROM usage_ledger WHERE id = ANY($1)",
            "DELETE FROM legacy_import_usage WHERE ledger_id = ANY($1)",
        ] {
            self.execute(sql, &[&ledger_ids], "remove replaced usage")
                .await?;
        }
        Ok(())
    }

    async fn usage_totals(&mut self) -> Result<UsageTotals, MigrateError> {
        let rows = self
            .query(TOTALS_SQL, &[], "sum the imported usage")
            .await?;
        let row = rows
            .first()
            .ok_or_else(|| MigrateError::Target("the usage sum is empty".to_string()))?;
        Ok(UsageTotals {
            rows: row.get(0),
            input_tokens: row.get(1),
            output_tokens: row.get(2),
            cached_tokens: row.get(3),
            cost_micros: row.get(4),
            unpriced_rows: row.get(5),
        })
    }

    async fn entities(
        &mut self,
        kind: EntityKind,
    ) -> Result<BTreeMap<String, EntityState>, MigrateError> {
        let mut states: BTreeMap<String, EntityState> = BTreeMap::new();
        if self.has_gateway_tables {
            let select = match kind {
                EntityKind::Pool => {
                    "SELECT name, provider, strategy, reserve_threshold_pct FROM pools"
                }
                EntityKind::Account => {
                    "SELECT id, provider, track, credential_kind, pool_name, priority, disabled \
                     FROM provider_accounts"
                }
                EntityKind::App => {
                    "SELECT app_name, model_policy_mode, allowed_models, daily_token_cap, \
                            default_project, enabled, created_at \
                     FROM app_tokens"
                }
            };
            // An admin request between this read and the update must not be lost.
            let lock = if self.apply { " FOR UPDATE" } else { "" };
            for row in self
                .query(&format!("{select}{lock}"), &[], "read the target entities")
                .await?
            {
                let entity = match kind {
                    EntityKind::Pool => Entity::Pool {
                        name: row.get(0),
                        provider: row.get(1),
                        strategy: row.get(2),
                        reserve_threshold_pct: row.get(3),
                    },
                    EntityKind::Account => Entity::Account {
                        id: row.get(0),
                        provider: row.get(1),
                        track: row.get(2),
                        credential_kind: row.get(3),
                        pool_name: row.get(4),
                        priority: row.get(5),
                        disabled: row.get(6),
                    },
                    EntityKind::App => {
                        let raw_mode: String = row.get(1);
                        let model_policy_mode = ModelPolicyMode::from_str(&raw_mode)
                            .map_err(|err| MigrateError::Target(err.to_string()))?;
                        Entity::App {
                            name: row.get(0),
                            model_policy_mode,
                            allowed_models: row.get(2),
                            daily_token_cap: row.get(3),
                            default_project: row.get(4),
                            enabled: row.get(5),
                            created_at: row.get(6),
                        }
                    }
                };
                states.entry(entity.key().to_string()).or_default().current =
                    Some(entity.fingerprint());
            }
        }
        if self.has_import_tables {
            for row in self
                .query(
                    "SELECT key, fingerprint FROM legacy_import_entities WHERE kind = $1",
                    &[&kind.as_str()],
                    "read the imported entities",
                )
                .await?
            {
                states.entry(row.get(0)).or_default().imported = Some(digest(&row, 1)?);
            }
        }
        Ok(states)
    }

    async fn insert_entity(&mut self, entity: &Entity) -> Result<(), MigrateError> {
        match entity {
            Entity::Pool {
                name,
                provider,
                strategy,
                reserve_threshold_pct,
            } => {
                self.execute(
                    "INSERT INTO pools (name, provider, strategy, reserve_threshold_pct) \
                     VALUES ($1, $2, $3, $4)",
                    &[name, provider, strategy, reserve_threshold_pct],
                    "insert a pool",
                )
                .await?;
            }
            Entity::Account {
                id,
                provider,
                track,
                credential_kind,
                pool_name,
                priority,
                disabled,
            } => {
                self.execute(
                    "INSERT INTO provider_accounts (id, provider, track, credential_kind, \
                         encrypted_credentials, pool_name, priority, disabled) \
                     VALUES ($1, $2, $3, $4, ''::bytea, $5, $6, $7)",
                    &[
                        id,
                        provider,
                        track,
                        credential_kind,
                        pool_name,
                        priority,
                        disabled,
                    ],
                    "insert an account",
                )
                .await?;
            }
            Entity::App {
                name,
                model_policy_mode,
                allowed_models,
                daily_token_cap,
                default_project,
                enabled,
                created_at,
            } => {
                self.execute(
                    "INSERT INTO app_tokens (app_name, current_token_hash, model_policy_mode, \
                         allowed_models, daily_token_cap, default_project, enabled, created_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    &[
                        name,
                        &unissued_token_hash(name),
                        &model_policy_mode.as_str(),
                        allowed_models,
                        daily_token_cap,
                        default_project,
                        enabled,
                        created_at,
                    ],
                    "insert an app",
                )
                .await?;
            }
        }
        self.mark(entity).await
    }

    async fn update_entity(&mut self, entity: &Entity) -> Result<(), MigrateError> {
        match entity {
            Entity::Pool {
                name,
                provider,
                strategy,
                reserve_threshold_pct,
            } => {
                self.execute(
                    "UPDATE pools SET provider = $2, strategy = $3, reserve_threshold_pct = $4, \
                         updated_at = NOW() \
                     WHERE name = $1",
                    &[name, provider, strategy, reserve_threshold_pct],
                    "update a pool",
                )
                .await?;
            }
            Entity::Account {
                id,
                provider,
                track,
                credential_kind,
                pool_name,
                priority,
                disabled,
            } => {
                self.execute(
                    "UPDATE provider_accounts SET provider = $2, track = $3, credential_kind = $4, \
                         pool_name = $5, priority = $6, disabled = $7, updated_at = NOW() \
                     WHERE id = $1",
                    &[
                        id,
                        provider,
                        track,
                        credential_kind,
                        pool_name,
                        priority,
                        disabled,
                    ],
                    "update an account",
                )
                .await?;
            }
            Entity::App {
                name,
                model_policy_mode,
                allowed_models,
                daily_token_cap,
                default_project,
                enabled,
                created_at: _,
            } => {
                self.execute(
                    "UPDATE app_tokens SET model_policy_mode = $2, allowed_models = $3, \
                         daily_token_cap = $4, default_project = $5, enabled = $6, updated_at = NOW() \
                     WHERE app_name = $1",
                    &[
                        name,
                        &model_policy_mode.as_str(),
                        allowed_models,
                        daily_token_cap,
                        default_project,
                        enabled,
                    ],
                    "update an app",
                )
                .await?;
            }
        }
        self.mark(entity).await
    }
}
