use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use deadpool_postgres::{Config, Pool, Runtime};
use gateway_core::TokenHash;
use tokio_postgres::{NoTls, Row};

use crate::traits::{
    AppTokenAuthRecord, AppTokenMetadata, AppTokenStore, StoreError, UpsertAppTokenRequest,
    UpsertAppTokenResult, UsageEvent, UsageLedgerStore, UsageQueryFilter, UsageSummaryRollup,
    INITIAL_SCHEMA_SQL,
};

/// Postgres-backed implementation of `AppTokenStore` and `UsageLedgerStore`.
///
/// Uses parameterized queries via `tokio-postgres` and `deadpool-postgres` without native-tls/openssl.
#[derive(Clone)]
pub struct PostgresStore {
    pool: Pool,
}

impl PostgresStore {
    /// Creates a new `PostgresStore` from an existing `deadpool_postgres::Pool`.
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool }
    }

    /// Creates a new `PostgresStore` pool from a Postgres connection URL.
    pub fn from_url(database_url: &str) -> Result<Self, StoreError> {
        let mut cfg = Config::new();
        cfg.url = Some(database_url.to_string());
        let pool = cfg
            .create_pool(Some(Runtime::Tokio1), NoTls)
            .map_err(|e| StoreError::Backend(format!("failed to create postgres pool: {e}")))?;
        Ok(Self { pool })
    }

    /// Runs the idempotent initial schema migration.
    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        client
            .batch_execute(INITIAL_SCHEMA_SQL)
            .await
            .map_err(|e| StoreError::Backend(format!("migration failed: {e}")))?;
        Ok(())
    }

    fn row_to_auth_record(row: &Row) -> AppTokenAuthRecord {
        let current_hash: String = row.get("current_token_hash");
        let previous_hash: Option<String> = row.get("previous_token_hash");
        AppTokenAuthRecord {
            app_name: row.get("app_name"),
            current_token_hash: TokenHash::from_hex(current_hash),
            previous_token_hash: previous_hash.map(TokenHash::from_hex),
            previous_expires_at: row.get("previous_expires_at"),
            allowed_models: row.get("allowed_models"),
            daily_token_cap: row.get("daily_token_cap"),
            daily_usd_micros_cap: row.get("daily_usd_micros_cap"),
            enabled: row.get("enabled"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }

    fn row_to_metadata(row: &Row) -> AppTokenMetadata {
        let has_previous_token: bool = row.get("has_previous_token");
        AppTokenMetadata {
            app_name: row.get("app_name"),
            allowed_models: row.get("allowed_models"),
            daily_token_cap: row.get("daily_token_cap"),
            daily_usd_micros_cap: row.get("daily_usd_micros_cap"),
            enabled: row.get("enabled"),
            has_previous_token,
            previous_expires_at: row.get("previous_expires_at"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }
}

#[async_trait]
impl AppTokenStore for PostgresStore {
    async fn get_app_auth(&self, app_name: &str) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        let row = client
            .query_opt(
                "SELECT app_name, current_token_hash, previous_token_hash, previous_expires_at, \
                        allowed_models, daily_token_cap, daily_usd_micros_cap, enabled, \
                        created_at, updated_at \
                 FROM app_tokens \
                 WHERE app_name = $1",
                &[&app_name],
            )
            .await
            .map_err(|e| StoreError::Backend(format!("get_app_auth failed: {e}")))?;
        Ok(row.as_ref().map(Self::row_to_auth_record))
    }

    async fn lookup_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        let row = client
            .query_opt(
                "SELECT app_name, current_token_hash, previous_token_hash, previous_expires_at, \
                        allowed_models, daily_token_cap, daily_usd_micros_cap, enabled, \
                        created_at, updated_at \
                 FROM app_tokens \
                 WHERE current_token_hash = $1 OR previous_token_hash = $1 \
                 LIMIT 1",
                &[&token_hash],
            )
            .await
            .map_err(|e| StoreError::Backend(format!("lookup_by_token_hash failed: {e}")))?;
        Ok(row.as_ref().map(Self::row_to_auth_record))
    }

    async fn upsert_or_rotate_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        let overlap_i64 = i64::try_from(req.overlap_secs)
            .map_err(|_| StoreError::InvalidInput("overlap_secs exceeds i64::MAX".to_string()))?;
        let previous_expires_at: Option<DateTime<Utc>> = if req.overlap_secs > 0 {
            Some(
                req.now
                    .checked_add_signed(ChronoDuration::seconds(overlap_i64))
                    .ok_or_else(|| {
                        StoreError::InvalidInput("overlap_secs overflowed timestamp".to_string())
                    })?,
            )
        } else {
            None
        };

        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| StoreError::Backend(format!("transaction start failed: {e}")))?;

        let existing = tx
            .query_opt(
                "SELECT app_name, current_token_hash, previous_token_hash, previous_expires_at, \
                        allowed_models, daily_token_cap, daily_usd_micros_cap, enabled, \
                        created_at, updated_at \
                 FROM app_tokens \
                 WHERE app_name = $1 \
                 FOR UPDATE",
                &[&req.app_name],
            )
            .await
            .map_err(|e| StoreError::Backend(format!("upsert select failed: {e}")))?;

        let (created, metadata) = match existing {
            Some(row) => {
                let current_record = Self::row_to_auth_record(&row);
                let prev_hash: Option<String> = if req.overlap_secs > 0 {
                    Some(current_record.current_token_hash.as_str().to_string())
                } else {
                    None
                };
                let allowed_models = req.allowed_models.unwrap_or(current_record.allowed_models);
                let daily_token_cap = match req.daily_token_cap {
                    Some(cap) => cap,
                    None => current_record.daily_token_cap,
                };
                let daily_usd_micros_cap = match req.daily_usd_micros_cap {
                    Some(cap) => cap,
                    None => current_record.daily_usd_micros_cap,
                };
                let enabled = req.enabled.unwrap_or(current_record.enabled);

                let updated = tx
                    .query_one(
                        "UPDATE app_tokens \
                         SET current_token_hash = $2, \
                             previous_token_hash = $3, \
                             previous_expires_at = $4, \
                             allowed_models = $5, \
                             daily_token_cap = $6, \
                             daily_usd_micros_cap = $7, \
                             enabled = $8, \
                             updated_at = $9 \
                         WHERE app_name = $1 \
                         RETURNING app_name, allowed_models, daily_token_cap, \
                                   daily_usd_micros_cap, enabled, \
                                   (previous_token_hash IS NOT NULL) AS has_previous_token, \
                                   previous_expires_at, created_at, updated_at",
                        &[
                            &req.app_name,
                            &req.new_token_hash.as_str(),
                            &prev_hash,
                            &previous_expires_at,
                            &allowed_models,
                            &daily_token_cap,
                            &daily_usd_micros_cap,
                            &enabled,
                            &req.now,
                        ],
                    )
                    .await
                    .map_err(|e| StoreError::Backend(format!("update app_tokens failed: {e}")))?;
                (false, Self::row_to_metadata(&updated))
            }
            None => {
                let allowed_models = req.allowed_models.unwrap_or_default();
                let daily_token_cap = req.daily_token_cap.flatten();
                let daily_usd_micros_cap = req.daily_usd_micros_cap.flatten();
                let enabled = req.enabled.unwrap_or(true);

                let inserted = tx
                    .query_one(
                        "INSERT INTO app_tokens ( \
                             app_name, current_token_hash, previous_token_hash, \
                             previous_expires_at, allowed_models, daily_token_cap, \
                             daily_usd_micros_cap, enabled, created_at, updated_at \
                         ) VALUES ($1, $2, NULL, NULL, $3, $4, $5, $6, $7, $7) \
                         RETURNING app_name, allowed_models, daily_token_cap, \
                                   daily_usd_micros_cap, enabled, \
                                   (previous_token_hash IS NOT NULL) AS has_previous_token, \
                                   previous_expires_at, created_at, updated_at",
                        &[
                            &req.app_name,
                            &req.new_token_hash.as_str(),
                            &allowed_models,
                            &daily_token_cap,
                            &daily_usd_micros_cap,
                            &enabled,
                            &req.now,
                        ],
                    )
                    .await
                    .map_err(|e| StoreError::Backend(format!("insert app_tokens failed: {e}")))?;
                (true, Self::row_to_metadata(&inserted))
            }
        };

        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(format!("transaction commit failed: {e}")))?;

        Ok(UpsertAppTokenResult { created, metadata })
    }

    async fn list_apps(&self) -> Result<Vec<AppTokenMetadata>, StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        let rows = client
            .query(
                "SELECT app_name, allowed_models, daily_token_cap, daily_usd_micros_cap, \
                        enabled, (previous_token_hash IS NOT NULL) AS has_previous_token, \
                        previous_expires_at, created_at, updated_at \
                 FROM app_tokens \
                 ORDER BY app_name ASC",
                &[],
            )
            .await
            .map_err(|e| StoreError::Backend(format!("list_apps failed: {e}")))?;
        Ok(rows.iter().map(Self::row_to_metadata).collect())
    }

    async fn revoke_app(&self, app_name: &str) -> Result<bool, StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        let affected = client
            .execute("DELETE FROM app_tokens WHERE app_name = $1", &[&app_name])
            .await
            .map_err(|e| StoreError::Backend(format!("revoke_app failed: {e}")))?;
        Ok(affected > 0)
    }
}

#[async_trait]
impl UsageLedgerStore for PostgresStore {
    async fn record_usage(&self, event: UsageEvent) -> Result<(), StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        client
            .execute(
                "INSERT INTO usage_ledger ( \
                     app_name, project_id, issue_id, agent_id, provider, model, track, \
                     input_tokens, output_tokens, cached_tokens, voice_usd_micros, \
                     status_code, latency_ms, created_at \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                &[
                    &event.app_name,
                    &event.project_id,
                    &event.issue_id,
                    &event.agent_id,
                    &event.provider,
                    &event.model,
                    &event.track,
                    &event.input_tokens,
                    &event.output_tokens,
                    &event.cached_tokens,
                    &event.voice_usd_micros,
                    &event.status_code,
                    &event.latency_ms,
                    &event.timestamp,
                ],
            )
            .await
            .map_err(|e| StoreError::Backend(format!("record_usage failed: {e}")))?;
        Ok(())
    }

    async fn query_usage_summary(
        &self,
        filter: UsageQueryFilter,
    ) -> Result<Vec<UsageSummaryRollup>, StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::Backend(format!("pool error: {e}")))?;
        let rows = client
            .query(
                "SELECT app_name, project_id, issue_id, \
                        COUNT(*)::BIGINT AS request_count, \
                        COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens, \
                        COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens, \
                        COALESCE(SUM(cached_tokens), 0)::BIGINT AS cached_tokens, \
                        COALESCE(SUM(voice_usd_micros), 0)::BIGINT AS voice_usd_micros \
                 FROM usage_ledger \
                 WHERE ($1::TEXT IS NULL OR app_name = $1) \
                   AND ($2::TEXT IS NULL OR project_id = $2) \
                   AND ($3::TEXT IS NULL OR issue_id = $3) \
                   AND ($4::TIMESTAMPTZ IS NULL OR created_at >= $4) \
                   AND ($5::TIMESTAMPTZ IS NULL OR created_at <= $5) \
                 GROUP BY app_name, project_id, issue_id \
                 ORDER BY app_name ASC, project_id ASC NULLS FIRST, issue_id ASC NULLS FIRST",
                &[
                    &filter.app_name,
                    &filter.project_id,
                    &filter.issue_id,
                    &filter.since,
                    &filter.until,
                ],
            )
            .await
            .map_err(|e| StoreError::Backend(format!("query_usage_summary failed: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|row| UsageSummaryRollup {
                app_name: row.get("app_name"),
                project_id: row.get("project_id"),
                issue_id: row.get("issue_id"),
                request_count: row.get("request_count"),
                input_tokens: row.get("input_tokens"),
                output_tokens: row.get("output_tokens"),
                cached_tokens: row.get("cached_tokens"),
                voice_usd_micros: row.get("voice_usd_micros"),
            })
            .collect())
    }
}
