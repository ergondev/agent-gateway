//! The legacy Postgres database, read in one read-only snapshot.

use async_trait::async_trait;
use tokio_postgres::{Client, IsolationLevel, Portal, Row, Transaction};

use super::{Source, CHUNK_ROWS};
use crate::error::{source_pg, MigrateError};
use crate::registry::Registries;

const APPS_SQL: &str = "SELECT to_jsonb(a)::text FROM gateway_apps a ORDER BY a.name";
const USAGE_SQL: &str = "SELECT to_jsonb(u)::text FROM gateway_usage u ORDER BY u.ts";

pub struct PostgresSource<'a> {
    tx: Transaction<'a>,
    registries: Registries,
    usage: Option<Portal>,
}

impl<'a> PostgresSource<'a> {
    /// Starts the snapshot. The legacy database encrypts its account registries, so they come from files.
    pub async fn open(
        client: &'a mut Client,
        registries: Registries,
    ) -> Result<Self, MigrateError> {
        let failed = |err| source_pg("cannot start the snapshot", &err);
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(failed)?;
        // The session waits while the target writes, and cost must print with every digit it has.
        tx.batch_execute(
            "SET LOCAL TimeZone = 'UTC'; \
             SET LOCAL extra_float_digits = 1; \
             SET LOCAL statement_timeout = 0; \
             SET LOCAL idle_in_transaction_session_timeout = 0",
        )
        .await
        .map_err(failed)?;
        Ok(Self {
            tx,
            registries,
            usage: None,
        })
    }
}

#[async_trait]
impl Source for PostgresSource<'_> {
    async fn apps(&mut self) -> Result<Vec<String>, MigrateError> {
        let rows = self
            .tx
            .query(APPS_SQL, &[])
            .await
            .map_err(|err| source_pg("cannot read gateway_apps", &err))?;
        json_rows(&rows, "gateway_apps")
    }

    fn registries(&self) -> &Registries {
        &self.registries
    }

    async fn next_usage(&mut self) -> Result<Vec<String>, MigrateError> {
        let failed = |err| source_pg("cannot read gateway_usage", &err);
        let portal = match self.usage.take() {
            Some(portal) => portal,
            None => self.tx.bind(USAGE_SQL, &[]).await.map_err(failed)?,
        };
        let rows = self
            .tx
            .query_portal(&portal, CHUNK_ROWS as i32)
            .await
            .map_err(failed)?;
        self.usage = Some(portal);
        json_rows(&rows, "gateway_usage")
    }
}

fn json_rows(rows: &[Row], table: &str) -> Result<Vec<String>, MigrateError> {
    rows.iter()
        .map(|row| {
            row.try_get(0)
                .map_err(|err| source_pg(&format!("cannot read {table}"), &err))
        })
        .collect()
}
