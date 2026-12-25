//! Where legacy rows come from.

use async_trait::async_trait;

use crate::error::MigrateError;
use crate::legacy::{decode, UsageTime};
use crate::registry::Registries;

pub mod dir;
pub mod postgres;

pub use dir::DirSource;
pub use postgres::PostgresSource;

/// Rows fetched from a source at a time.
const CHUNK_ROWS: usize = 1_000;

/// A legacy gateway, read as one consistent snapshot. Rows are the JSON text of `to_jsonb(row)`.
#[async_trait]
pub trait Source: Send {
    async fn apps(&mut self) -> Result<Vec<String>, MigrateError>;

    fn registries(&self) -> &Registries;

    /// The next usage rows in time order, or none at the end.
    async fn next_usage(&mut self) -> Result<Vec<String>, MigrateError>;
}

/// A source that is already in memory.
#[derive(Debug, Default)]
pub struct MemorySource {
    apps: Vec<String>,
    registries: Registries,
    usage: std::vec::IntoIter<String>,
}

impl MemorySource {
    pub fn new(
        apps: Vec<String>,
        registries: Registries,
        usage: Vec<String>,
    ) -> Result<Self, MigrateError> {
        let mut timed = Vec::with_capacity(usage.len());
        for (index, row) in usage.into_iter().enumerate() {
            timed.push((usage_micros(index + 1, &row)?, row));
        }
        timed.sort_by_key(|(at, _)| *at);
        let usage: Vec<String> = timed.into_iter().map(|(_, row)| row).collect();
        Ok(Self {
            apps,
            registries,
            usage: usage.into_iter(),
        })
    }
}

#[async_trait]
impl Source for MemorySource {
    async fn apps(&mut self) -> Result<Vec<String>, MigrateError> {
        Ok(std::mem::take(&mut self.apps))
    }

    fn registries(&self) -> &Registries {
        &self.registries
    }

    async fn next_usage(&mut self) -> Result<Vec<String>, MigrateError> {
        Ok(self.usage.by_ref().take(CHUNK_ROWS).collect())
    }
}

/// The time of a usage row. A row without one cannot be placed, so it stops the run.
fn usage_micros(row: usize, json: &str) -> Result<i64, MigrateError> {
    decode::<UsageTime>(json)
        .map(|time| time.ts.timestamp_micros())
        .map_err(|reason| MigrateError::Source(format!("gateway_usage row {row}: {reason}")))
}
