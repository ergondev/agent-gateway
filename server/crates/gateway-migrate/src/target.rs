//! Where converted rows go.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::ModelPolicyMode;

use crate::digest::{Digest, FieldHasher};
use crate::error::MigrateError;
use crate::usage::{UsageRecord, UsageTotals};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntityKind {
    Pool,
    Account,
    App,
}

impl EntityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pool => "pool",
            Self::Account => "account",
            Self::App => "app",
        }
    }
}

/// The columns of a target row that the importer owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entity {
    Pool {
        name: String,
        provider: String,
        strategy: String,
        reserve_threshold_pct: Option<i32>,
    },
    Account {
        id: String,
        provider: String,
        track: String,
        credential_kind: String,
        pool_name: String,
        priority: i32,
        disabled: bool,
    },
    App {
        name: String,
        model_policy_mode: ModelPolicyMode,
        allowed_models: Vec<String>,
        daily_token_cap: Option<i64>,
        default_project: Option<String>,
        enabled: bool,
        /// Written once. A difference is not a change.
        created_at: DateTime<Utc>,
    },
}

impl Entity {
    pub fn kind(&self) -> EntityKind {
        match self {
            Self::Pool { .. } => EntityKind::Pool,
            Self::Account { .. } => EntityKind::Account,
            Self::App { .. } => EntityKind::App,
        }
    }

    pub fn key(&self) -> &str {
        match self {
            Self::Pool { name, .. } | Self::App { name, .. } => name,
            Self::Account { id, .. } => id,
        }
    }

    pub fn fingerprint(&self) -> Digest {
        let hasher = FieldHasher::new("legacy-entity-v1").text(self.kind().as_str());
        match self {
            Self::Pool {
                name,
                provider,
                strategy,
                reserve_threshold_pct,
            } => hasher
                .text(name)
                .text(provider)
                .text(strategy)
                .opt_int(reserve_threshold_pct.map(i64::from)),
            Self::Account {
                id,
                provider,
                track,
                credential_kind,
                pool_name,
                priority,
                disabled,
            } => hasher
                .text(id)
                .text(provider)
                .text(track)
                .text(credential_kind)
                .text(pool_name)
                .int(i64::from(*priority))
                .flag(*disabled),
            Self::App {
                name,
                model_policy_mode,
                allowed_models,
                daily_token_cap,
                default_project,
                enabled,
                created_at: _,
            } => {
                let mut h = hasher
                    .text(name)
                    .text(model_policy_mode.as_str())
                    .list(allowed_models)
                    .opt_int(*daily_token_cap)
                    .flag(*enabled);
                if let Some(project) = default_project.as_deref() {
                    h = h.text(project);
                }
                h
            }
        }
        .finish()
    }
}

/// The token hash of an imported app. It is not a SHA-256 value, so no token can match it.
pub fn unissued_token_hash(app: &str) -> String {
    format!("unissued:{app}")
}

/// What the target knows about one entity key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntityState {
    /// The row as it is now.
    pub current: Option<Digest>,
    /// The row as the importer last wrote it.
    pub imported: Option<Digest>,
}

/// A usage row that the importer wrote.
#[derive(Debug, Clone)]
pub struct ImportedUsage {
    pub ledger_id: i64,
    pub source_ts: DateTime<Utc>,
    /// The fingerprint of the row as the importer wrote it.
    pub written: Digest,
    /// The row as the tables hold it now. `None` when the ledger row is gone, for example because of
    /// retention.
    pub stored: Option<UsageRecord>,
    /// A ledger column that the importer leaves empty has a value now.
    pub has_foreign_values: bool,
}

/// The `agent-gateway` database. Nothing is durable until the owner of the target commits it.
#[async_trait]
pub trait Target: Send {
    /// How many usage rows earlier runs imported, with those that are gone from the ledger.
    async fn imported_rows(&mut self) -> Result<i64, MigrateError>;

    /// The usage rows that earlier runs imported for these times.
    async fn imported_usage(
        &mut self,
        times: &[DateTime<Utc>],
    ) -> Result<Vec<ImportedUsage>, MigrateError>;

    /// Writes rows, reads them back and returns the fingerprints of what is stored now.
    async fn insert_usage(&mut self, rows: &[UsageRecord]) -> Result<Vec<Digest>, MigrateError>;

    async fn remove_usage(&mut self, ledger_ids: &[i64]) -> Result<(), MigrateError>;

    /// Totals of every imported row that is still in the ledger.
    async fn usage_totals(&mut self) -> Result<UsageTotals, MigrateError>;

    async fn entities(
        &mut self,
        kind: EntityKind,
    ) -> Result<BTreeMap<String, EntityState>, MigrateError>;

    async fn insert_entity(&mut self, entity: &Entity) -> Result<(), MigrateError>;

    /// Updates the columns the importer owns. Token hashes, credentials and cooldowns stay as they are.
    async fn update_entity(&mut self, entity: &Entity) -> Result<(), MigrateError>;
}

/// An empty target for a dry run without a database, and a test double for a second run.
#[derive(Debug, Default)]
pub struct MemoryTarget {
    pub ledger: BTreeMap<i64, UsageRecord>,
    pub entities: BTreeMap<(EntityKind, String), Entity>,
    imported_usage: BTreeMap<i64, (DateTime<Utc>, Digest)>,
    imported_entities: BTreeMap<(EntityKind, String), Digest>,
}

#[async_trait]
impl Target for MemoryTarget {
    async fn imported_rows(&mut self) -> Result<i64, MigrateError> {
        Ok(self.imported_usage.len() as i64)
    }

    async fn imported_usage(
        &mut self,
        times: &[DateTime<Utc>],
    ) -> Result<Vec<ImportedUsage>, MigrateError> {
        Ok(self
            .imported_usage
            .iter()
            .filter(|(_, (ts, _))| times.contains(ts))
            .map(|(id, (source_ts, fingerprint))| ImportedUsage {
                ledger_id: *id,
                source_ts: *source_ts,
                written: *fingerprint,
                stored: self.ledger.get(id).cloned(),
                has_foreign_values: false,
            })
            .collect())
    }

    async fn insert_usage(&mut self, rows: &[UsageRecord]) -> Result<Vec<Digest>, MigrateError> {
        let next_id = self.imported_usage.keys().last().map_or(1, |id| id + 1);
        for (id, row) in (next_id..).zip(rows) {
            self.imported_usage
                .insert(id, (row.created_at, row.fingerprint()));
            self.ledger.insert(id, row.clone());
        }
        Ok(rows.iter().map(UsageRecord::fingerprint).collect())
    }

    async fn remove_usage(&mut self, ledger_ids: &[i64]) -> Result<(), MigrateError> {
        for id in ledger_ids {
            self.ledger.remove(id);
            self.imported_usage.remove(id);
        }
        Ok(())
    }

    async fn usage_totals(&mut self) -> Result<UsageTotals, MigrateError> {
        let mut totals = UsageTotals::default();
        for row in self.ledger.values() {
            totals
                .add(row)
                .ok_or_else(|| MigrateError::Target("a total is out of range".to_string()))?;
        }
        Ok(totals)
    }

    async fn entities(
        &mut self,
        kind: EntityKind,
    ) -> Result<BTreeMap<String, EntityState>, MigrateError> {
        let mut states: BTreeMap<String, EntityState> = BTreeMap::new();
        for ((_, key), entity) in self.entities.iter().filter(|((k, _), _)| *k == kind) {
            states.entry(key.clone()).or_default().current = Some(entity.fingerprint());
        }
        for ((_, key), digest) in self
            .imported_entities
            .iter()
            .filter(|((k, _), _)| *k == kind)
        {
            states.entry(key.clone()).or_default().imported = Some(*digest);
        }
        Ok(states)
    }

    async fn insert_entity(&mut self, entity: &Entity) -> Result<(), MigrateError> {
        let key = (entity.kind(), entity.key().to_string());
        self.imported_entities
            .insert(key.clone(), entity.fingerprint());
        self.entities.insert(key, entity.clone());
        Ok(())
    }

    async fn update_entity(&mut self, entity: &Entity) -> Result<(), MigrateError> {
        self.insert_entity(entity).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_fingerprint_includes_model_policy_mode() {
        let now = Utc::now();
        let allow = Entity::App {
            name: "shop".to_string(),
            model_policy_mode: ModelPolicyMode::Allowlist,
            allowed_models: vec!["gpt-5".to_string()],
            daily_token_cap: None,
            default_project: None,
            enabled: true,
            created_at: now,
        };
        let deny = Entity::App {
            name: "shop".to_string(),
            model_policy_mode: ModelPolicyMode::Denylist,
            allowed_models: vec!["gpt-5".to_string()],
            daily_token_cap: None,
            default_project: None,
            enabled: true,
            created_at: now,
        };
        assert_ne!(allow.fingerprint(), deny.fingerprint());
    }
}
