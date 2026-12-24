use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::Duration as ChronoDuration;
use tokio::sync::RwLock;

use crate::traits::{
    AppTokenAuthRecord, AppTokenMetadata, AppTokenStore, StoreError, UpsertAppTokenRequest,
    UpsertAppTokenResult, UsageEvent, UsageLedgerStore, UsageQueryFilter, UsageSummaryRollup,
};

#[derive(Default)]
struct MemoryInner {
    apps: BTreeMap<String, AppTokenAuthRecord>,
    usage_events: Vec<UsageEvent>,
}

/// Thread-safe in-memory implementation of `AppTokenStore` and `UsageLedgerStore`.
///
/// Suitable for unit tests and local development without Postgres.
#[derive(Default)]
pub struct InMemoryStore {
    inner: RwLock<MemoryInner>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AppTokenStore for InMemoryStore {
    async fn get_app_auth(&self, app_name: &str) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        let inner = self.inner.read().await;
        Ok(inner.apps.get(app_name).cloned())
    }

    async fn lookup_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        let inner = self.inner.read().await;
        let found = inner.apps.values().find(|record| {
            record.current_token_hash.as_str() == token_hash
                || record
                    .previous_token_hash
                    .as_ref()
                    .is_some_and(|prev| prev.as_str() == token_hash)
        });
        Ok(found.cloned())
    }

    async fn upsert_or_rotate_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        let mut inner = self.inner.write().await;
        let overlap_i64 = i64::try_from(req.overlap_secs)
            .map_err(|_| StoreError::InvalidInput("overlap_secs exceeds i64::MAX".to_string()))?;

        match inner.apps.get_mut(&req.app_name) {
            Some(existing) => {
                let previous_hash = existing.current_token_hash.clone();
                existing.current_token_hash = req.new_token_hash;
                if req.overlap_secs > 0 {
                    let expires_at = req
                        .now
                        .checked_add_signed(ChronoDuration::seconds(overlap_i64))
                        .ok_or_else(|| {
                            StoreError::InvalidInput(
                                "overlap_secs overflowed timestamp".to_string(),
                            )
                        })?;
                    existing.previous_token_hash = Some(previous_hash);
                    existing.previous_expires_at = Some(expires_at);
                } else {
                    existing.previous_token_hash = None;
                    existing.previous_expires_at = None;
                }
                if let Some(models) = req.allowed_models {
                    existing.allowed_models = models;
                }
                if let Some(cap) = req.daily_token_cap {
                    existing.daily_token_cap = cap;
                }
                if let Some(cap) = req.daily_usd_micros_cap {
                    existing.daily_usd_micros_cap = cap;
                }
                if let Some(enabled) = req.enabled {
                    existing.enabled = enabled;
                }
                existing.updated_at = req.now;

                Ok(UpsertAppTokenResult {
                    created: false,
                    metadata: existing.to_metadata(),
                })
            }
            None => {
                let record = AppTokenAuthRecord {
                    app_name: req.app_name.clone(),
                    current_token_hash: req.new_token_hash,
                    previous_token_hash: None,
                    previous_expires_at: None,
                    allowed_models: req.allowed_models.unwrap_or_default(),
                    daily_token_cap: req.daily_token_cap.flatten(),
                    daily_usd_micros_cap: req.daily_usd_micros_cap.flatten(),
                    enabled: req.enabled.unwrap_or(true),
                    created_at: req.now,
                    updated_at: req.now,
                };
                let metadata = record.to_metadata();
                inner.apps.insert(req.app_name, record);
                Ok(UpsertAppTokenResult {
                    created: true,
                    metadata,
                })
            }
        }
    }

    async fn list_apps(&self) -> Result<Vec<AppTokenMetadata>, StoreError> {
        let inner = self.inner.read().await;
        Ok(inner.apps.values().map(|r| r.to_metadata()).collect())
    }

    async fn revoke_app(&self, app_name: &str) -> Result<bool, StoreError> {
        let mut inner = self.inner.write().await;
        Ok(inner.apps.remove(app_name).is_some())
    }
}

#[async_trait]
impl UsageLedgerStore for InMemoryStore {
    async fn record_usage(&self, event: UsageEvent) -> Result<(), StoreError> {
        let mut inner = self.inner.write().await;
        inner.usage_events.push(event);
        Ok(())
    }

    async fn query_usage_summary(
        &self,
        filter: UsageQueryFilter,
    ) -> Result<Vec<UsageSummaryRollup>, StoreError> {
        let inner = self.inner.read().await;
        let mut grouped: BTreeMap<(String, Option<String>, Option<String>), UsageSummaryRollup> =
            BTreeMap::new();

        for event in &inner.usage_events {
            if let Some(ref app) = filter.app_name {
                if &event.app_name != app {
                    continue;
                }
            }
            if let Some(ref project) = filter.project_id {
                if event.project_id.as_ref() != Some(project) {
                    continue;
                }
            }
            if let Some(ref issue) = filter.issue_id {
                if event.issue_id.as_ref() != Some(issue) {
                    continue;
                }
            }
            if let Some(since) = filter.since {
                if event.timestamp < since {
                    continue;
                }
            }
            if let Some(until) = filter.until {
                if event.timestamp > until {
                    continue;
                }
            }

            let key = (
                event.app_name.clone(),
                event.project_id.clone(),
                event.issue_id.clone(),
            );
            let entry = grouped.entry(key).or_insert_with(|| UsageSummaryRollup {
                app_name: event.app_name.clone(),
                project_id: event.project_id.clone(),
                issue_id: event.issue_id.clone(),
                request_count: 0,
                input_tokens: 0,
                output_tokens: 0,
                cached_tokens: 0,
                voice_usd_micros: 0,
            });
            entry.request_count += 1;
            entry.input_tokens += event.input_tokens;
            entry.output_tokens += event.output_tokens;
            entry.cached_tokens += event.cached_tokens;
            entry.voice_usd_micros += event.voice_usd_micros;
        }

        Ok(grouped.into_values().collect())
    }
}
