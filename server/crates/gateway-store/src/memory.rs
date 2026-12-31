use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::RwLock;

use crate::traits::{
    AppTokenAuthRecord, AppTokenMetadata, AppTokenStore, StoreError, UpsertAppTokenRequest,
    UpsertAppTokenResult, UsageEvent, UsageLedgerStore, UsageQueryFilter, UsageSummaryRollup,
};

pub(crate) fn compute_overlap_expiry(
    now: DateTime<Utc>,
    overlap_secs: u64,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    if overlap_secs == 0 {
        return Ok(None);
    }
    let overlap_i64 = i64::try_from(overlap_secs)
        .map_err(|_| StoreError::InvalidInput("overlap_secs exceeds i64::MAX".to_string()))?;
    let dur = ChronoDuration::try_seconds(overlap_i64)
        .ok_or_else(|| StoreError::InvalidInput("overlap_secs overflowed duration".to_string()))?;
    let expires_at = now
        .checked_add_signed(dur)
        .ok_or_else(|| StoreError::InvalidInput("overlap_secs overflowed timestamp".to_string()))?;
    Ok(Some(expires_at))
}

pub(crate) fn validate_usage_event(event: &UsageEvent) -> Result<(), StoreError> {
    if event.input_tokens < 0 {
        return Err(StoreError::InvalidInput(
            "input_tokens must be non-negative".to_string(),
        ));
    }
    if event.output_tokens < 0 {
        return Err(StoreError::InvalidInput(
            "output_tokens must be non-negative".to_string(),
        ));
    }
    if event.cached_tokens < 0 {
        return Err(StoreError::InvalidInput(
            "cached_tokens must be non-negative".to_string(),
        ));
    }
    if event.voice_usd_micros < 0 {
        return Err(StoreError::InvalidInput(
            "voice_usd_micros must be non-negative".to_string(),
        ));
    }
    if event.latency_ms < 0 {
        return Err(StoreError::InvalidInput(
            "latency_ms must be non-negative".to_string(),
        ));
    }
    Ok(())
}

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
        let computed_expiry = compute_overlap_expiry(req.now, req.overlap_secs)?;
        if let Some(ref models) = req.allowed_models {
            gateway_core::validate_model_patterns(models).map_err(StoreError::InvalidInput)?;
        }
        let validated_default_project =
            crate::postgres::PostgresStore::validate_default_project(req.default_project.as_ref())?;
        let mut inner = self.inner.write().await;

        match inner.apps.get_mut(&req.app_name) {
            Some(existing) => {
                crate::postgres::PostgresStore::validate_policy_update(
                    existing.model_policy_mode,
                    req.model_policy_mode,
                    req.allowed_models.as_deref(),
                )?;
                if req.rotate {
                    let has_active_overlap = existing.previous_token_hash.is_some()
                        && existing
                            .previous_expires_at
                            .is_some_and(|exp| exp > req.now);
                    if has_active_overlap && !req.force {
                        return Err(StoreError::Conflict(
                            "previous token overlap window is still active; pass force=true to rotate anyway"
                                .to_string(),
                        ));
                    }

                    let previous_hash = existing.current_token_hash.clone();
                    existing.current_token_hash = req.new_token_hash;
                    if let Some(expires_at) = computed_expiry {
                        existing.previous_token_hash = Some(previous_hash);
                        existing.previous_expires_at = Some(expires_at);
                    } else {
                        existing.previous_token_hash = None;
                        existing.previous_expires_at = None;
                    }
                }

                if let Some(mode) = req.model_policy_mode {
                    existing.model_policy_mode = mode;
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
                if let Some(default_project) = validated_default_project {
                    existing.default_project = default_project;
                }
                if let Some(require_explicit_project) = req.require_explicit_project {
                    existing.require_explicit_project = require_explicit_project;
                }
                if let Some(enabled) = req.enabled {
                    existing.enabled = enabled;
                }
                existing.updated_at = req.now;

                Ok(UpsertAppTokenResult {
                    created: false,
                    rotated: req.rotate,
                    metadata: existing.to_metadata(),
                })
            }
            None => {
                let record = AppTokenAuthRecord {
                    app_name: req.app_name.clone(),
                    current_token_hash: req.new_token_hash,
                    previous_token_hash: None,
                    previous_expires_at: None,
                    model_policy_mode: req.model_policy_mode.unwrap_or_default(),
                    allowed_models: req.allowed_models.unwrap_or_default(),
                    daily_token_cap: req.daily_token_cap.flatten(),
                    daily_usd_micros_cap: req.daily_usd_micros_cap.flatten(),
                    default_project: validated_default_project.flatten(),
                    require_explicit_project: req.require_explicit_project.unwrap_or(false),
                    enabled: req.enabled.unwrap_or(true),
                    created_at: req.now,
                    updated_at: req.now,
                };
                let metadata = record.to_metadata();
                inner.apps.insert(req.app_name, record);
                Ok(UpsertAppTokenResult {
                    created: true,
                    rotated: false,
                    metadata,
                })
            }
        }
    }

    async fn create_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        if let Some(ref models) = req.allowed_models {
            gateway_core::validate_model_patterns(models).map_err(StoreError::InvalidInput)?;
        }
        let validated_default_project =
            crate::postgres::PostgresStore::validate_default_project(req.default_project.as_ref())?;
        let mut inner = self.inner.write().await;
        if inner.apps.contains_key(&req.app_name) {
            return Err(StoreError::Conflict(format!(
                "app \"{}\" already exists",
                req.app_name
            )));
        }
        let record = AppTokenAuthRecord {
            app_name: req.app_name.clone(),
            current_token_hash: req.new_token_hash,
            previous_token_hash: None,
            previous_expires_at: None,
            model_policy_mode: req.model_policy_mode.unwrap_or_default(),
            allowed_models: req.allowed_models.unwrap_or_default(),
            daily_token_cap: req.daily_token_cap.flatten(),
            daily_usd_micros_cap: req.daily_usd_micros_cap.flatten(),
            default_project: validated_default_project.flatten(),
            require_explicit_project: req.require_explicit_project.unwrap_or(false),
            enabled: req.enabled.unwrap_or(true),
            created_at: req.now,
            updated_at: req.now,
        };
        let metadata = record.to_metadata();
        inner.apps.insert(req.app_name, record);
        Ok(UpsertAppTokenResult {
            created: true,
            rotated: false,
            metadata,
        })
    }

    async fn update_or_rotate_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<Option<UpsertAppTokenResult>, StoreError> {
        let computed_expiry = compute_overlap_expiry(req.now, req.overlap_secs)?;
        let validated_default_project =
            crate::postgres::PostgresStore::validate_default_project(req.default_project.as_ref())?;
        let mut inner = self.inner.write().await;
        let Some(existing) = inner.apps.get_mut(&req.app_name) else {
            return Ok(None);
        };
        crate::postgres::PostgresStore::validate_policy_update(
            existing.model_policy_mode,
            req.model_policy_mode,
            req.allowed_models.as_deref(),
        )?;
        if req.rotate {
            let has_active_overlap = existing.previous_token_hash.is_some()
                && existing
                    .previous_expires_at
                    .is_some_and(|exp| exp > req.now);
            if has_active_overlap && !req.force {
                return Err(StoreError::Conflict(
                    "previous token overlap window is still active; pass force=true to rotate anyway"
                        .to_string(),
                ));
            }
            let previous_hash = existing.current_token_hash.clone();
            existing.current_token_hash = req.new_token_hash;
            if let Some(expires_at) = computed_expiry {
                existing.previous_token_hash = Some(previous_hash);
                existing.previous_expires_at = Some(expires_at);
            } else {
                existing.previous_token_hash = None;
                existing.previous_expires_at = None;
            }
        }
        if let Some(mode) = req.model_policy_mode {
            existing.model_policy_mode = mode;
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
        if let Some(default_project) = validated_default_project {
            existing.default_project = default_project;
        }
        if let Some(require_explicit_project) = req.require_explicit_project {
            existing.require_explicit_project = require_explicit_project;
        }
        if let Some(enabled) = req.enabled {
            existing.enabled = enabled;
        }
        existing.updated_at = req.now;
        Ok(Some(UpsertAppTokenResult {
            created: false,
            rotated: req.rotate,
            metadata: existing.to_metadata(),
        }))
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
        validate_usage_event(&event)?;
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
            entry.request_count = entry.request_count.saturating_add(1);
            entry.input_tokens = entry.input_tokens.saturating_add(event.input_tokens);
            entry.output_tokens = entry.output_tokens.saturating_add(event.output_tokens);
            entry.cached_tokens = entry.cached_tokens.saturating_add(event.cached_tokens);
            entry.voice_usd_micros = entry
                .voice_usd_micros
                .saturating_add(event.voice_usd_micros);
        }

        Ok(grouped.into_values().collect())
    }
}
