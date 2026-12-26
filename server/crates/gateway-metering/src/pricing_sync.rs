use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_core::ConfigError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::pricing::{
    parse_price_entries_auto, LivePriceCatalog, PriceCatalog, PriceCatalogStatus, PriceEntry,
    DEFAULT_PRICING_REFRESH_SECS, DEFAULT_PRICING_RETRY_SECS, DEFAULT_PRICING_SOURCE_URL,
};

pub const ENV_PRICING_SOURCE_URL: &str = "GATEWAY_PRICING_SOURCE_URL";
pub const ENV_PRICING_CACHE_PATH: &str = "GATEWAY_PRICING_CACHE_PATH";
pub const ENV_PRICING_OVERLAY_PATH: &str = "GATEWAY_PRICING_OVERLAY_PATH";
pub const ENV_PRICING_REFRESH_SECS: &str = "GATEWAY_PRICING_REFRESH_SECS";

const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Configuration for [`PriceCatalogSyncer`].
#[derive(Debug, Clone)]
pub struct PriceSyncConfig {
    /// Upstream catalog URL. `None` disables remote fetches (airgapped or test environments).
    pub source_url: Option<String>,
    /// Optional disk cache file path (atomic temp-file + rename writes).
    pub cache_path: Option<PathBuf>,
    /// Optional operator overlay file (TOML or JSON) layered on top of synced prices.
    pub overlay_path: Option<PathBuf>,
    /// How often to refresh from upstream on success (default 24h).
    pub refresh_interval: Duration,
    /// How long to wait before retrying after a failed refresh (default 1h).
    pub retry_interval: Duration,
    /// HTTP timeout for upstream catalog fetches.
    pub request_timeout: Duration,
}

impl Default for PriceSyncConfig {
    fn default() -> Self {
        Self {
            source_url: Some(DEFAULT_PRICING_SOURCE_URL.to_string()),
            cache_path: None,
            overlay_path: None,
            refresh_interval: Duration::from_secs(DEFAULT_PRICING_REFRESH_SECS),
            retry_interval: Duration::from_secs(DEFAULT_PRICING_RETRY_SECS),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }
}

impl PriceSyncConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut cfg = Self::default();
        if let Some(raw) = lookup(ENV_PRICING_SOURCE_URL) {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "off" | "none" | "disabled"
                )
            {
                cfg.source_url = None;
            } else {
                cfg.source_url = Some(trimmed.to_string());
            }
        }
        if let Some(raw) = lookup(ENV_PRICING_CACHE_PATH) {
            let trimmed = raw.trim();
            cfg.cache_path = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
        }
        if let Some(raw) = lookup(ENV_PRICING_OVERLAY_PATH) {
            let trimmed = raw.trim();
            cfg.overlay_path = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
        }
        if let Some(raw) = lookup(ENV_PRICING_REFRESH_SECS) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let secs: u64 = trimmed.parse().map_err(|_| ConfigError::InvalidValue {
                    field: ENV_PRICING_REFRESH_SECS.to_string(),
                    message: "must be a positive integer number of seconds".to_string(),
                })?;
                if secs == 0 {
                    return Err(ConfigError::InvalidValue {
                        field: ENV_PRICING_REFRESH_SECS.to_string(),
                        message: "must be greater than zero".to_string(),
                    });
                }
                cfg.refresh_interval = Duration::from_secs(secs);
            }
        }
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Error)]
pub enum PriceSyncError {
    #[error("remote pricing sync is disabled")]
    Disabled,

    #[error("failed to fetch pricing catalog: {0}")]
    Fetch(String),

    #[error("upstream pricing catalog returned HTTP {0}")]
    HttpStatus(u16),

    #[error("failed to parse pricing catalog: {0}")]
    Parse(String),

    #[error("failed to apply pricing overlay: {0}")]
    Overlay(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedPriceFile {
    source_url: Option<String>,
    fetched_at: Option<DateTime<Utc>>,
    prices: Vec<PriceEntry>,
}

/// Synchronizes a [`LivePriceCatalog`] from an upstream catalog URL, optional disk cache,
/// and optional operator overlay file.
pub struct PriceCatalogSyncer {
    config: PriceSyncConfig,
    live: LivePriceCatalog,
    client: reqwest::Client,
}

impl PriceCatalogSyncer {
    pub fn new(config: PriceSyncConfig, live: LivePriceCatalog) -> Result<Self, ConfigError> {
        let client = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .build()
            .map_err(|err| ConfigError::InvalidValue {
                field: "pricing_http_client".to_string(),
                message: err.to_string(),
            })?;
        live.set_source_config(config.source_url.clone(), config.refresh_interval);
        Ok(Self {
            config,
            live,
            client,
        })
    }

    pub fn live(&self) -> &LivePriceCatalog {
        &self.live
    }

    pub fn config(&self) -> &PriceSyncConfig {
        &self.config
    }

    /// Synchronously loads the disk cache (if present) and operator overlay (if present) so
    /// gateway restarts serve cached prices immediately without blocking on the network.
    pub fn preload_from_disk(&self) -> PriceCatalogStatus {
        let mut catalog = PriceCatalog::empty();
        let mut source_url = self.config.source_url.clone();
        let mut fetched_at = None;
        let mut last_error = None;

        if let Some(cache_path) = &self.config.cache_path {
            if cache_path.exists() {
                match read_cache_file(cache_path) {
                    Ok(cached) => match catalog.clone().overlay(cached.prices) {
                        Ok(next) => {
                            catalog = next;
                            if cached.source_url.is_some() {
                                source_url = cached.source_url;
                            }
                            fetched_at = cached.fetched_at;
                        }
                        Err(err) => {
                            let msg = format!("failed to validate pricing cache: {err}");
                            tracing::warn!(path = %cache_path.display(), error = %msg, "ignoring invalid pricing cache");
                            last_error = Some(msg);
                        }
                    },
                    Err(err) => {
                        let msg = format!("failed to read pricing cache: {err}");
                        tracing::warn!(path = %cache_path.display(), error = %msg, "ignoring unreadable pricing cache");
                        last_error = Some(msg);
                    }
                }
            }
        }

        if let Some(overlay_path) = &self.config.overlay_path {
            match catalog.clone().overlay_file(overlay_path) {
                Ok(next) => {
                    catalog = next;
                }
                Err(err) => {
                    let msg = format!("failed to load pricing overlay: {err}");
                    tracing::warn!(path = %overlay_path.display(), error = %msg, "pricing overlay load failed");
                    last_error = Some(msg);
                }
            }
        }

        self.live
            .replace(catalog, source_url, fetched_at, last_error);
        self.live.status()
    }

    /// Fetches the upstream catalog, persists the raw synced entries to disk cache if configured,
    /// applies the operator overlay on top, and atomically swaps the active catalog.
    ///
    /// On failure, the last-good active catalog is retained and `last_error` is updated.
    pub async fn refresh_now(&self) -> Result<PriceCatalogStatus, PriceSyncError> {
        let Some(url) = self.config.source_url.clone() else {
            return Err(PriceSyncError::Disabled);
        };

        let result = self.fetch_and_apply(&url).await;
        if let Err(err) = &result {
            self.live.record_error(err.to_string());
        }
        result
    }

    async fn fetch_and_apply(&self, url: &str) -> Result<PriceCatalogStatus, PriceSyncError> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|err| PriceSyncError::Fetch(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(PriceSyncError::HttpStatus(status.as_u16()));
        }
        let body = response
            .text()
            .await
            .map_err(|err| PriceSyncError::Fetch(err.to_string()))?;
        let entries = parse_price_entries_auto(&body)
            .map_err(|err| PriceSyncError::Parse(err.to_string()))?;

        let mut catalog = PriceCatalog::empty()
            .overlay(entries.clone())
            .map_err(|err| PriceSyncError::Parse(err.to_string()))?;

        let now = Utc::now();

        if let Some(cache_path) = &self.config.cache_path {
            if let Err(err) = write_cache_file_atomic(cache_path, url, now, &entries) {
                tracing::warn!(
                    path = %cache_path.display(),
                    error = %err,
                    "failed to write pricing cache file; continuing with in-memory catalog"
                );
            }
        }

        if let Some(overlay_path) = &self.config.overlay_path {
            catalog = catalog
                .overlay_file(overlay_path)
                .map_err(|err| PriceSyncError::Overlay(err.to_string()))?;
        }

        self.live
            .replace(catalog, Some(url.to_string()), Some(now), None);
        let updated = self.live.status();
        tracing::info!(
            source_url = %url,
            entry_count = updated.entry_count,
            "refreshed pricing catalog from upstream"
        );
        Ok(updated)
    }

    /// Spawns a background refresh task tied to `cancel`.
    ///
    /// If the preloaded cache is fresh, waits the remaining refresh interval before the first
    /// fetch. Otherwise refreshes immediately on startup, retrying after `retry_interval` on error.
    pub fn spawn_background_loop(
        self: &std::sync::Arc<Self>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let syncer = std::sync::Arc::clone(self);
        tokio::spawn(async move {
            if syncer.config.source_url.is_none() {
                return;
            }
            let mut next_delay = initial_delay(
                syncer.live.status().fetched_at,
                syncer.config.refresh_interval,
            );
            loop {
                if !next_delay.is_zero() {
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(next_delay) => {}
                    }
                }
                if cancel.is_cancelled() {
                    break;
                }
                next_delay = match syncer.refresh_now().await {
                    Ok(_) => syncer.config.refresh_interval,
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            retry_secs = syncer.config.retry_interval.as_secs(),
                            "upstream pricing sync failed; keeping last-good catalog"
                        );
                        syncer.config.retry_interval
                    }
                };
            }
        })
    }
}

fn initial_delay(fetched_at: Option<DateTime<Utc>>, refresh_interval: Duration) -> Duration {
    let Some(fetched_at) = fetched_at else {
        return Duration::ZERO;
    };
    let elapsed = Utc::now()
        .signed_duration_since(fetched_at)
        .to_std()
        .unwrap_or(Duration::ZERO);
    refresh_interval.saturating_sub(elapsed)
}

fn read_cache_file(path: &Path) -> Result<CachedPriceFile, String> {
    let contents = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    if let Ok(cached) = serde_json::from_str::<CachedPriceFile>(&contents) {
        return Ok(cached);
    }
    let prices = parse_price_entries_auto(&contents).map_err(|err| err.to_string())?;
    Ok(CachedPriceFile {
        source_url: None,
        fetched_at: None,
        prices,
    })
}

fn write_cache_file_atomic(
    path: &Path,
    source_url: &str,
    fetched_at: DateTime<Utc>,
    prices: &[PriceEntry],
) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let payload = CachedPriceFile {
        source_url: Some(source_url.to_string()),
        fetched_at: Some(fetched_at),
        prices: prices.to_vec(),
    };
    let bytes = serde_json::to_vec(&payload)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pricing-cache.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_result = (|| -> Result<(), std::io::Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_result
}
