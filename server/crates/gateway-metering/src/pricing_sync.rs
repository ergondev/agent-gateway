use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use gateway_core::{
    address_scope, check_upstream_url, is_localhost_name, is_metadata_hostname, AddressScope,
    ConfigError,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::pricing::{
    parse_price_entries_auto, LivePriceCatalog, PriceCatalog, PriceCatalogStatus, PriceEntry,
    DEFAULT_PRICING_REFRESH_SECS, DEFAULT_PRICING_RETRY_SECS, DEFAULT_PRICING_SOURCE_URL,
};

pub const ENV_PRICING_SOURCE_URL: &str = "GATEWAY_PRICING_SOURCE_URL";
pub const ENV_PRICING_CACHE_PATH: &str = "GATEWAY_PRICING_CACHE_PATH";
pub const ENV_PRICING_OVERLAY_PATH: &str = "GATEWAY_PRICING_OVERLAY_PATH";
pub const ENV_PRICING_REFRESH_SECS: &str = "GATEWAY_PRICING_REFRESH_SECS";

const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
/// Maximum allowed upstream catalog response size (32 MiB).
pub const DEFAULT_MAX_CATALOG_BYTES: usize = 32 * 1024 * 1024;
/// Default cooldown between manual admin refreshes (10 seconds).
pub const DEFAULT_MANUAL_REFRESH_COOLDOWN_SECS: u64 = 10;
/// Minimum entry count in the previous catalog before the >50% drop guard engages.
const SHRINK_GUARD_MIN_PREV_ENTRIES: usize = 10;

/// Fast exponential backoff steps while the active catalog is still empty on cold start.
const EMPTY_BACKOFF_SECS: &[u64] = &[5, 15, 30, 60, 120, 300];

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
    /// How long to wait before retrying after a failed refresh once a catalog is loaded (default 1h).
    pub retry_interval: Duration,
    /// HTTP timeout for upstream catalog fetches.
    pub request_timeout: Duration,
    /// Maximum allowed response body size in bytes (default 32 MiB).
    pub max_response_bytes: usize,
    /// Minimum cooldown between manual refresh calls (default 10s).
    pub manual_refresh_cooldown: Duration,
    /// Test-only escape hatch allowing plain `http://` and loopback/private hosts.
    pub allow_local_url_for_tests: bool,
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
            max_response_bytes: DEFAULT_MAX_CATALOG_BYTES,
            manual_refresh_cooldown: Duration::from_secs(DEFAULT_MANUAL_REFRESH_COOLDOWN_SECS),
            allow_local_url_for_tests: false,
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
                validate_pricing_source_url(trimmed, false)?;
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

/// Validates the configured pricing catalog URL against SSRF, insecure schemes, and embedded
/// credentials.
pub fn validate_pricing_source_url(raw: &str, allow_local: bool) -> Result<Url, ConfigError> {
    let url = check_upstream_url(raw, allow_local).map_err(|err| ConfigError::InvalidValue {
        field: ENV_PRICING_SOURCE_URL.to_string(),
        message: err.to_string(),
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::InvalidValue {
            field: ENV_PRICING_SOURCE_URL.to_string(),
            message: "pricing source URL must not contain embedded credentials".to_string(),
        });
    }
    Ok(url)
}

/// Strips credentials, query parameters, and fragments from a URL before returning it in status
/// responses or writing it to logs.
pub fn redact_source_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => "<redacted>".to_string(),
    }
}

/// DNS resolver that refuses forbidden/internal addresses at connect time to prevent DNS rebinding
/// and SSRF.
#[derive(Debug, Clone, Copy)]
struct PricingSsrfResolver {
    widest_scope: AddressScope,
}

impl PricingSsrfResolver {
    fn new(allow_local: bool) -> Self {
        Self {
            widest_scope: if allow_local {
                AddressScope::Internal
            } else {
                AddressScope::Public
            },
        }
    }

    async fn lookup(self, host: &str) -> std::io::Result<Vec<SocketAddr>> {
        let refused = |what: String| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("SSRF protection refused {what}"),
            )
        };
        if is_metadata_hostname(host) {
            return Err(refused(format!("the metadata host \"{host}\"")));
        }
        let addresses: Vec<SocketAddr> = if is_localhost_name(host) {
            [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
            .map(|ip| SocketAddr::new(ip, 0))
            .to_vec()
        } else {
            tokio::net::lookup_host((host, 0)).await?.collect()
        };
        match addresses
            .iter()
            .find(|address| address_scope(address.ip()) > self.widest_scope)
        {
            Some(address) => Err(refused(format!("{} for host \"{host}\"", address.ip()))),
            None => Ok(addresses),
        }
    }
}

impl Resolve for PricingSsrfResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = *self;
        Box::pin(async move {
            let addresses = resolver.lookup(name.as_str()).await?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

#[derive(Debug, Clone, Error)]
pub enum PriceSyncError {
    #[error("remote pricing sync is disabled")]
    Disabled,

    #[error("pricing refresh is cooling down; retry after {retry_after_secs}s")]
    Cooldown { retry_after_secs: u64 },

    #[error("failed to fetch pricing catalog: {0}")]
    Fetch(String),

    #[error("upstream pricing catalog returned HTTP {0}")]
    HttpStatus(u16),

    #[error("upstream pricing catalog exceeded maximum response size of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },

    #[error("failed to parse pricing catalog: {0}")]
    Parse(String),

    #[error("rejected upstream pricing catalog: {0}")]
    Rejected(String),

    #[error("failed to apply pricing overlay: {0}")]
    Overlay(String),
}

impl PriceSyncError {
    /// Returns a fixed, sanitized error description safe to expose in admin status responses
    /// without leaking URLs, filesystem paths, or raw upstream response bodies.
    pub fn public_message(&self) -> String {
        match self {
            Self::Disabled => "remote pricing sync is disabled".to_string(),
            Self::Cooldown { retry_after_secs } => {
                format!("pricing refresh is cooling down; retry after {retry_after_secs}s")
            }
            Self::Fetch(_) => "failed to fetch upstream pricing catalog".to_string(),
            Self::HttpStatus(code) => format!("upstream pricing catalog returned HTTP {code}"),
            Self::ResponseTooLarge { max_bytes } => {
                format!("upstream pricing catalog exceeded maximum size ({max_bytes} bytes)")
            }
            Self::Parse(_) => "failed to parse upstream pricing catalog".to_string(),
            Self::Rejected(_) => {
                "upstream pricing catalog failed integrity validation; kept last-good catalog"
                    .to_string()
            }
            Self::Overlay(_) => "failed to apply configured pricing overlay".to_string(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedPriceFile {
    source_url: Option<String>,
    /// SHA-256 hex digest of the full raw `source_url` (including query parameters) so query-only
    /// source changes trigger an immediate refresh without persisting raw query secrets on disk.
    #[serde(default)]
    source_url_sha256: Option<String>,
    fetched_at: Option<DateTime<Utc>>,
    prices: Vec<PriceEntry>,
}

fn hash_source_url(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Synchronizes a [`LivePriceCatalog`] from an upstream catalog URL, optional disk cache,
/// and optional operator overlay file.
pub struct PriceCatalogSyncer {
    config: PriceSyncConfig,
    redacted_source_url: Option<String>,
    source_url_sha256: Option<String>,
    live: LivePriceCatalog,
    client: reqwest::Client,
    /// Serializes refreshes so concurrent callers cannot race or overwrite newer catalogs.
    refresh_lock: AsyncMutex<()>,
    /// Tracks the last completed manual refresh for cooldown enforcement.
    last_manual_refresh: Mutex<Option<Instant>>,
    /// True when the preloaded disk cache came from a different `source_url` than configured.
    cache_source_mismatch: Mutex<bool>,
    /// Last-good raw upstream entry count (excluding operator overlay) for shrink-guard checks.
    last_upstream_entry_count: Mutex<usize>,
}

impl PriceCatalogSyncer {
    pub fn new(config: PriceSyncConfig, live: LivePriceCatalog) -> Result<Self, ConfigError> {
        if let Some(raw_url) = &config.source_url {
            validate_pricing_source_url(raw_url, config.allow_local_url_for_tests)?;
        }
        let redacted_source_url = config.source_url.as_deref().map(redact_source_url);
        let source_url_sha256 = config.source_url.as_deref().map(hash_source_url);
        let connect_timeout = config
            .request_timeout
            .min(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS));
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(!config.allow_local_url_for_tests)
            .dns_resolver(Arc::new(PricingSsrfResolver::new(
                config.allow_local_url_for_tests,
            )))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(config.request_timeout)
            .build()
            .map_err(|err| ConfigError::InvalidValue {
                field: "pricing_http_client".to_string(),
                message: err.to_string(),
            })?;
        live.set_source_config(redacted_source_url.clone(), config.refresh_interval);
        Ok(Self {
            config,
            redacted_source_url,
            source_url_sha256,
            live,
            client,
            refresh_lock: AsyncMutex::new(()),
            last_manual_refresh: Mutex::new(None),
            cache_source_mismatch: Mutex::new(false),
            last_upstream_entry_count: Mutex::new(0),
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
    ///
    /// Fails closed (returns `Err`) if an operator explicitly configured `overlay_path` and it
    /// cannot be read or parsed.
    pub fn preload_from_disk(&self) -> Result<PriceCatalogStatus, ConfigError> {
        let mut catalog = PriceCatalog::empty();
        let mut source_url = self.redacted_source_url.clone();
        let mut fetched_at = None;
        let mut last_error = None;
        let mut source_mismatch = false;
        let mut preloaded_upstream_count = 0usize;

        if let Some(cache_path) = &self.config.cache_path {
            if cache_path.exists() {
                match read_cache_file(cache_path) {
                    Ok(cached) => {
                        let cached_redacted = cached.source_url.as_deref().map(redact_source_url);
                        if let Some(configured) = &self.redacted_source_url {
                            let hash_matches = match (
                                cached.source_url_sha256.as_deref(),
                                self.source_url_sha256.as_deref(),
                            ) {
                                (Some(cached_hash), Some(configured_hash)) => {
                                    cached_hash == configured_hash
                                }
                                // Legacy cache without hash: match only if redacted URLs match AND
                                // configured URL has no query/fragment stripped during redaction.
                                (None, _) => {
                                    cached_redacted.as_deref() == Some(configured.as_str())
                                        && self.config.source_url.as_deref()
                                            == Some(configured.as_str())
                                }
                                _ => false,
                            };
                            if !hash_matches {
                                source_mismatch = true;
                                tracing::info!(
                                    cached_source = ?cached_redacted,
                                    configured_source = %configured,
                                    "pricing cache source_url differs from configured source_url; forcing immediate refresh"
                                );
                            }
                        }
                        if cached.prices.is_empty() {
                            tracing::warn!(
                                path = %cache_path.display(),
                                "ignoring empty pricing cache"
                            );
                        } else {
                            let cached_len = cached.prices.len();
                            match catalog.clone().overlay(cached.prices) {
                                Ok(next) => {
                                    catalog = next;
                                    if source_mismatch {
                                        // Keep the cached prices active until the new source loads,
                                        // but clear `fetched_at` so status reports stale and the
                                        // background loop refreshes immediately, and leave
                                        // `preloaded_upstream_count` at 0 so switching to a smaller
                                        // catalog is not blocked by the shrink guard.
                                        fetched_at = None;
                                    } else {
                                        if source_url.is_none() {
                                            source_url = cached_redacted;
                                        }
                                        fetched_at = cached.fetched_at;
                                        preloaded_upstream_count = cached_len;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        path = %cache_path.display(),
                                        error = %err,
                                        "ignoring invalid pricing cache"
                                    );
                                    last_error =
                                        Some("failed to validate pricing cache".to_string());
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %cache_path.display(),
                            error = %err,
                            "ignoring unreadable pricing cache"
                        );
                        last_error = Some("failed to read pricing cache".to_string());
                    }
                }
            }
        }

        if let Some(overlay_path) = &self.config.overlay_path {
            catalog = catalog.overlay_file(overlay_path)?;
        }

        *self
            .cache_source_mismatch
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = source_mismatch;
        *self
            .last_upstream_entry_count
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = preloaded_upstream_count;
        self.live
            .replace(catalog, source_url, fetched_at, last_error);
        Ok(self.live.status())
    }

    /// Fetches the upstream catalog, persists the raw synced entries to disk cache if configured,
    /// applies the operator overlay on top, and atomically swaps the active catalog.
    ///
    /// Serialized by an internal async mutex so concurrent calls cannot race.
    /// On failure, the last-good active catalog is retained and a sanitized `last_error` is recorded.
    pub async fn refresh_now(&self) -> Result<PriceCatalogStatus, PriceSyncError> {
        self.refresh_inner(false).await
    }

    /// Manual admin refresh entry point: enforces single-flight serialization and the configured
    /// cooldown window (`manual_refresh_cooldown`).
    pub async fn refresh_manual(&self) -> Result<PriceCatalogStatus, PriceSyncError> {
        self.refresh_inner(true).await
    }

    async fn refresh_inner(
        &self,
        enforce_cooldown: bool,
    ) -> Result<PriceCatalogStatus, PriceSyncError> {
        let Some(url) = self.config.source_url.clone() else {
            return Err(PriceSyncError::Disabled);
        };

        let _guard = self.refresh_lock.lock().await;

        if enforce_cooldown && !self.config.manual_refresh_cooldown.is_zero() {
            let last = *self
                .last_manual_refresh
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = last {
                let elapsed = prev.elapsed();
                if elapsed < self.config.manual_refresh_cooldown {
                    let remaining = self.config.manual_refresh_cooldown.saturating_sub(elapsed);
                    let retry_after_secs = (remaining.as_millis().div_ceil(1000) as u64).max(1);
                    return Err(PriceSyncError::Cooldown { retry_after_secs });
                }
            }
        }

        let result = self.fetch_and_apply(&url).await;
        if enforce_cooldown {
            *self
                .last_manual_refresh
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        }
        if let Err(err) = &result {
            let redacted = redact_source_url(&url);
            tracing::error!(
                source_url = %redacted,
                error = %err,
                "upstream pricing catalog refresh failed"
            );
            self.live.record_error(err.public_message());
        }
        result
    }

    async fn fetch_and_apply(&self, url: &str) -> Result<PriceCatalogStatus, PriceSyncError> {
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|err| PriceSyncError::Fetch(err.without_url().to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(PriceSyncError::HttpStatus(status.as_u16()));
        }

        let max_bytes = self.config.max_response_bytes;
        if let Some(content_len) = response.content_length() {
            if content_len > max_bytes as u64 {
                return Err(PriceSyncError::ResponseTooLarge { max_bytes });
            }
        }

        let mut raw_bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| PriceSyncError::Fetch(err.without_url().to_string()))?
        {
            if raw_bytes.len().saturating_add(chunk.len()) > max_bytes {
                return Err(PriceSyncError::ResponseTooLarge { max_bytes });
            }
            raw_bytes.extend_from_slice(&chunk);
        }

        let body = String::from_utf8(raw_bytes)
            .map_err(|err| PriceSyncError::Parse(format!("invalid UTF-8: {err}")))?;

        // Offload multi-megabyte JSON parsing to a blocking worker thread (L3).
        let entries = tokio::task::spawn_blocking(move || parse_price_entries_auto(&body))
            .await
            .map_err(|err| PriceSyncError::Parse(format!("parse task failed: {err}")))?
            .map_err(|err| PriceSyncError::Parse(err.to_string()))?;

        // H1: Reject empty catalogs and unexpected large drops against the last-good raw upstream
        // catalog (excluding operator overlay entries, and bypassed on a source_url switch).
        if entries.is_empty() {
            return Err(PriceSyncError::Rejected(
                "upstream catalog contained zero valid price entries".to_string(),
            ));
        }
        let source_mismatch = *self
            .cache_source_mismatch
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_count = *self
            .last_upstream_entry_count
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !source_mismatch
            && prev_count >= SHRINK_GUARD_MIN_PREV_ENTRIES
            && entries.len() * 2 < prev_count
        {
            return Err(PriceSyncError::Rejected(format!(
                "upstream catalog shrank unexpectedly from {prev_count} to {} entries",
                entries.len()
            )));
        }
        let upstream_count = entries.len();

        let now = Utc::now();
        let redacted_url = redact_source_url(url);
        let source_hash = hash_source_url(url);
        let cache_path = self.config.cache_path.clone();
        let overlay_path = self.config.overlay_path.clone();
        let cache_url = redacted_url.clone();

        // Offload catalog validation, overlay validation, and atomic cache write + fsync to a
        // blocking worker thread (L3). Validate the overlay BEFORE writing the disk cache so a
        // broken overlay cannot replace the last-good cached file (M4).
        let catalog =
            tokio::task::spawn_blocking(move || -> Result<PriceCatalog, PriceSyncError> {
                let mut catalog = PriceCatalog::empty()
                    .overlay(entries.clone())
                    .map_err(|err| PriceSyncError::Parse(err.to_string()))?;

                if let Some(overlay_path) = overlay_path {
                    catalog = catalog
                        .overlay_file(&overlay_path)
                        .map_err(|err| PriceSyncError::Overlay(err.to_string()))?;
                }

                if let Some(cache_path) = cache_path {
                    if let Err(err) = write_cache_file_atomic(
                        &cache_path,
                        &cache_url,
                        &source_hash,
                        now,
                        &entries,
                    ) {
                        tracing::warn!(
                            path = %cache_path.display(),
                            error = %err,
                            "failed to write pricing cache file; continuing with in-memory catalog"
                        );
                    }
                }

                Ok(catalog)
            })
            .await
            .map_err(|err| PriceSyncError::Parse(format!("apply task failed: {err}")))??;

        *self
            .cache_source_mismatch
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = false;
        *self
            .last_upstream_entry_count
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = upstream_count;
        self.live
            .replace(catalog, Some(redacted_url.clone()), Some(now), None);
        let updated = self.live.status();
        tracing::info!(
            source_url = %redacted_url,
            entry_count = updated.entry_count,
            "refreshed pricing catalog from upstream"
        );
        Ok(updated)
    }

    /// Spawns a background refresh task tied to `cancel`.
    ///
    /// If the preloaded cache is fresh and matches the configured `source_url`, waits the remaining
    /// refresh interval before the first fetch. Otherwise refreshes immediately on startup, using
    /// fast exponential backoff while the catalog is empty and `retry_interval` once loaded.
    pub fn spawn_background_loop(
        self: &Arc<Self>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let syncer = Arc::clone(self);
        tokio::spawn(async move {
            if syncer.config.source_url.is_none() {
                return;
            }
            let force_immediate = *syncer
                .cache_source_mismatch
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let initial_status = syncer.live.status();
            let mut next_delay = if force_immediate || initial_status.fetched_at.is_none() {
                Duration::ZERO
            } else {
                initial_delay(initial_status.fetched_at, syncer.config.refresh_interval)
            };
            let mut empty_failures: usize = 0;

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
                let outcome = tokio::select! {
                    () = cancel.cancelled() => break,
                    res = syncer.refresh_now() => res,
                };
                next_delay = match outcome {
                    Ok(_) => {
                        empty_failures = 0;
                        syncer.config.refresh_interval
                    }
                    Err(err) => {
                        let delay = if syncer.live.status().fetched_at.is_none() {
                            let step = empty_backoff_delay(empty_failures);
                            empty_failures = empty_failures.saturating_add(1);
                            step.min(syncer.config.retry_interval)
                        } else {
                            syncer.config.retry_interval
                        };
                        tracing::warn!(
                            error = %err,
                            retry_secs = delay.as_secs(),
                            "upstream pricing sync failed; keeping last-good catalog"
                        );
                        delay
                    }
                };
            }
        })
    }
}

pub(crate) fn empty_backoff_delay(failure_index: usize) -> Duration {
    let idx = failure_index.min(EMPTY_BACKOFF_SECS.len() - 1);
    Duration::from_secs(EMPTY_BACKOFF_SECS[idx])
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
        source_url_sha256: None,
        fetched_at: None,
        prices,
    })
}

fn write_cache_file_atomic(
    path: &Path,
    source_url: &str,
    source_url_sha256: &str,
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
        source_url_sha256: Some(source_url_sha256.to_string()),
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
