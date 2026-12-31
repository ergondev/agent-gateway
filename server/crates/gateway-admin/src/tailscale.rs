//! Tailscale identity resolution (`local_api`, `api`, and `header` modes).
//!
//! Security invariants:
//! - `header` mode trusts `Tailscale-User-Login` ONLY when the raw peer IP is in `trusted_proxies`.
//! - `local_api` and `api` modes resolve the client IP through `trusted_proxies` (when configured).
//! - Tagged devices (`tags` non-empty or login `tagged-devices`) are ALWAYS rejected.
//! - `api` mode caches the device directory and fails closed once the cache exceeds `max_stale_secs`.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::HeaderMap;
use gateway_core::{is_secure_auth_url, TailscaleAuthConfig, TailscaleSource};
use ipnet::IpNet;
use reqwest::redirect::Policy;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

/// Header set by `tailscale serve` identifying the authenticated tailnet user.
pub const LOGIN_HEADER: &str = "tailscale-user-login";

const LOCAL_API_TIMEOUT: Duration = Duration::from_secs(3);
const API_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LOCAL_API_RESPONSE: usize = 1 << 20;

/// Verified human tailnet user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleUser {
    pub login: String,
}

/// Error returned by Tailscale identity resolution.
#[derive(Debug, thiserror::Error)]
pub enum TailscaleError {
    #[error("tailscale identity source unavailable: {0}")]
    Unavailable(&'static str),
    #[error("tailscale identity rejected: {0}")]
    Rejected(&'static str),
}

/// Resolves a tailnet IP address to a human tailnet user.
#[async_trait]
pub trait Whois: Send + Sync + 'static {
    async fn whois(&self, client: IpAddr) -> Result<Option<TailscaleUser>, TailscaleError>;
}

/// `whois` over the `tailscaled` Unix socket (`/localapi/v0/whois`).
#[derive(Debug, Clone)]
pub struct LocalApiWhois {
    socket: PathBuf,
}

impl LocalApiWhois {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[derive(Deserialize)]
struct WhoisReply {
    #[serde(rename = "UserProfile")]
    user: Option<WhoisUserProfile>,
    #[serde(rename = "Node")]
    node: Option<WhoisNode>,
}

#[derive(Deserialize)]
struct WhoisUserProfile {
    #[serde(rename = "LoginName")]
    login: String,
}

#[derive(Deserialize)]
struct WhoisNode {
    #[serde(default, rename = "Tags")]
    tags: Vec<String>,
}

fn whois_path(client: IpAddr) -> String {
    let addr = SocketAddr::new(client, 0).to_string();
    let escaped: String = addr
        .chars()
        .map(|c| match c {
            '0'..='9' | 'a'..='f' | 'A'..='F' | '.' | ':' => c.to_string(),
            '[' => "%5B".to_string(),
            ']' => "%5D".to_string(),
            _ => "%3F".to_string(),
        })
        .collect();
    format!("/localapi/v0/whois?addr={escaped}")
}

fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&body[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(body.get(..size)?);
        body = body.get(size + 2..)?;
    }
}

fn parse_http_response(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let chunked = lines.any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    Some((
        status,
        if chunked {
            dechunk(body)?
        } else {
            body.to_vec()
        },
    ))
}

#[async_trait]
impl Whois for LocalApiWhois {
    async fn whois(&self, client: IpAddr) -> Result<Option<TailscaleUser>, TailscaleError> {
        let exchange = async {
            let mut stream = UnixStream::connect(&self.socket)
                .await
                .map_err(|_| TailscaleError::Unavailable("tailscaled socket"))?;
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
                whois_path(client.to_canonical())
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|_| TailscaleError::Unavailable("tailscaled write"))?;
            let mut raw = Vec::new();
            (&mut stream)
                .take(MAX_LOCAL_API_RESPONSE as u64)
                .read_to_end(&mut raw)
                .await
                .map_err(|_| TailscaleError::Unavailable("tailscaled read"))?;
            Ok::<_, TailscaleError>(raw)
        };
        let raw = tokio::time::timeout(LOCAL_API_TIMEOUT, exchange)
            .await
            .map_err(|_| TailscaleError::Unavailable("tailscaled timeout"))??;
        let (status, body) =
            parse_http_response(&raw).ok_or(TailscaleError::Unavailable("tailscaled response"))?;
        match status {
            200 => {}
            400 | 404 | 500 => return Ok(None),
            _ => return Err(TailscaleError::Unavailable("tailscaled status")),
        }
        let reply: WhoisReply = serde_json::from_slice(&body)
            .map_err(|_| TailscaleError::Unavailable("tailscaled json"))?;
        let has_tags = reply
            .node
            .as_ref()
            .is_some_and(|n| n.tags.iter().any(|t| !t.trim().is_empty()));
        if has_tags {
            return Ok(None);
        }
        Ok(reply
            .user
            .map(|u| u.login.trim().to_ascii_lowercase())
            .filter(|login| !login.is_empty() && login != "tagged-devices")
            .map(|login| TailscaleUser { login }))
    }
}

/// Device directory fetched via Tailscale OAuth (`devices:read`) API.
#[async_trait]
pub trait DeviceDirectory: Send + Sync + 'static {
    async fn fetch_devices(&self)
        -> Result<HashMap<IpAddr, Option<TailscaleUser>>, TailscaleError>;
}

#[derive(Deserialize)]
struct ApiTokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct ApiDevicesResponse {
    #[serde(default)]
    devices: Vec<ApiDevice>,
}

#[derive(Deserialize)]
struct ApiDevice {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    user: String,
    #[serde(default)]
    tags: Vec<String>,
}

/// Live Tailscale HTTP API directory using OAuth client credentials.
pub struct ApiDirectory {
    base_url: String,
    tailnet: String,
    client_id: String,
    client_secret: String,
    http: reqwest::Client,
}

impl fmt::Debug for ApiDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiDirectory")
            .field("base_url", &self.base_url)
            .field("tailnet", &self.tailnet)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .finish()
    }
}

impl ApiDirectory {
    pub fn new(
        base_url: &str,
        tailnet: &str,
        client_id: String,
        client_secret: String,
    ) -> Result<Self, TailscaleError> {
        if !is_secure_auth_url(base_url) {
            return Err(TailscaleError::Unavailable("insecure tailscale api url"));
        }
        let http = reqwest::ClientBuilder::new()
            .redirect(Policy::none())
            .timeout(API_TIMEOUT)
            .build()
            .map_err(|_| TailscaleError::Unavailable("http client init"))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            tailnet: tailnet.trim().to_string(),
            client_id,
            client_secret,
            http,
        })
    }
}

#[async_trait]
impl DeviceDirectory for ApiDirectory {
    async fn fetch_devices(
        &self,
    ) -> Result<HashMap<IpAddr, Option<TailscaleUser>>, TailscaleError> {
        let token_url = format!("{}/api/v2/oauth/token", self.base_url);
        let token_resp = self
            .http
            .post(&token_url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("scope", "devices:core:read"),
            ])
            .send()
            .await
            .map_err(|_| TailscaleError::Unavailable("tailscale oauth token"))?;
        if !token_resp.status().is_success() {
            return Err(TailscaleError::Unavailable("tailscale oauth status"));
        }
        let token: ApiTokenResponse = token_resp
            .json()
            .await
            .map_err(|_| TailscaleError::Unavailable("tailscale oauth json"))?;

        let devices_url = format!("{}/api/v2/tailnet/{}/devices", self.base_url, self.tailnet);
        let dev_resp = self
            .http
            .get(&devices_url)
            .bearer_auth(&token.access_token)
            .send()
            .await
            .map_err(|_| TailscaleError::Unavailable("tailscale devices"))?;
        if !dev_resp.status().is_success() {
            return Err(TailscaleError::Unavailable("tailscale devices status"));
        }
        let body: ApiDevicesResponse = dev_resp
            .json()
            .await
            .map_err(|_| TailscaleError::Unavailable("tailscale devices json"))?;

        let mut map = HashMap::new();
        for dev in body.devices {
            let tagged = dev.tags.iter().any(|t| !t.trim().is_empty());
            let login = dev.user.trim().to_ascii_lowercase();
            let user = if tagged || login.is_empty() || login == "tagged-devices" {
                None
            } else {
                Some(TailscaleUser { login })
            };
            for raw_ip in dev.addresses {
                if let Ok(ip) = raw_ip.trim().parse::<IpAddr>() {
                    map.insert(ip.to_canonical(), user.clone());
                }
            }
        }
        Ok(map)
    }
}

const DEFAULT_FAILURE_BACKOFF: Duration = Duration::from_secs(5);

struct CachedState {
    entries: HashMap<IpAddr, Option<TailscaleUser>>,
    fetched_at: Instant,
}

#[derive(Default)]
struct DirectoryState {
    cached: Option<CachedState>,
    last_failure: Option<Instant>,
}

/// Caching wrapper around [`DeviceDirectory`] that serializes upstream refreshes, backs off
/// after failures, and fails closed past `max_stale`.
pub struct CachedDirectory {
    inner: Arc<dyn DeviceDirectory>,
    cache_ttl: Duration,
    max_stale: Duration,
    failure_backoff: Duration,
    state: Mutex<DirectoryState>,
    refresh_lock: Mutex<()>,
}

impl CachedDirectory {
    pub fn new(inner: Arc<dyn DeviceDirectory>, cache_ttl: Duration, max_stale: Duration) -> Self {
        Self {
            inner,
            cache_ttl,
            max_stale: max_stale.max(cache_ttl),
            failure_backoff: DEFAULT_FAILURE_BACKOFF,
            state: Mutex::new(DirectoryState::default()),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Override the post-failure refresh backoff duration (primarily for tests).
    pub fn with_failure_backoff(mut self, backoff: Duration) -> Self {
        self.failure_backoff = backoff;
        self
    }

    fn lookup_if_fresh_or_backing_off(
        &self,
        state: &DirectoryState,
        client: IpAddr,
    ) -> Option<Result<Option<TailscaleUser>, TailscaleError>> {
        if let Some(cached) = state.cached.as_ref() {
            if cached.fetched_at.elapsed() < self.cache_ttl {
                return Some(Ok(cached
                    .entries
                    .get(&client.to_canonical())
                    .cloned()
                    .flatten()));
            }
        }
        if let Some(failed_at) = state.last_failure {
            if failed_at.elapsed() < self.failure_backoff {
                if let Some(cached) = state.cached.as_ref() {
                    if cached.fetched_at.elapsed() < self.max_stale {
                        return Some(Ok(cached
                            .entries
                            .get(&client.to_canonical())
                            .cloned()
                            .flatten()));
                    }
                }
                return Some(Err(TailscaleError::Unavailable(
                    "tailscale directory refresh backing off after recent failure",
                )));
            }
        }
        None
    }
}

#[async_trait]
impl Whois for CachedDirectory {
    async fn whois(&self, client: IpAddr) -> Result<Option<TailscaleUser>, TailscaleError> {
        // Fast path: check fresh cache or active failure backoff without touching refresh_lock.
        {
            let guard = self.state.lock().await;
            if let Some(res) = self.lookup_if_fresh_or_backing_off(&guard, client) {
                return res;
            }
        }

        // Single-flight refresh: only one task refreshes upstream at a time, while state lock
        // remains free for fast-path readers.
        let _refresh_guard = self.refresh_lock.lock().await;
        {
            let guard = self.state.lock().await;
            if let Some(res) = self.lookup_if_fresh_or_backing_off(&guard, client) {
                return res;
            }
        }

        match self.inner.fetch_devices().await {
            Ok(entries) => {
                let result = entries.get(&client.to_canonical()).cloned().flatten();
                let mut guard = self.state.lock().await;
                guard.cached = Some(CachedState {
                    entries,
                    fetched_at: Instant::now(),
                });
                guard.last_failure = None;
                Ok(result)
            }
            Err(err) => {
                let mut guard = self.state.lock().await;
                guard.last_failure = Some(Instant::now());
                match guard.cached.as_ref() {
                    Some(c) if c.fetched_at.elapsed() < self.max_stale => {
                        tracing::warn!(
                            "tailscale directory refresh failed; serving stale cache within max_stale"
                        );
                        Ok(c.entries.get(&client.to_canonical()).cloned().flatten())
                    }
                    _ => Err(err),
                }
            }
        }
    }
}

/// Strictly resolve the client IP from a TCP peer and `X-Forwarded-For` headers when `peer_ip`
/// matches `trusted_proxies`. Joins all `X-Forwarded-For` header lines, counts hops over raw
/// comma-separated entries from the right, and never falls back to the proxy's own IP.
///
/// When `reject_untrusted_xff` is true, an `X-Forwarded-For` header arriving from a peer NOT in
/// `trusted_proxies` is rejected rather than authenticating the peer itself.
pub(crate) fn resolve_client_ip_from_headers(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpNet],
    forwarded_hops: u32,
    reject_untrusted_xff: bool,
) -> Result<IpAddr, &'static str> {
    let canonical = peer_ip.to_canonical();
    let is_trusted = trusted_proxies.iter().any(|net| net.contains(&canonical));
    if !is_trusted {
        if reject_untrusted_xff && headers.contains_key("x-forwarded-for") {
            return Err("unexpected x-forwarded-for header from untrusted peer");
        }
        return Ok(canonical);
    }
    if forwarded_hops == 0 {
        return Err("trusted proxy requires forwarded_hops >= 1");
    }
    let mut raw_entries: Vec<&str> = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        let line = val.to_str().map_err(|_| "invalid x-forwarded-for header")?;
        for entry in line.split(',') {
            raw_entries.push(entry.trim());
        }
    }
    let hops = forwarded_hops as usize;
    if raw_entries.len() < hops {
        return Err("missing or insufficient x-forwarded-for entries from trusted proxy");
    }
    let selected = raw_entries[raw_entries.len() - hops];
    let parsed = selected
        .parse::<IpAddr>()
        .map_err(|_| "unparsable client ip in x-forwarded-for header")?;
    Ok(parsed.to_canonical())
}

/// Runtime Tailscale authenticator supporting `local_api`, `api`, and `header` modes.
pub struct TailscaleAuth {
    pub source: TailscaleSource,
    pub tailnet: String,
    pub automatic_entry: bool,
    trusted_proxies: Vec<IpNet>,
    forwarded_hops: u32,
    whois: Arc<dyn Whois>,
}

impl fmt::Debug for TailscaleAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TailscaleAuth")
            .field("source", &self.source)
            .field("tailnet", &self.tailnet)
            .field("automatic_entry", &self.automatic_entry)
            .finish()
    }
}

impl TailscaleAuth {
    pub fn from_config(
        config: &TailscaleAuthConfig,
        trusted_proxies: Vec<IpNet>,
        oauth_client_id: Option<String>,
        oauth_client_secret: Option<String>,
    ) -> Result<Self, TailscaleError> {
        let whois: Arc<dyn Whois> = match config.source {
            TailscaleSource::LocalApi | TailscaleSource::Header => {
                Arc::new(LocalApiWhois::new(config.effective_socket()))
            }
            TailscaleSource::Api => {
                let (Some(id), Some(secret)) = (
                    oauth_client_id.filter(|s| !s.is_empty()),
                    oauth_client_secret.filter(|s| !s.is_empty()),
                ) else {
                    return Err(TailscaleError::Unavailable(
                        "missing tailscale oauth credentials",
                    ));
                };
                let dir = Arc::new(ApiDirectory::new(
                    config.effective_api_base_url(),
                    &config.tailnet,
                    id,
                    secret,
                )?);
                Arc::new(CachedDirectory::new(
                    dir,
                    Duration::from_secs(config.effective_cache_ttl_secs()),
                    Duration::from_secs(config.effective_max_stale_secs()),
                ))
            }
        };
        Ok(Self::with_whois(config, trusted_proxies, whois))
    }

    pub fn with_whois(
        config: &TailscaleAuthConfig,
        trusted_proxies: Vec<IpNet>,
        whois: Arc<dyn Whois>,
    ) -> Self {
        Self {
            source: config.source,
            tailnet: config.tailnet.trim().to_ascii_lowercase(),
            automatic_entry: config.automatic_entry,
            trusted_proxies,
            forwarded_hops: config.forwarded_hops.unwrap_or(0),
            whois,
        }
    }

    fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.trusted_proxies
            .iter()
            .any(|net| net.contains(&canonical))
    }

    fn resolve_client_ip(
        &self,
        peer_ip: IpAddr,
        headers: &HeaderMap,
    ) -> Result<IpAddr, TailscaleError> {
        resolve_client_ip_from_headers(
            peer_ip,
            headers,
            &self.trusted_proxies,
            self.forwarded_hops,
            true,
        )
        .map_err(TailscaleError::Rejected)
    }

    /// Resolve the authenticated Tailscale login (lowercase) for the incoming request.
    pub async fn authenticate(
        &self,
        peer_ip: Option<IpAddr>,
        headers: &HeaderMap,
    ) -> Result<TailscaleUser, TailscaleError> {
        let peer = peer_ip.ok_or(TailscaleError::Rejected("missing peer address"))?;
        match self.source {
            TailscaleSource::Header => {
                // Header mode strictly checks the RAW peer IP, never X-Forwarded-For.
                if !self.is_trusted_proxy(peer) {
                    return Err(TailscaleError::Rejected("untrusted proxy peer"));
                }
                let mut values = headers.get_all(LOGIN_HEADER).iter();
                let first = values
                    .next()
                    .ok_or(TailscaleError::Rejected("missing tailscale user header"))?;
                if values.next().is_some() {
                    return Err(TailscaleError::Rejected("duplicate tailscale user header"));
                }
                let raw = first
                    .to_str()
                    .ok()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .ok_or(TailscaleError::Rejected("missing tailscale user header"))?;
                if raw == "tagged-devices" || raw.starts_with("tag:") {
                    return Err(TailscaleError::Rejected("tagged devices are not allowed"));
                }
                Ok(TailscaleUser { login: raw })
            }
            TailscaleSource::LocalApi | TailscaleSource::Api => {
                let client_ip = self.resolve_client_ip(peer, headers)?;
                self.whois
                    .whois(client_ip)
                    .await?
                    .filter(|u| {
                        let l = u.login.trim().to_ascii_lowercase();
                        !l.is_empty() && l != "tagged-devices" && !l.starts_with("tag:")
                    })
                    .map(|u| TailscaleUser {
                        login: u.login.trim().to_ascii_lowercase(),
                    })
                    .ok_or(TailscaleError::Rejected("unknown or tagged tailscale peer"))
            }
        }
    }
}
