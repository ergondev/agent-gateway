//! Standard S3-compatible HTTP client with AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
//!
//! Designed for S3-compatible object stores (MinIO, Garage, AWS S3, and similar engines) without
//! pulling in the full AWS SDK dependency tree. Credentials and presigned query parameters are
//! never logged; every `reqwest::Error` is stripped via `.without_url()`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST};
use reqwest::{Client, Method, StatusCode};
use sha2::{Digest, Sha256};
use tracing::warn;
use url::Url;

use crate::model::TranscriptError;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_REGION: &str = "us-east-1";
const DEFAULT_PREFIX: &str = "agent-gateway";
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Hard upper bound for a single `get_object` response body (64 MiB).
pub const MAX_GET_OBJECT_BYTES: usize = 64 * 1024 * 1024;
/// Hard upper bound for a single `ListObjectsV2` XML response body (16 MiB).
pub const MAX_LIST_OBJECTS_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound on `ListObjectsV2` pagination pages.
pub const MAX_LIST_OBJECTS_PAGES: usize = 10_000;
const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Configuration for an S3-compatible object store backend.
#[derive(Clone)]
pub struct S3Config {
    /// Base endpoint URL (e.g. `https://s3.us-east-1.amazonaws.com` or `http://127.0.0.1:9000`).
    pub endpoint: String,
    /// Signing region (default: `us-east-1`).
    pub region: String,
    /// Target bucket name.
    pub bucket: String,
    /// Key prefix normalized without leading or trailing slashes (default: `agent-gateway`).
    pub prefix: String,
    /// When `true`, sends path-style requests (`/<bucket>/<key>`). Required for MinIO/Garage/local S3.
    pub force_path_style: bool,
    /// Access key ID (redacted in `Debug`).
    pub access_key_id: String,
    /// Secret access key (redacted in `Debug`).
    pub secret_access_key: String,
    /// Optional temporary session token (redacted in `Debug`).
    pub session_token: Option<String>,
    /// When `true`, checks S3 with `HEAD` before uploading a chunk not found in the local cache.
    pub head_check_enabled: bool,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
}

fn redact_endpoint_for_debug(endpoint: &str) -> String {
    match Url::parse(endpoint) {
        Ok(mut url) => {
            if !url.username().is_empty() || url.password().is_some() {
                let _ = url.set_username("REDACTED");
                let _ = url.set_password(None);
            }
            url.to_string()
        }
        Err(_) => "[INVALID_URL]".to_string(),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

/// Validates that `sha256` is exactly 64 ASCII hexadecimal characters.
pub fn is_valid_sha256_hex(sha256: &str) -> bool {
    sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit())
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &redact_endpoint_for_debug(&self.endpoint))
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("head_check_enabled", &self.head_check_enabled)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl S3Config {
    /// Loads S3 configuration from environment variables.
    ///
    /// Returns `Ok(None)` when `GATEWAY_S3_BUCKET` is unset or empty.
    pub fn from_env() -> Result<Option<Self>, TranscriptError> {
        let Some(bucket) = env_non_empty("GATEWAY_S3_BUCKET") else {
            return Ok(None);
        };
        let region = env_non_empty("GATEWAY_S3_REGION").unwrap_or_else(|| DEFAULT_REGION.into());
        let endpoint = env_non_empty("GATEWAY_S3_ENDPOINT")
            .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let prefix = normalize_prefix(
            &env_non_empty("GATEWAY_S3_PREFIX").unwrap_or_else(|| DEFAULT_PREFIX.into()),
        );
        let force_path_style = parse_env_bool("GATEWAY_S3_FORCE_PATH_STYLE", true)?;
        let head_check_enabled = parse_env_bool("GATEWAY_S3_HEAD_CHECK", true)?;
        let timeout_secs = match env_non_empty("GATEWAY_S3_TIMEOUT_SECS") {
            Some(raw) => raw.parse::<u64>().map_err(|_| {
                TranscriptError::InvalidInput(
                    "invalid GATEWAY_S3_TIMEOUT_SECS (expected positive integer)".to_string(),
                )
            })?,
            None => DEFAULT_TIMEOUT_SECS,
        };
        let access_key_id = env_non_empty("GATEWAY_S3_ACCESS_KEY_ID")
            .or_else(|| env_non_empty("AWS_ACCESS_KEY_ID"))
            .ok_or_else(|| {
                TranscriptError::InvalidInput(
                    "GATEWAY_S3_BUCKET is set but GATEWAY_S3_ACCESS_KEY_ID / AWS_ACCESS_KEY_ID is missing"
                        .to_string(),
                )
            })?;
        let secret_access_key = env_non_empty("GATEWAY_S3_SECRET_ACCESS_KEY")
            .or_else(|| env_non_empty("AWS_SECRET_ACCESS_KEY"))
            .ok_or_else(|| {
                TranscriptError::InvalidInput(
                    "GATEWAY_S3_BUCKET is set but GATEWAY_S3_SECRET_ACCESS_KEY / AWS_SECRET_ACCESS_KEY is missing"
                        .to_string(),
                )
            })?;
        let session_token = env_non_empty("GATEWAY_S3_SESSION_TOKEN")
            .or_else(|| env_non_empty("AWS_SESSION_TOKEN"));

        let config = Self {
            endpoint,
            region,
            bucket,
            prefix,
            force_path_style,
            access_key_id,
            secret_access_key,
            session_token,
            head_check_enabled,
            request_timeout: Duration::from_secs(timeout_secs.max(1)),
        };
        config.validate()?;
        Ok(Some(config))
    }

    pub fn validate(&self) -> Result<(), TranscriptError> {
        let parsed = Url::parse(&self.endpoint)
            .map_err(|_| TranscriptError::InvalidInput("invalid S3 endpoint URL".to_string()))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(TranscriptError::InvalidInput(format!(
                    "unsupported S3 endpoint scheme '{other}' (expected http or https)"
                )));
            }
        }
        let host = parsed.host_str().ok_or_else(|| {
            TranscriptError::InvalidInput("S3 endpoint URL must include a host".to_string())
        })?;
        if parsed.scheme() == "http" && !is_loopback_host(host) {
            warn!(
                host,
                "S3 endpoint uses plaintext HTTP for a non-loopback host; credentials and transcripts will be unencrypted in transit"
            );
        }
        if self.bucket.trim().is_empty()
            || self.bucket.contains('/')
            || self.bucket.contains('\\')
            || self.bucket.contains("..")
            || self.bucket.contains('#')
            || self.bucket.contains('?')
            || self.bucket.contains('@')
            || self.bucket.contains(':')
            || self.bucket.chars().any(char::is_whitespace)
        {
            return Err(TranscriptError::InvalidInput(
                "invalid S3 bucket name".to_string(),
            ));
        }
        if self.region.trim().is_empty() {
            return Err(TranscriptError::InvalidInput(
                "S3 region must not be empty".to_string(),
            ));
        }
        if self.access_key_id.trim().is_empty() || self.secret_access_key.trim().is_empty() {
            return Err(TranscriptError::InvalidInput(
                "S3 credentials must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns the object key for a content-addressed FastCDC chunk.
    ///
    /// Returns `Err` if `sha256` is not a valid 64-character ASCII hex digest.
    pub fn chunk_key_checked(&self, sha256: &str) -> Result<String, TranscriptError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(TranscriptError::Integrity(format!(
                "invalid chunk sha256 digest length/encoding: len={}",
                sha256.len()
            )));
        }
        let shard = &sha256[..2];
        Ok(join_key(
            &self.prefix,
            &format!("chunks/{shard}/{sha256}.gz"),
        ))
    }

    /// Returns the object key for a content-addressed FastCDC chunk.
    pub fn chunk_key(&self, sha256: &str) -> String {
        let shard = if is_valid_sha256_hex(sha256) {
            &sha256[..2]
        } else {
            "00"
        };
        join_key(&self.prefix, &format!("chunks/{shard}/{sha256}.gz"))
    }

    /// Returns the object key for a payload reconstruction manifest.
    ///
    /// Returns `Err` if `sha256` is not a valid 64-character ASCII hex digest.
    pub fn manifest_key_checked(&self, sha256: &str) -> Result<String, TranscriptError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(TranscriptError::Integrity(format!(
                "invalid manifest sha256 digest length/encoding: len={}",
                sha256.len()
            )));
        }
        let shard = &sha256[..2];
        Ok(join_key(
            &self.prefix,
            &format!("manifests/{shard}/{sha256}.json"),
        ))
    }

    /// Returns the object key for a payload reconstruction manifest.
    pub fn manifest_key(&self, sha256: &str) -> String {
        let shard = if is_valid_sha256_hex(sha256) {
            &sha256[..2]
        } else {
            "00"
        };
        join_key(&self.prefix, &format!("manifests/{shard}/{sha256}.json"))
    }

    /// Returns the object key for a persisted transcript record metadata JSON document.
    pub fn record_key(&self, id: &str) -> String {
        let safe_id = sanitize_partition_value(id);
        join_key(&self.prefix, &format!("records/{safe_id}.json"))
    }

    /// Returns the conditional-PUT idempotency marker key for `(app_id, source_key)`.
    pub fn source_key_marker_key(&self, app_id: &str, source_key: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(app_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(source_key.as_bytes());
        let digest = hex::encode(hasher.finalize());
        join_key(&self.prefix, &format!("keys/{digest}.json"))
    }

    /// Returns the Hive-partitioned Parquet object key for a transcript batch.
    pub fn transcript_parquet_key(&self, dt: &str, app_id: &str, part_name: &str) -> String {
        let safe_app = sanitize_partition_value(app_id);
        let safe_dt = sanitize_partition_value(dt);
        join_key(
            &self.prefix,
            &format!("transcripts/dt={safe_dt}/app={safe_app}/{part_name}"),
        )
    }

    /// Returns the Hive-partitioned Parquet object key for a transcript batch using an already
    /// sanitized `safe_app` partition segment (avoids double-hashing).
    pub fn transcript_parquet_key_sanitized(
        &self,
        dt: &str,
        safe_app: &str,
        part_name: &str,
    ) -> String {
        let safe_dt = sanitize_partition_value(dt);
        join_key(
            &self.prefix,
            &format!("transcripts/dt={safe_dt}/app={safe_app}/{part_name}"),
        )
    }

    /// Returns the Hive-partitioned Parquet object key for a usage ledger batch.
    pub fn usage_parquet_key(&self, dt: &str, app_id: &str, part_name: &str) -> String {
        let safe_app = sanitize_partition_value(app_id);
        let safe_dt = sanitize_partition_value(dt);
        join_key(
            &self.prefix,
            &format!("usage/dt={safe_dt}/app={safe_app}/{part_name}"),
        )
    }

    /// Returns the Hive-partitioned Parquet object key for a usage ledger batch using an already
    /// sanitized `safe_app` partition segment (avoids double-hashing).
    pub fn usage_parquet_key_sanitized(&self, dt: &str, safe_app: &str, part_name: &str) -> String {
        let safe_dt = sanitize_partition_value(dt);
        join_key(
            &self.prefix,
            &format!("usage/dt={safe_dt}/app={safe_app}/{part_name}"),
        )
    }
}

/// Normalizes an S3 key prefix by trimming whitespace and leading/trailing `/`.
pub fn normalize_prefix(raw: &str) -> String {
    raw.trim()
        .trim_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect::<Vec<_>>()
        .join("/")
}

fn join_key(prefix: &str, suffix: &str) -> String {
    let clean_suffix = suffix.trim_start_matches('/');
    if prefix.is_empty() {
        clean_suffix.to_string()
    } else {
        format!("{prefix}/{clean_suffix}")
    }
}

/// Sanitizes a Hive partition segment value (such as `app_id` or `dt`) to prevent path traversal,
/// slash injection, `=` injection, or empty segments.
///
/// When `raw` is altered or truncated during sanitization, appends a deterministic 8-hex-char
/// SHA-256 suffix of the trimmed raw value so distinct colliding inputs (`a/b` vs `a_b`) never
/// share the same partition.
pub fn sanitize_partition_value(raw: &str) -> String {
    let raw_trimmed = raw.trim();
    let mut out = String::with_capacity(raw_trimmed.len().min(128));
    let mut prev_underscore = false;
    let mut altered = false;
    for ch in raw_trimmed.chars() {
        if out.len() >= 128 {
            altered = true;
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            // Neutralize consecutive dots (`..`) so traversal segments cannot appear.
            if ch == '.' && out.ends_with('.') {
                altered = true;
                continue;
            }
            out.push(ch);
            prev_underscore = ch == '_';
        } else {
            altered = true;
            if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        }
    }
    let trimmed = out.trim_matches(|c: char| c == '.' || c == '_' || c == '-');
    if trimmed.len() != out.len() {
        altered = true;
    }
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        if raw_trimmed.is_empty() {
            "unknown".to_string()
        } else {
            let hash8 = &sha256_hex_bytes(raw_trimmed.as_bytes())[..8];
            format!("unknown-{hash8}")
        }
    } else if altered {
        let hash8 = &sha256_hex_bytes(raw_trimmed.as_bytes())[..8];
        // Keep total length bounded to 128 characters including `-<hash8>` suffix.
        let max_prefix = 128 - 9;
        let prefix = &trimmed[..trimmed.len().min(max_prefix)];
        format!("{prefix}-{hash8}")
    } else {
        trimmed.to_string()
    }
}

pub fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn parse_env_bool(name: &str, default: bool) -> Result<bool, TranscriptError> {
    match env_non_empty(name) {
        None => Ok(default),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(TranscriptError::InvalidInput(format!(
                "invalid boolean value for {name} (expected true, false, 1, 0, yes, or no)"
            ))),
        },
    }
}

/// Outcome of a conditional S3 `PUT` with `If-None-Match: *`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutIfNoneMatchOutcome {
    /// Object did not previously exist and was created atomically.
    Created,
    /// Object already existed (HTTP 412 Precondition Failed or 409 Conflict).
    AlreadyExists,
}

/// Minimal async S3 client with AWS SigV4 signing.
#[derive(Clone)]
pub struct S3Client {
    config: S3Config,
    http: Client,
    endpoint: Url,
}

impl fmt::Debug for S3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Client")
            .field("config", &self.config)
            .finish()
    }
}

impl S3Client {
    pub fn new(config: S3Config) -> Result<Self, TranscriptError> {
        config.validate()?;
        let endpoint = Url::parse(&config.endpoint)
            .map_err(|_| TranscriptError::InvalidInput("invalid S3 endpoint URL".to_string()))?;
        let http = Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                TranscriptError::Store(format!(
                    "failed to build S3 HTTP client: {}",
                    e.without_url()
                ))
            })?;
        Ok(Self {
            config,
            http,
            endpoint,
        })
    }

    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Builds the full object URL, HTTP `Host` header value, and canonical URI path for `key`.
    pub fn build_object_url(&self, key: &str) -> Result<(Url, String, String), TranscriptError> {
        let base_host = self.endpoint.host_str().ok_or_else(|| {
            TranscriptError::InvalidInput("S3 endpoint URL missing host".to_string())
        })?;
        let scheme = self.endpoint.scheme();
        let port_suffix = match self.endpoint.port() {
            Some(port) => format!(":{port}"),
            None => String::new(),
        };
        let clean_key = key.trim_start_matches('/');
        let encoded_key = uri_encode_path(clean_key);
        let base_path = self.endpoint.path().trim_matches('/');

        let (host_header, canonical_uri) = if self.config.force_path_style {
            let path = if base_path.is_empty() {
                format!("/{}/{encoded_key}", uri_encode_segment(&self.config.bucket))
            } else {
                format!(
                    "/{}/{}/{encoded_key}",
                    uri_encode_path(base_path),
                    uri_encode_segment(&self.config.bucket)
                )
            };
            (format!("{base_host}{port_suffix}"), path)
        } else {
            let path = if base_path.is_empty() {
                format!("/{encoded_key}")
            } else {
                format!("/{}/{encoded_key}", uri_encode_path(base_path))
            };
            (
                format!("{}.{base_host}{port_suffix}", self.config.bucket),
                path,
            )
        };

        let full_url = format!("{scheme}://{host_header}{canonical_uri}");
        let url = Url::parse(&full_url).map_err(|_| {
            TranscriptError::InvalidInput("failed to build S3 object URL".to_string())
        })?;
        Ok((url, host_header, canonical_uri))
    }

    /// Computes AWS SigV4 headers for the given HTTP request.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_headers(
        &self,
        method: &Method,
        host_header: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload_sha256: &str,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
        now: DateTime<Utc>,
    ) -> Result<HeaderMap, TranscriptError> {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let mut canonical_map: BTreeMap<String, String> = BTreeMap::new();
        canonical_map.insert("host".to_string(), host_header.trim().to_string());
        canonical_map.insert(
            "x-amz-content-sha256".to_string(),
            payload_sha256.to_string(),
        );
        canonical_map.insert("x-amz-date".to_string(), amz_date.clone());
        if let Some(ct) = content_type {
            canonical_map.insert("content-type".to_string(), ct.trim().to_string());
        }
        if let Some(ref token) = self.config.session_token {
            canonical_map.insert("x-amz-security-token".to_string(), token.trim().to_string());
        }
        for (name, value) in extra_headers {
            let lower = name.trim().to_ascii_lowercase();
            let trimmed = value.trim().to_string();
            canonical_map.insert(lower, trimmed);
        }

        let canonical_headers: String = canonical_map
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect();
        let signed_headers = canonical_map
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(";");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let hashed_request = sha256_hex_bytes(canonical_request.as_bytes());
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashed_request}");

        let signing_key = derive_signing_key(
            &self.config.secret_access_key,
            &date_stamp,
            &self.config.region,
            "s3",
        )?;
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.config.access_key_id
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(host_header)
                .map_err(|_| TranscriptError::InvalidInput("invalid S3 Host header".to_string()))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date).map_err(|_| {
                TranscriptError::InvalidInput("invalid x-amz-date header".to_string())
            })?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(payload_sha256).map_err(|_| {
                TranscriptError::InvalidInput("invalid x-amz-content-sha256 header".to_string())
            })?,
        );
        if let Some(ct) = content_type {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(ct).map_err(|_| {
                    TranscriptError::InvalidInput("invalid content-type header".to_string())
                })?,
            );
        }
        if let Some(ref token) = self.config.session_token {
            headers.insert(
                HeaderName::from_static("x-amz-security-token"),
                HeaderValue::from_str(token).map_err(|_| {
                    TranscriptError::InvalidInput("invalid x-amz-security-token header".to_string())
                })?,
            );
        }
        for (name, value) in extra_headers {
            let header_name = HeaderName::from_bytes(name.trim().to_ascii_lowercase().as_bytes())
                .map_err(|_| {
                TranscriptError::InvalidInput("invalid S3 metadata header name".to_string())
            })?;
            let header_val = HeaderValue::from_str(value.trim()).map_err(|_| {
                TranscriptError::InvalidInput("invalid S3 metadata header value".to_string())
            })?;
            headers.insert(header_name, header_val);
        }
        headers.insert(
            reqwest::header::AUTHORIZATION,
            HeaderValue::from_str(&authorization).map_err(|_| {
                TranscriptError::InvalidInput("invalid Authorization header".to_string())
            })?,
        );
        Ok(headers)
    }

    /// Uploads `body` to `key`.
    pub async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(), TranscriptError> {
        let (url, host, canonical_uri) = self.build_object_url(key)?;
        let payload_hash = sha256_hex_bytes(&body);
        let headers = self.sign_headers(
            &Method::PUT,
            &host,
            &canonical_uri,
            "",
            &payload_hash,
            Some(content_type),
            extra_headers,
            Utc::now(),
        )?;
        let resp = self
            .http
            .put(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| TranscriptError::Store(format!("S3 PUT failed: {}", e.without_url())))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(TranscriptError::Store(format!(
                "S3 PUT returned HTTP {}",
                resp.status().as_u16()
            )))
        }
    }

    /// Uploads `body` to `key` only if no object currently exists at `key` (`If-None-Match: *`).
    ///
    /// Includes `if-none-match: *` in both the SigV4 canonical signed headers and request headers.
    /// Treats HTTP `412 Precondition Failed` and `409 Conflict` as
    /// [`PutIfNoneMatchOutcome::AlreadyExists`].
    pub async fn put_object_if_none_match(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<PutIfNoneMatchOutcome, TranscriptError> {
        let (url, host, canonical_uri) = self.build_object_url(key)?;
        let payload_hash = sha256_hex_bytes(&body);
        let mut all_headers: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 1);
        all_headers.extend_from_slice(extra_headers);
        all_headers.push(("if-none-match", "*"));
        let headers = self.sign_headers(
            &Method::PUT,
            &host,
            &canonical_uri,
            "",
            &payload_hash,
            Some(content_type),
            &all_headers,
            Utc::now(),
        )?;
        let resp = self
            .http
            .put(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| {
                TranscriptError::Store(format!("S3 conditional PUT failed: {}", e.without_url()))
            })?;
        match resp.status() {
            s if s.is_success() => Ok(PutIfNoneMatchOutcome::Created),
            StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => {
                Ok(PutIfNoneMatchOutcome::AlreadyExists)
            }
            other => Err(TranscriptError::Store(format!(
                "S3 conditional PUT returned HTTP {}",
                other.as_u16()
            ))),
        }
    }

    /// Checks whether `key` exists in S3 (`Ok(false)` on 404 or 403 under least-privilege creds).
    pub async fn head_object(&self, key: &str) -> Result<bool, TranscriptError> {
        Ok(self.head_object_codec(key).await?.0)
    }

    /// Checks whether `key` exists in S3 and returns `(exists, x-amz-meta-codec)`.
    ///
    /// Treats HTTP 404 and 403 as `(false, None)` so least-privilege credentials without
    /// `s3:ListBucket` / `s3:HeadObject` proceed to `PUT` instead of failing the insert.
    pub async fn head_object_codec(
        &self,
        key: &str,
    ) -> Result<(bool, Option<String>), TranscriptError> {
        let (url, host, canonical_uri) = self.build_object_url(key)?;
        let headers = self.sign_headers(
            &Method::HEAD,
            &host,
            &canonical_uri,
            "",
            EMPTY_PAYLOAD_SHA256,
            None,
            &[],
            Utc::now(),
        )?;
        let resp = self
            .http
            .head(url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| TranscriptError::Store(format!("S3 HEAD failed: {}", e.without_url())))?;
        match resp.status() {
            s if s.is_success() => {
                let codec = resp
                    .headers()
                    .get("x-amz-meta-codec")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                Ok((true, codec))
            }
            StatusCode::NOT_FOUND => Ok((false, None)),
            StatusCode::FORBIDDEN => {
                warn!("S3 HEAD returned HTTP 403; treating existence as unknown and proceeding to PUT");
                Ok((false, None))
            }
            other => Err(TranscriptError::Store(format!(
                "S3 HEAD returned HTTP {}",
                other.as_u16()
            ))),
        }
    }

    /// Fetches object bytes from `key`, enforcing [`MAX_GET_OBJECT_BYTES`].
    ///
    /// Returns `Ok(None)` on HTTP 404, and also on HTTP 403 when the S3 XML error body explicitly
    /// reports `NoSuchKey` (some S3-compatible stores return 403 `NoSuchKey` for missing objects).
    /// On AWS S3 without `s3:ListBucket`, missing objects return 403 `AccessDenied`, which
    /// intentionally fails safely as `Err` alongside real permission errors.
    pub async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, TranscriptError> {
        let (url, host, canonical_uri) = self.build_object_url(key)?;
        let headers = self.sign_headers(
            &Method::GET,
            &host,
            &canonical_uri,
            "",
            EMPTY_PAYLOAD_SHA256,
            None,
            &[],
            Utc::now(),
        )?;
        let mut resp = self
            .http
            .get(url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| TranscriptError::Store(format!("S3 GET failed: {}", e.without_url())))?;
        match resp.status() {
            s if s.is_success() => {
                if let Some(len) = resp.content_length() {
                    if len > MAX_GET_OBJECT_BYTES as u64 {
                        return Err(TranscriptError::Integrity(format!(
                            "S3 object exceeds max allowed size ({len} > {MAX_GET_OBJECT_BYTES} bytes)"
                        )));
                    }
                }
                let mut buf = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|e| {
                    TranscriptError::Store(format!("S3 GET body read failed: {}", e.without_url()))
                })? {
                    if buf.len().saturating_add(chunk.len()) > MAX_GET_OBJECT_BYTES {
                        return Err(TranscriptError::Integrity(format!(
                            "S3 object body exceeded max allowed size ({MAX_GET_OBJECT_BYTES} bytes)"
                        )));
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(Some(buf))
            }
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::FORBIDDEN => {
                let mut err_buf = Vec::new();
                while let Ok(Some(chunk)) = resp.chunk().await {
                    let remaining = 4096usize.saturating_sub(err_buf.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    err_buf.extend_from_slice(&chunk[..take]);
                }
                let body_str = String::from_utf8_lossy(&err_buf);
                if body_str.contains("<Code>NoSuchKey</Code>") {
                    warn!("S3 GET returned HTTP 403 with NoSuchKey; treating object as missing");
                    return Ok(None);
                }
                Err(TranscriptError::Store(
                    "S3 GET returned HTTP 403".to_string(),
                ))
            }
            other => Err(TranscriptError::Store(format!(
                "S3 GET returned HTTP {}",
                other.as_u16()
            ))),
        }
    }

    /// Deletes `key` from S3 (treats 200/204/404 as success).
    pub async fn delete_object(&self, key: &str) -> Result<(), TranscriptError> {
        let (url, host, canonical_uri) = self.build_object_url(key)?;
        let headers = self.sign_headers(
            &Method::DELETE,
            &host,
            &canonical_uri,
            "",
            EMPTY_PAYLOAD_SHA256,
            None,
            &[],
            Utc::now(),
        )?;
        let resp = self
            .http
            .delete(url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| {
                TranscriptError::Store(format!("S3 DELETE failed: {}", e.without_url()))
            })?;
        match resp.status() {
            s if s.is_success() || s == StatusCode::NOT_FOUND => Ok(()),
            other => Err(TranscriptError::Store(format!(
                "S3 DELETE returned HTTP {}",
                other.as_u16()
            ))),
        }
    }

    /// Lists all object keys under `prefix` using S3 ListObjectsV2 pagination.
    pub async fn list_objects(&self, prefix: &str) -> Result<Vec<String>, TranscriptError> {
        let clean_prefix = prefix.trim_start_matches('/');
        let mut keys = Vec::new();
        let mut continuation: Option<String> = None;
        let mut seen_tokens: HashSet<String> = HashSet::new();
        let mut pages = 0usize;

        loop {
            pages += 1;
            if pages > MAX_LIST_OBJECTS_PAGES {
                return Err(TranscriptError::Store(format!(
                    "S3 ListObjectsV2 exceeded max page limit ({MAX_LIST_OBJECTS_PAGES})"
                )));
            }

            let mut query_params: Vec<(&str, &str)> =
                vec![("list-type", "2"), ("prefix", clean_prefix)];
            if let Some(ref token) = continuation {
                query_params.push(("continuation-token", token.as_str()));
            }
            query_params.sort_by(|a, b| a.0.cmp(b.0));

            let canonical_query = query_params
                .iter()
                .map(|(k, v)| format!("{}={}", uri_encode_segment(k), uri_encode_segment(v)))
                .collect::<Vec<_>>()
                .join("&");

            let (bucket_url, host, canonical_uri) = self.build_bucket_url()?;
            let mut url = bucket_url;
            url.set_query(Some(&canonical_query));

            let headers = self.sign_headers(
                &Method::GET,
                &host,
                &canonical_uri,
                &canonical_query,
                EMPTY_PAYLOAD_SHA256,
                None,
                &[],
                Utc::now(),
            )?;

            let mut resp = self
                .http
                .get(url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| {
                    TranscriptError::Store(format!("S3 ListObjectsV2 failed: {}", e.without_url()))
                })?;

            if !resp.status().is_success() {
                return Err(TranscriptError::Store(format!(
                    "S3 ListObjectsV2 returned HTTP {}",
                    resp.status().as_u16()
                )));
            }

            if let Some(len) = resp.content_length() {
                if len > MAX_LIST_OBJECTS_BYTES as u64 {
                    return Err(TranscriptError::Integrity(format!(
                        "S3 ListObjectsV2 XML exceeds max allowed size ({len} > {MAX_LIST_OBJECTS_BYTES} bytes)"
                    )));
                }
            }
            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                TranscriptError::Store(format!(
                    "S3 ListObjectsV2 body read failed: {}",
                    e.without_url()
                ))
            })? {
                if buf.len().saturating_add(chunk.len()) > MAX_LIST_OBJECTS_BYTES {
                    return Err(TranscriptError::Integrity(format!(
                        "S3 ListObjectsV2 XML body exceeded max allowed size ({MAX_LIST_OBJECTS_BYTES} bytes)"
                    )));
                }
                buf.extend_from_slice(&chunk);
            }
            let body = String::from_utf8(buf).map_err(|_| {
                TranscriptError::Integrity("S3 ListObjectsV2 XML body is not valid UTF-8".into())
            })?;

            keys.extend(extract_xml_tags(&body, "Key"));
            let truncated = extract_xml_tags(&body, "IsTruncated")
                .into_iter()
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if truncated {
                let next_token = extract_xml_tags(&body, "NextContinuationToken")
                    .into_iter()
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        TranscriptError::Store(
                            "S3 ListObjectsV2 returned IsTruncated=true without NextContinuationToken"
                                .to_string(),
                        )
                    })?;
                if !seen_tokens.insert(next_token.clone()) {
                    return Err(TranscriptError::Store(
                        "S3 ListObjectsV2 returned a repeated NextContinuationToken".to_string(),
                    ));
                }
                continuation = Some(next_token);
            } else {
                break;
            }
        }

        Ok(keys)
    }

    fn build_bucket_url(&self) -> Result<(Url, String, String), TranscriptError> {
        let base_host = self.endpoint.host_str().ok_or_else(|| {
            TranscriptError::InvalidInput("S3 endpoint URL missing host".to_string())
        })?;
        let scheme = self.endpoint.scheme();
        let port_suffix = match self.endpoint.port() {
            Some(port) => format!(":{port}"),
            None => String::new(),
        };
        let base_path = self.endpoint.path().trim_matches('/');

        let (host_header, canonical_uri) = if self.config.force_path_style {
            let path = if base_path.is_empty() {
                format!("/{}/", uri_encode_segment(&self.config.bucket))
            } else {
                format!(
                    "/{}/{}/",
                    uri_encode_path(base_path),
                    uri_encode_segment(&self.config.bucket)
                )
            };
            (format!("{base_host}{port_suffix}"), path)
        } else {
            let path = if base_path.is_empty() {
                "/".to_string()
            } else {
                format!("/{}/", uri_encode_path(base_path))
            };
            (
                format!("{}.{base_host}{port_suffix}", self.config.bucket),
                path,
            )
        };

        let full_url = format!("{scheme}://{host_header}{canonical_uri}");
        let url = Url::parse(&full_url).map_err(|_| {
            TranscriptError::InvalidInput("failed to build S3 bucket URL".to_string())
        })?;
        Ok((url, host_header, canonical_uri))
    }
}

fn extract_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        let raw = &after_open[..end];
        out.push(unescape_xml(raw));
        rest = &after_open[end + close.len()..];
    }
    out
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, TranscriptError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| TranscriptError::Store("HMAC-SHA256 key initialization failed".to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn derive_signing_key(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<Vec<u8>, TranscriptError> {
    let k_secret = format!("AWS4{secret}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

/// RFC 3986 percent-encoding for a single URI path segment (keeps unreserved characters).
fn uri_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02X}"));
        }
    }
    out
}

/// Encodes each path segment separated by `/`, preserving `/` for AWS SigV4 canonical URIs.
fn uri_encode_path(path: &str) -> String {
    path.split('/')
        .map(uri_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_partition_value_blocks_traversal_and_injections() {
        assert_eq!(sanitize_partition_value("my-app_01"), "my-app_01");
        assert_eq!(sanitize_partition_value(""), "unknown");

        let etc = sanitize_partition_value("../etc/passwd");
        assert!(etc.starts_with("etc_passwd-"), "got {etc}");
        assert!(!etc.contains(".."));

        let ab_slash = sanitize_partition_value("a/b");
        let ab_underscore = sanitize_partition_value("a_b");
        assert_eq!(ab_underscore, "a_b");
        assert!(ab_slash.starts_with("a_b-"), "got {ab_slash}");
        assert_ne!(ab_slash, ab_underscore);

        let eq = sanitize_partition_value("a/b=c;d");
        assert!(eq.starts_with("a_b_c_d-"), "got {eq}");

        let dotdot = sanitize_partition_value("..");
        assert!(dotdot.starts_with("unknown-"), "got {dotdot}");

        let slashes = sanitize_partition_value("///");
        assert!(slashes.starts_with("unknown-"), "got {slashes}");

        let long = "a".repeat(200);
        assert_eq!(sanitize_partition_value(&long).len(), 128);
    }

    #[test]
    fn debug_redacts_credentials_and_endpoint_userinfo() {
        let cfg = S3Config {
            endpoint: "http://user:endpoint-pass@127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: "test-bucket".into(),
            prefix: "agent-gateway".into(),
            force_path_style: true,
            access_key_id: "AKIA_SECRET_KEY_ID".into(),
            secret_access_key: "SUPER_SECRET_VALUE".into(),
            session_token: Some("SUPER_SECRET_TOKEN".into()),
            head_check_enabled: true,
            request_timeout: Duration::from_secs(10),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("AKIA_SECRET_KEY_ID"));
        assert!(!rendered.contains("SUPER_SECRET_VALUE"));
        assert!(!rendered.contains("SUPER_SECRET_TOKEN"));
        assert!(!rendered.contains("endpoint-pass"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn validate_rejects_bad_bucket_names() {
        let base = |bucket: &str| S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: bucket.into(),
            prefix: "agent-gateway".into(),
            force_path_style: true,
            access_key_id: "ak".into(),
            secret_access_key: "sk".into(),
            session_token: None,
            head_check_enabled: true,
            request_timeout: Duration::from_secs(5),
        };
        for bad in [
            "", "a/b", "a\\b", "a..b", "a#b", "a?b", "a@b", "a:b", "a b", "a\tb",
        ] {
            assert!(
                base(bad).validate().is_err(),
                "expected bucket {bad:?} to be rejected"
            );
        }
        assert!(base("valid-bucket.01").validate().is_ok());
    }

    #[test]
    fn chunk_and_manifest_key_checked_reject_invalid_sha256() {
        let cfg = S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: "test-bucket".into(),
            prefix: "agent-gateway".into(),
            force_path_style: true,
            access_key_id: "ak".into(),
            secret_access_key: "sk".into(),
            session_token: None,
            head_check_enabled: true,
            request_timeout: Duration::from_secs(5),
        };
        assert!(cfg.chunk_key_checked("short").is_err());
        assert!(cfg.manifest_key_checked("éé").is_err());
        let valid = "a".repeat(64);
        assert!(cfg.chunk_key_checked(&valid).is_ok());
        assert!(cfg.manifest_key_checked(&valid).is_ok());
        let not_hex = "z".repeat(64);
        assert!(cfg.chunk_key_checked(&not_hex).is_err());
    }

    #[test]
    fn sigv4_matches_aws_published_get_object_test_vector() {
        let cfg = S3Config {
            endpoint: "https://s3.amazonaws.com".into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            prefix: "agent-gateway".into(),
            force_path_style: false,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
            head_check_enabled: false,
            request_timeout: Duration::from_secs(5),
        };
        let client = S3Client::new(cfg).unwrap();
        let fixed_time = DateTime::parse_from_rfc3339("2013-05-24T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let headers = client
            .sign_headers(
                &Method::GET,
                "examplebucket.s3.amazonaws.com",
                "/test.txt",
                "",
                EMPTY_PAYLOAD_SHA256,
                None,
                &[("Range", "bytes=0-9")],
                fixed_time,
            )
            .unwrap();
        let auth = headers.get("authorization").unwrap().to_str().unwrap();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn path_style_and_virtual_host_urls() {
        let mut cfg = S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: "gw-transcripts".into(),
            prefix: "agent-gateway".into(),
            force_path_style: true,
            access_key_id: "ak".into(),
            secret_access_key: "sk".into(),
            session_token: None,
            head_check_enabled: false,
            request_timeout: Duration::from_secs(5),
        };
        let client = S3Client::new(cfg.clone()).unwrap();
        let (url, host, uri) = client
            .build_object_url("agent-gateway/transcripts/dt=2026-12-31/app=demo/part-1.parquet")
            .unwrap();
        assert_eq!(host, "127.0.0.1:9000");
        assert_eq!(
            uri,
            "/gw-transcripts/agent-gateway/transcripts/dt%3D2026-12-31/app%3Ddemo/part-1.parquet"
        );
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:9000/gw-transcripts/agent-gateway/transcripts/dt%3D2026-12-31/app%3Ddemo/part-1.parquet"
        );

        cfg.endpoint = "https://s3.us-east-1.amazonaws.com".into();
        cfg.force_path_style = false;
        let vhost_client = S3Client::new(cfg).unwrap();
        let (vurl, vhost, vuri) = vhost_client
            .build_object_url("agent-gateway/chunks/ab/abcd.gz")
            .unwrap();
        assert_eq!(vhost, "gw-transcripts.s3.us-east-1.amazonaws.com");
        assert_eq!(vuri, "/agent-gateway/chunks/ab/abcd.gz");
        assert_eq!(
            vurl.as_str(),
            "https://gw-transcripts.s3.us-east-1.amazonaws.com/agent-gateway/chunks/ab/abcd.gz"
        );
    }

    #[test]
    fn sigv4_authorization_header_format_is_deterministic() {
        let cfg = S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: "gw-transcripts".into(),
            prefix: "agent-gateway".into(),
            force_path_style: true,
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "SECRETEXAMPLE".into(),
            session_token: Some("TOKENEXAMPLE".into()),
            head_check_enabled: true,
            request_timeout: Duration::from_secs(5),
        };
        let client = S3Client::new(cfg).unwrap();
        let fixed_time = DateTime::parse_from_rfc3339("2026-12-31T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let h1 = client
            .sign_headers(
                &Method::PUT,
                "127.0.0.1:9000",
                "/gw-transcripts/agent-gateway/chunks/ab/ab12.gz",
                "",
                EMPTY_PAYLOAD_SHA256,
                Some("application/gzip"),
                &[],
                fixed_time,
            )
            .unwrap();
        let h2 = client
            .sign_headers(
                &Method::PUT,
                "127.0.0.1:9000",
                "/gw-transcripts/agent-gateway/chunks/ab/ab12.gz",
                "",
                EMPTY_PAYLOAD_SHA256,
                Some("application/gzip"),
                &[],
                fixed_time,
            )
            .unwrap();

        let auth = h1.get("authorization").unwrap().to_str().unwrap();
        assert_eq!(auth, h2.get("authorization").unwrap().to_str().unwrap());
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261231/us-east-1/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
        assert_eq!(
            h1.get("x-amz-date").unwrap().to_str().unwrap(),
            "20261231T120000Z"
        );
        assert_eq!(
            h1.get("x-amz-security-token").unwrap().to_str().unwrap(),
            "TOKENEXAMPLE"
        );
    }

    async fn spawn_list_mock(xml_body: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    xml_body.len(),
                    xml_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn list_objects_errors_on_truncated_without_token() {
        let endpoint = spawn_list_mock(
            r#"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>a.parquet</Key></Contents></ListBucketResult>"#,
        )
        .await;
        let client = S3Client::new(S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "b".into(),
            prefix: "p".into(),
            force_path_style: true,
            access_key_id: "ak".into(),
            secret_access_key: "sk".into(),
            session_token: None,
            head_check_enabled: false,
            request_timeout: Duration::from_secs(5),
        })
        .unwrap();
        let err = client.list_objects("p/").await.unwrap_err();
        assert!(
            err.to_string().contains("without NextContinuationToken"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn list_objects_errors_on_repeated_continuation_token() {
        let endpoint = spawn_list_mock(
            r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-1</NextContinuationToken><Contents><Key>a.parquet</Key></Contents></ListBucketResult>"#,
        )
        .await;
        let client = S3Client::new(S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "b".into(),
            prefix: "p".into(),
            force_path_style: true,
            access_key_id: "ak".into(),
            secret_access_key: "sk".into(),
            session_token: None,
            head_check_enabled: false,
            request_timeout: Duration::from_secs(5),
        })
        .unwrap();
        let err = client.list_objects("p/").await.unwrap_err();
        assert!(
            err.to_string().contains("repeated NextContinuationToken"),
            "unexpected error: {err}"
        );
    }
}
