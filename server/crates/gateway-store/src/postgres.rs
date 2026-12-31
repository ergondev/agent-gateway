use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use deadpool_postgres::{Config, Manager, Pool, PoolConfig, PoolError, Runtime, Timeouts};
use gateway_core::{ModelPolicyMode, TokenHash};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::{NoTls, Row};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::admin_auth::ADMIN_AUTH_SCHEMA_SQL;
use crate::memory::{compute_overlap_expiry, validate_usage_event};
use crate::traits::{
    AppTokenAuthRecord, AppTokenMetadata, AppTokenStore, StoreError, UpsertAppTokenRequest,
    UpsertAppTokenResult, UsageEvent, UsageLedgerStore, UsageQueryFilter, UsageSummaryRollup,
    DEFAULT_PROJECT_SCHEMA_SQL, INITIAL_SCHEMA_SQL, MODEL_POLICY_MODE_SCHEMA_SQL,
};

/// Default timeout for establishing a Postgres TCP/TLS connection.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for acquiring a connection from the pool.
pub const DEFAULT_POOL_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for creating a new pooled connection.
pub const DEFAULT_POOL_CREATE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for recycling an idle pooled connection.
pub const DEFAULT_POOL_RECYCLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default limit for data that the server host does not acknowledge.
pub const DEFAULT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration options for `PostgresStore` TLS enforcement and timeouts.
#[derive(Debug, Clone)]
pub struct PostgresOptions {
    /// Allows plaintext (`sslmode=disable`) connections to non-loopback hosts.
    /// Defaults to `false`.
    pub allow_insecure_plaintext_db: bool,
    pub connect_timeout: Duration,
    pub pool_wait_timeout: Duration,
    pub pool_create_timeout: Duration,
    pub pool_recycle_timeout: Duration,
    /// Closes a connection when the server host does not acknowledge sent data for this long. Without
    /// it, a connection to a host that is gone looks healthy for many minutes. A `tcp_user_timeout`
    /// in the URL wins. It has an effect only on Linux.
    pub tcp_user_timeout: Duration,
    /// Optional cap on connections in this pool. `None` keeps deadpool's default.
    pub max_size: Option<usize>,
    /// Optional PostgreSQL `statement_timeout` applied to every connection in the pool.
    pub statement_timeout: Option<Duration>,
    /// Optional PostgreSQL `lock_timeout` applied to every connection in the pool.
    pub lock_timeout: Option<Duration>,
    /// Optional PEM certificate authority bundle path for TLS verification.
    /// Overridden by `sslrootcert` in the connection string; falls back to `PGSSLROOTCERT`.
    pub ca_file: Option<PathBuf>,
}

impl Default for PostgresOptions {
    fn default() -> Self {
        Self {
            allow_insecure_plaintext_db: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            pool_wait_timeout: DEFAULT_POOL_WAIT_TIMEOUT,
            pool_create_timeout: DEFAULT_POOL_CREATE_TIMEOUT,
            pool_recycle_timeout: DEFAULT_POOL_RECYCLE_TIMEOUT,
            tcp_user_timeout: DEFAULT_TCP_USER_TIMEOUT,
            max_size: None,
            statement_timeout: None,
            lock_timeout: None,
            ca_file: None,
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    IpAddr::from_str(trimmed).is_ok_and(|ip| ip.is_loopback())
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes an RFC 3986 URL component into UTF-8 without treating `+` as a space,
/// matching `tokio-postgres`'s URL parser.
fn percent_decode_utf8(input: &str) -> Result<String, StoreError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| {
        StoreError::InvalidInput("invalid UTF-8 in postgres URL parameter".to_string())
    })
}

/// Normalizes a libpq PostgreSQL connection string (URL or `key=value` form) for `tokio-postgres`.
///
/// - Rejects duplicate `sslmode` or `sslrootcert` parameters.
/// - Rewrites `sslmode=verify-full` and `sslmode=verify-ca` to `sslmode=require` so `tokio-postgres`
///   accepts standard libpq URLs while `tokio-postgres-rustls` always enforces full certificate and
///   hostname verification (`verify-full`).
/// - Extracts and removes `sslrootcert` (which `tokio-postgres` does not parse), returning it as a
///   `PathBuf` so callers can load the private CA bundle into `rustls::RootCertStore`.
/// - Preserves all unrelated query parameters byte-for-byte (no `+` rewriting).
pub fn normalize_postgres_url(database_url: &str) -> Result<(String, Option<PathBuf>), StoreError> {
    if let Some(scheme) = ["postgres://", "postgresql://"]
        .iter()
        .find(|scheme| database_url.starts_with(**scheme))
    {
        let after_scheme = &database_url[scheme.len()..];
        // Match `tokio-postgres`'s `UrlParser::parse_credentials`, which splits credentials at
        // the first `@` so `?` or `/` inside passwords are never mistaken for the query start,
        // and an `@` inside query parameters never hides the query delimiter.
        let (after_creds, creds_offset) = match after_scheme.find('@') {
            Some(at_idx) => {
                let before_at = &after_scheme[..at_idx];
                let after_at = &after_scheme[at_idx + 1..];
                if let Some(q_before_at) = before_at.find('?') {
                    let before_q = &before_at[..q_before_at];
                    let after_q_before_at = &before_at[q_before_at + 1..];
                    let host_and_path = after_at.split('?').next().unwrap_or(after_at);
                    let looks_like_bracketed_ipv6 =
                        before_q.starts_with('[') && before_q.ends_with(']');
                    let looks_like_host_port =
                        before_q.rsplit_once(':').is_some_and(|(host, port)| {
                            !host.is_empty()
                                && !host.contains('/')
                                && port.bytes().all(|b| b.is_ascii_digit())
                                && port.parse::<u16>().is_ok_and(|p| p > 0)
                        });
                    let looks_like_query_at = host_and_path.contains('&')
                        || host_and_path.contains('=')
                        || !before_q.contains(':')
                        || before_q.contains('/')
                        || looks_like_bracketed_ipv6
                        || (after_q_before_at.contains('=')
                            && (!after_at.contains('?') || looks_like_host_port));
                    if looks_like_query_at {
                        return Err(StoreError::InvalidInput(
                            "ambiguous '@' in postgres URL query; percent-encode '@' as %40"
                                .to_string(),
                        ));
                    }
                }
                (after_at, at_idx + 1)
            }
            None => (after_scheme, 0),
        };
        let Some(rel_q) = after_creds.find('?') else {
            return Ok((database_url.to_string(), None));
        };
        let q_idx = scheme.len() + creds_offset + rel_q;
        let base = &database_url[..q_idx];
        let query = &database_url[q_idx + 1..];

        let mut sslmode_count = 0usize;
        let mut sslrootcert_count = 0usize;
        let mut sslrootcert: Option<PathBuf> = None;
        let mut kept_segments: Vec<&str> = Vec::new();

        if !query.is_empty() {
            for seg in query.split('&') {
                let Some((raw_key, raw_val)) = seg.split_once('=') else {
                    kept_segments.push(seg);
                    continue;
                };
                let key = percent_decode_utf8(raw_key)?;
                if key == "sslmode" {
                    sslmode_count += 1;
                    if sslmode_count > 1 {
                        return Err(StoreError::InvalidInput(
                            "the postgres connection string has more than one sslmode".to_string(),
                        ));
                    }
                    let value = percent_decode_utf8(raw_val)?;
                    if matches!(value.as_str(), "verify-full" | "verify-ca") {
                        kept_segments.push("sslmode=require");
                    } else {
                        kept_segments.push(seg);
                    }
                } else if key == "sslrootcert" {
                    sslrootcert_count += 1;
                    if sslrootcert_count > 1 {
                        return Err(StoreError::InvalidInput(
                            "the postgres connection string has more than one sslrootcert"
                                .to_string(),
                        ));
                    }
                    let value = percent_decode_utf8(raw_val)?;
                    let trimmed = value.trim();
                    if trimmed.is_empty() {
                        return Err(StoreError::InvalidInput(
                            "the postgres sslrootcert parameter must not be empty".to_string(),
                        ));
                    }
                    sslrootcert = Some(PathBuf::from(trimmed));
                } else {
                    kept_segments.push(seg);
                }
            }
        }

        let normalized_url = if kept_segments.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{}", kept_segments.join("&"))
        };
        return Ok((normalized_url, sslrootcert));
    }

    normalize_keyword_connstr(database_url)
}

fn normalize_keyword_connstr(params: &str) -> Result<(String, Option<PathBuf>), StoreError> {
    let mut sslmode_count = 0usize;
    let mut sslrootcert_count = 0usize;
    let mut sslrootcert: Option<PathBuf> = None;
    let mut kept_segments: Vec<String> = Vec::new();
    let mut chars = params.chars().peekable();

    while chars.peek().is_some() {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        let mut saw_eq = false;
        while let Some(&c) = chars.peek() {
            if c == '=' {
                chars.next();
                saw_eq = true;
                break;
            }
            key.push(c);
            chars.next();
        }
        if !saw_eq {
            return Err(StoreError::InvalidInput(
                "invalid postgres connection string: missing '=' in parameter".to_string(),
            ));
        }
        let key_trimmed = key.trim();
        while chars.next_if(|c| c.is_whitespace()).is_some() {}

        let quoted = chars.next_if_eq(&'\'').is_some();
        let mut raw_val = String::new();
        let mut unescaped_val = String::new();
        let mut closed_quote = !quoted;
        if quoted {
            raw_val.push('\'');
        }
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    raw_val.push('\\');
                    if let Some(next_c) = chars.next() {
                        raw_val.push(next_c);
                        unescaped_val.push(next_c);
                    }
                }
                '\'' if quoted => {
                    raw_val.push('\'');
                    closed_quote = true;
                    break;
                }
                c if !quoted && c.is_whitespace() => break,
                c => {
                    raw_val.push(c);
                    unescaped_val.push(c);
                }
            }
        }
        if !closed_quote {
            return Err(StoreError::InvalidInput(
                "invalid postgres connection string: unterminated quoted value".to_string(),
            ));
        }

        if key_trimmed == "sslmode" {
            sslmode_count += 1;
            if sslmode_count > 1 {
                return Err(StoreError::InvalidInput(
                    "the postgres connection string has more than one sslmode".to_string(),
                ));
            }
            if matches!(unescaped_val.as_str(), "verify-full" | "verify-ca") {
                kept_segments.push("sslmode=require".to_string());
            } else {
                kept_segments.push(format!("{key_trimmed}={raw_val}"));
            }
        } else if key_trimmed == "sslrootcert" {
            sslrootcert_count += 1;
            if sslrootcert_count > 1 {
                return Err(StoreError::InvalidInput(
                    "the postgres connection string has more than one sslrootcert".to_string(),
                ));
            }
            let trimmed = unescaped_val.trim();
            if trimmed.is_empty() {
                return Err(StoreError::InvalidInput(
                    "the postgres sslrootcert parameter must not be empty".to_string(),
                ));
            }
            sslrootcert = Some(PathBuf::from(trimmed));
        } else {
            kept_segments.push(format!("{key_trimmed}={raw_val}"));
        }
    }

    Ok((kept_segments.join(" "), sslrootcert))
}

/// Validates the TLS policy for a Postgres connection string, in the URL form or in the
/// `key=value` form.
///
/// Returns `Ok(true)` when TLS (`rustls`) must be used, and `Ok(false)` when
/// plaintext (`NoTls`) is explicitly requested via `sslmode=disable` and permitted by policy.
/// Every other `sslmode` means TLS, also `prefer`, `verify-ca`, and `verify-full`. PostgreSQL has
/// no TLS on a Unix socket, so a connection string for one needs `sslmode=disable`.
/// Plaintext to a `host` or `hostaddr` that is not a loopback one is rejected unless
/// `allow_insecure_plaintext_db` is `true`.
/// A string with more than one `sslmode` or `sslrootcert` is rejected.
pub fn validate_tls_policy(
    database_url: &str,
    allow_insecure_plaintext_db: bool,
) -> Result<bool, StoreError> {
    let (normalized_url, _) = normalize_postgres_url(database_url)?;
    let pg_cfg = tokio_postgres::Config::from_str(&normalized_url)
        .map_err(|e| StoreError::InvalidInput(format!("invalid postgres URL: {e}")))?;

    // The driver decides what the string means. A second parser could read something else.
    if pg_cfg.get_ssl_mode() != SslMode::Disable {
        return Ok(true);
    }
    let remote_host = pg_cfg.get_hosts().iter().any(|host| match host {
        Host::Tcp(host) => !is_loopback_host(host),
        #[cfg(unix)]
        Host::Unix(_) => false,
    });
    // The driver connects to `hostaddr` when there is one, whatever `host` says.
    let remote_addr = pg_cfg.get_hostaddrs().iter().any(|ip| !ip.is_loopback());
    if (remote_host || remote_addr) && !allow_insecure_plaintext_db {
        return Err(StoreError::InvalidInput(
            "plaintext Postgres (sslmode=disable) to non-loopback host is forbidden unless allow_insecure_plaintext_db is enabled"
                .to_string(),
        ));
    }
    Ok(false)
}

/// Builds a `tokio-postgres-rustls` TLS connector.
///
/// When `ca_file` is `Some`, ONLY the PEM root certificates in that file are trusted (strict CA
/// pinning, excluding public WebPKI roots). When `ca_file` is `None`, standard WebPKI roots are
/// trusted. Hostname and certificate verification are always enforced.
pub fn build_rustls_connector(ca_file: Option<&Path>) -> Result<MakeRustlsConnect, StoreError> {
    let mut root_store = RootCertStore::empty();
    if let Some(path) = ca_file {
        let invalid = || {
            StoreError::InvalidInput(format!(
                "postgres CA file {} is unreadable or contains no valid PEM certificates",
                path.display()
            ))
        };
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
            .and_then(Iterator::collect)
            .map_err(|_| invalid())?;
        if certs.is_empty() {
            return Err(invalid());
        }
        for cert in certs {
            root_store.add(cert).map_err(|_| invalid())?;
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| StoreError::Backend(format!("failed to configure TLS protocols: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(tls_config))
}

/// Verifies that a Postgres pool can connect and run a read-only query, and optionally checks that
/// every listed schema table exists and is readable (`SELECT`) by the current role.
pub async fn verify_postgres_ready(
    pool: &Pool,
    required_tables: &[&str],
) -> Result<(), StoreError> {
    let client = pool
        .get()
        .await
        .map_err(|e| StoreError::Backend(format!("failed to connect to Postgres: {e}")))?;
    client
        .simple_query("SELECT 1")
        .await
        .map_err(|e| StoreError::Backend(format!("Postgres readiness query failed: {e}")))?;
    for table in required_tables {
        client
            .query(&format!("SELECT 1 FROM {table} WHERE false"), &[])
            .await
            .map_err(|e| {
                StoreError::Backend(format!(
                    "startup schema readiness check failed for table '{table}' (ensure migrations have been applied and runtime role has SELECT): {e}"
                ))
            })?;
    }
    if required_tables.contains(&"app_tokens") {
        let has_col = client
            .query_opt(
                "SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = current_schema() \
                   AND table_name = 'app_tokens' \
                   AND column_name = 'model_policy_mode'",
                &[],
            )
            .await
            .map_err(|e| {
                StoreError::Backend(format!(
                    "startup schema readiness check failed querying app_tokens.model_policy_mode: {e}"
                ))
            })?;
        if has_col.is_none() {
            return Err(StoreError::Backend(
                "startup schema readiness check failed: column 'app_tokens.model_policy_mode' is missing (apply migration 0005_app_model_policy_mode.sql)".to_string(),
            ));
        }
        for col in ["default_project", "require_explicit_project"] {
            let has_attr_col = client
                .query_opt(
                    "SELECT 1 FROM information_schema.columns \
                     WHERE table_schema = current_schema() \
                       AND table_name = 'app_tokens' \
                       AND column_name = $1",
                    &[&col],
                )
                .await
                .map_err(|e| {
                    StoreError::Backend(format!(
                        "startup schema readiness check failed querying app_tokens.{col}: {e}"
                    ))
                })?;
            if has_attr_col.is_none() {
                return Err(StoreError::Backend(format!(
                    "startup schema readiness check failed: column 'app_tokens.{col}' is missing (apply migration 0007_app_default_project.sql)"
                )));
            }
        }
    }
    Ok(())
}

/// Creates a connection pool after a check of the TLS policy (see [`validate_tls_policy`]), with a
/// time limit for every step that opens, checks, or waits for a connection.
///
/// All stores of the gateway create their pools here, so they follow one policy.
pub fn create_pool(database_url: &str, options: &PostgresOptions) -> Result<Pool, StoreError> {
    let (normalized_url, url_ca_file) = normalize_postgres_url(database_url)?;
    let use_tls = validate_tls_policy(&normalized_url, options.allow_insecure_plaintext_db)?;

    let mut cfg = Config::new();
    cfg.url = Some(normalized_url);
    cfg.connect_timeout = Some(options.connect_timeout);
    let mut pg_cfg = cfg
        .get_pg_config()
        .map_err(|e| StoreError::InvalidInput(format!("invalid postgres URL: {e}")))?;
    if pg_cfg.get_tcp_user_timeout().is_none() {
        pg_cfg.tcp_user_timeout(options.tcp_user_timeout);
    }
    let mut session_opts = Vec::new();
    if let Some(existing) = pg_cfg.get_options() {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            session_opts.push(trimmed.to_string());
        }
    }
    if let Some(timeout) = options.statement_timeout {
        session_opts.push(format!("-c statement_timeout={}", timeout.as_millis()));
    }
    if let Some(timeout) = options.lock_timeout {
        session_opts.push(format!("-c lock_timeout={}", timeout.as_millis()));
    }
    if !session_opts.is_empty() {
        pg_cfg.options(session_opts.join(" "));
    }
    // The default of the driver is `prefer`. It goes on in plaintext, with the password, when the
    // server or anybody on the way says that there is no TLS.
    pg_cfg.ssl_mode(if use_tls {
        SslMode::Require
    } else {
        SslMode::Disable
    });

    let ca_file = url_ca_file.or_else(|| options.ca_file.clone()).or_else(|| {
        std::env::var("PGSSLROOTCERT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });

    let manager = if use_tls {
        Manager::new(pg_cfg, build_rustls_connector(ca_file.as_deref())?)
    } else {
        Manager::new(pg_cfg, NoTls)
    };
    let mut pool_cfg = PoolConfig {
        timeouts: Timeouts {
            wait: Some(options.pool_wait_timeout),
            create: Some(options.pool_create_timeout),
            recycle: Some(options.pool_recycle_timeout),
        },
        ..PoolConfig::default()
    };
    if let Some(max_size) = options.max_size {
        pool_cfg.max_size = max_size.max(1);
    }
    Pool::builder(manager)
        .config(pool_cfg)
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|e| StoreError::Backend(format!("failed to create postgres pool: {e}")))
}

fn map_pool_error(err: PoolError) -> StoreError {
    match err {
        PoolError::Timeout(kind) => {
            StoreError::Unavailable(format!("postgres pool timeout ({kind:?})"))
        }
        PoolError::Closed => StoreError::Unavailable("postgres pool is closed".to_string()),
        PoolError::NoRuntimeSpecified => {
            StoreError::Unavailable("postgres pool runtime is unavailable".to_string())
        }
        PoolError::Backend(e) => StoreError::Unavailable(format!("postgres connection error: {e}")),
        PoolError::PostCreateHook(e) => {
            StoreError::Unavailable(format!("postgres post-create hook failed: {e}"))
        }
    }
}

fn map_pg_error(context: &str, err: tokio_postgres::Error) -> StoreError {
    if err.is_closed() {
        return StoreError::Unavailable(format!("{context}: connection closed"));
    }
    StoreError::Backend(format!("{context}: {err}"))
}

/// Postgres-backed implementation of `AppTokenStore` and `UsageLedgerStore`.
///
/// Uses parameterized queries via `tokio-postgres` and `deadpool-postgres` with pure-Rust TLS
/// (`rustls` + `webpki-roots`) enabled by default and no openssl/native-tls dependency.
#[derive(Clone)]
pub struct PostgresStore {
    pool: Pool,
}

impl PostgresStore {
    /// Creates a new `PostgresStore` from an existing `deadpool_postgres::Pool`.
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool }
    }

    /// Returns a reference to the underlying `deadpool_postgres::Pool` so other stores
    /// (such as `PostgresPoolStore`) can share the same connection pool and TLS/timeout policy.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Creates a new `PostgresStore` pool from a Postgres connection URL with default TLS and timeout options.
    pub fn from_url(database_url: &str) -> Result<Self, StoreError> {
        Self::from_url_with_options(database_url, PostgresOptions::default())
    }

    /// Creates a new `PostgresStore` pool from a Postgres connection URL with explicit TLS and timeout options.
    pub fn from_url_with_options(
        database_url: &str,
        options: PostgresOptions,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            pool: create_pool(database_url, &options)?,
        })
    }

    /// Runs the idempotent schema migrations with default upgrade backfill semantics.
    ///
    /// Replicas that start together wait for each other. `CREATE TABLE IF NOT EXISTS` alone fails
    /// when two of them run it at the same time.
    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        self.run_migrations_with(false).await
    }

    /// Runs the idempotent schema migrations with explicit control over legacy empty-list backfill.
    ///
    /// When `preserve_deny_by_default` is `true`, migration `0005` keeps pre-existing empty-list
    /// apps in `allowlist` (deny-all) mode instead of backfilling them to `denylist` (allow-all).
    pub async fn run_migrations_with(
        &self,
        preserve_deny_by_default: bool,
    ) -> Result<(), StoreError> {
        const LOCK: &str = "SELECT pg_advisory_xact_lock(hashtext('agent-gateway:migrations'))";
        let mut client = self.pool.get().await.map_err(map_pool_error)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| map_pg_error("migration failed", e))?;
        tx.batch_execute(LOCK)
            .await
            .map_err(|e| map_pg_error("migration failed", e))?;
        tx.batch_execute(INITIAL_SCHEMA_SQL)
            .await
            .map_err(|e| map_pg_error("migration failed", e))?;
        if preserve_deny_by_default {
            tx.batch_execute("SET LOCAL agent_gateway.deny_by_default_models = 'true'")
                .await
                .map_err(|e| map_pg_error("migration failed", e))?;
        }
        tx.batch_execute(MODEL_POLICY_MODE_SCHEMA_SQL)
            .await
            .map_err(|e| map_pg_error("migration failed", e))?;
        tx.batch_execute(DEFAULT_PROJECT_SCHEMA_SQL)
            .await
            .map_err(|e| map_pg_error("migration failed", e))?;
        tx.batch_execute(ADMIN_AUTH_SCHEMA_SQL)
            .await
            .map_err(|e| map_pg_error("migration failed", e))?;
        tx.commit()
            .await
            .map_err(|e| map_pg_error("migration failed", e))?;
        Ok(())
    }

    /// Validates a partial update to an app's model policy so mode/list mismatches cannot
    /// silently invert allowlist/denylist semantics.
    pub(crate) fn validate_policy_update(
        existing_mode: ModelPolicyMode,
        requested_mode: Option<ModelPolicyMode>,
        requested_models: Option<&[String]>,
    ) -> Result<(), StoreError> {
        if let Some(models) = requested_models {
            gateway_core::validate_model_patterns(models).map_err(StoreError::InvalidInput)?;
        }
        if let Some(new_mode) = requested_mode {
            if new_mode != existing_mode && requested_models.is_none() {
                return Err(StoreError::InvalidInput(
                    "changing model_policy_mode requires explicitly providing allowed_models"
                        .to_string(),
                ));
            }
        } else if existing_mode == ModelPolicyMode::Denylist && requested_models.is_some() {
            return Err(StoreError::InvalidInput(
                "updating allowed_models on a denylist app requires explicitly providing model_policy_mode"
                    .to_string(),
            ));
        }
        Ok(())
    }
    pub(crate) fn validate_default_project(
        default_project: Option<&Option<String>>,
    ) -> Result<Option<Option<String>>, StoreError> {
        match default_project {
            None => Ok(None),
            Some(None) => Ok(Some(None)),
            Some(Some(raw)) => gateway_core::validate_default_project(raw)
                .map(|v| Some(Some(v)))
                .map_err(|e| StoreError::InvalidInput(e.to_string())),
        }
    }

    fn parse_model_policy_mode(row: &Row) -> Result<ModelPolicyMode, StoreError> {
        let raw: String = row.get("model_policy_mode");
        ModelPolicyMode::from_str(&raw).map_err(|e| StoreError::Backend(e.to_string()))
    }

    fn row_to_auth_record(row: &Row) -> Result<AppTokenAuthRecord, StoreError> {
        let current_hash: String = row.get("current_token_hash");
        let previous_hash: Option<String> = row.get("previous_token_hash");
        let model_policy_mode = Self::parse_model_policy_mode(row)?;
        Ok(AppTokenAuthRecord {
            app_name: row.get("app_name"),
            current_token_hash: TokenHash::from_hex(current_hash),
            previous_token_hash: previous_hash.map(TokenHash::from_hex),
            previous_expires_at: row.get("previous_expires_at"),
            model_policy_mode,
            allowed_models: row.get("allowed_models"),
            daily_token_cap: row.get("daily_token_cap"),
            daily_usd_micros_cap: row.get("daily_usd_micros_cap"),
            default_project: row.get("default_project"),
            require_explicit_project: row.get("require_explicit_project"),
            enabled: row.get("enabled"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
    }

    fn row_to_metadata(row: &Row) -> Result<AppTokenMetadata, StoreError> {
        let has_previous_token: bool = row.get("has_previous_token");
        let model_policy_mode = Self::parse_model_policy_mode(row)?;
        Ok(AppTokenMetadata {
            app_name: row.get("app_name"),
            model_policy_mode,
            allowed_models: row.get("allowed_models"),
            daily_token_cap: row.get("daily_token_cap"),
            daily_usd_micros_cap: row.get("daily_usd_micros_cap"),
            default_project: row.get("default_project"),
            require_explicit_project: row.get("require_explicit_project"),
            enabled: row.get("enabled"),
            has_previous_token,
            previous_expires_at: row.get("previous_expires_at"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
    }
}

#[async_trait]
impl AppTokenStore for PostgresStore {
    async fn get_app_auth(&self, app_name: &str) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        let client = self.pool.get().await.map_err(map_pool_error)?;
        let row = client
            .query_opt(
                "SELECT app_name, current_token_hash, previous_token_hash, previous_expires_at, \
                        model_policy_mode, allowed_models, daily_token_cap, daily_usd_micros_cap, \
                        default_project, require_explicit_project, enabled, created_at, updated_at \
                 FROM app_tokens \
                 WHERE app_name = $1",
                &[&app_name],
            )
            .await
            .map_err(|e| map_pg_error("get_app_auth failed", e))?;
        row.as_ref().map(Self::row_to_auth_record).transpose()
    }

    async fn lookup_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        let client = self.pool.get().await.map_err(map_pool_error)?;
        let row = client
            .query_opt(
                "SELECT app_name, current_token_hash, previous_token_hash, previous_expires_at, \
                        model_policy_mode, allowed_models, daily_token_cap, daily_usd_micros_cap, \
                        default_project, require_explicit_project, enabled, created_at, updated_at \
                 FROM app_tokens \
                 WHERE current_token_hash = $1 OR previous_token_hash = $1 \
                 LIMIT 1",
                &[&token_hash],
            )
            .await
            .map_err(|e| map_pg_error("lookup_by_token_hash failed", e))?;
        row.as_ref().map(Self::row_to_auth_record).transpose()
    }

    async fn upsert_or_rotate_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        let previous_expires_at = compute_overlap_expiry(req.now, req.overlap_secs)?;
        if let Some(ref models) = req.allowed_models {
            gateway_core::validate_model_patterns(models).map_err(StoreError::InvalidInput)?;
        }
        let validated_default_project =
            Self::validate_default_project(req.default_project.as_ref())?;

        let mut client = self.pool.get().await.map_err(map_pool_error)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| map_pg_error("transaction start failed", e))?;

        let init_model_policy_mode = req.model_policy_mode.unwrap_or_default().as_str();
        let init_allowed_models = req.allowed_models.clone().unwrap_or_default();
        let init_daily_token_cap = req.daily_token_cap.flatten();
        let init_daily_usd_micros_cap = req.daily_usd_micros_cap.flatten();
        let init_default_project = validated_default_project.clone().flatten();
        let init_require_explicit_project = req.require_explicit_project.unwrap_or(false);
        let init_enabled = req.enabled.unwrap_or(true);

        // Atomic upsert-or-lock prevents concurrent create race conditions (no duplicate key 500s).
        let row = tx
            .query_one(
                "INSERT INTO app_tokens ( \
                     app_name, current_token_hash, previous_token_hash, \
                     previous_expires_at, model_policy_mode, allowed_models, daily_token_cap, \
                     daily_usd_micros_cap, default_project, require_explicit_project, \
                     enabled, created_at, updated_at \
                 ) VALUES ($1, $2, NULL, NULL, $3, $4, $5, $6, $7, $8, $9, $10, $10) \
                 ON CONFLICT (app_name) DO UPDATE \
                 SET updated_at = app_tokens.updated_at \
                 RETURNING app_name, current_token_hash, previous_token_hash, \
                           previous_expires_at, model_policy_mode, allowed_models, daily_token_cap, \
                           daily_usd_micros_cap, default_project, require_explicit_project, \
                           enabled, created_at, updated_at, \
                           (xmax = 0) AS inserted",
                &[
                    &req.app_name,
                    &req.new_token_hash.as_str(),
                    &init_model_policy_mode,
                    &init_allowed_models,
                    &init_daily_token_cap,
                    &init_daily_usd_micros_cap,
                    &init_default_project,
                    &init_require_explicit_project,
                    &init_enabled,
                    &req.now,
                ],
            )
            .await
            .map_err(|e| map_pg_error("upsert app_tokens failed", e))?;

        let inserted: bool = row.get("inserted");
        let (created, rotated, metadata) = if inserted {
            let record = Self::row_to_auth_record(&row)?;
            (true, false, record.to_metadata())
        } else {
            let current_record = Self::row_to_auth_record(&row)?;

            let (next_current_hash, next_prev_hash, next_prev_expires) = if req.rotate {
                let has_active_overlap = current_record.previous_token_hash.is_some()
                    && current_record
                        .previous_expires_at
                        .is_some_and(|exp| exp > req.now);
                if has_active_overlap && !req.force {
                    return Err(StoreError::Conflict(
                        "previous token overlap window is still active; pass force=true to rotate anyway"
                            .to_string(),
                    ));
                }

                let prev_hash = if previous_expires_at.is_some() {
                    Some(current_record.current_token_hash.as_str().to_string())
                } else {
                    None
                };
                (
                    req.new_token_hash.as_str().to_string(),
                    prev_hash,
                    previous_expires_at,
                )
            } else {
                (
                    current_record.current_token_hash.as_str().to_string(),
                    current_record
                        .previous_token_hash
                        .as_ref()
                        .map(|h| h.as_str().to_string()),
                    current_record.previous_expires_at,
                )
            };

            Self::validate_policy_update(
                current_record.model_policy_mode,
                req.model_policy_mode,
                req.allowed_models.as_deref(),
            )?;

            let model_policy_mode = req
                .model_policy_mode
                .unwrap_or(current_record.model_policy_mode)
                .as_str();
            let allowed_models = req.allowed_models.unwrap_or(current_record.allowed_models);
            let daily_token_cap = match req.daily_token_cap {
                Some(cap) => cap,
                None => current_record.daily_token_cap,
            };
            let daily_usd_micros_cap = match req.daily_usd_micros_cap {
                Some(cap) => cap,
                None => current_record.daily_usd_micros_cap,
            };
            let default_project = match validated_default_project {
                Some(dp) => dp,
                None => current_record.default_project,
            };
            let require_explicit_project = req
                .require_explicit_project
                .unwrap_or(current_record.require_explicit_project);
            let enabled = req.enabled.unwrap_or(current_record.enabled);

            let updated = tx
                .query_one(
                    "UPDATE app_tokens \
                     SET current_token_hash = $2, \
                         previous_token_hash = $3, \
                         previous_expires_at = $4, \
                         model_policy_mode = $5, \
                         allowed_models = $6, \
                         daily_token_cap = $7, \
                         daily_usd_micros_cap = $8, \
                         default_project = $9, \
                         require_explicit_project = $10, \
                         enabled = $11, \
                         updated_at = $12 \
                     WHERE app_name = $1 \
                     RETURNING app_name, model_policy_mode, allowed_models, daily_token_cap, \
                               daily_usd_micros_cap, default_project, require_explicit_project, \
                               enabled, \
                               (previous_token_hash IS NOT NULL) AS has_previous_token, \
                               previous_expires_at, created_at, updated_at",
                    &[
                        &req.app_name,
                        &next_current_hash,
                        &next_prev_hash,
                        &next_prev_expires,
                        &model_policy_mode,
                        &allowed_models,
                        &daily_token_cap,
                        &daily_usd_micros_cap,
                        &default_project,
                        &require_explicit_project,
                        &enabled,
                        &req.now,
                    ],
                )
                .await
                .map_err(|e| map_pg_error("update app_tokens failed", e))?;
            (false, req.rotate, Self::row_to_metadata(&updated)?)
        };

        tx.commit()
            .await
            .map_err(|e| map_pg_error("transaction commit failed", e))?;

        Ok(UpsertAppTokenResult {
            created,
            rotated,
            metadata,
        })
    }

    async fn create_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        if let Some(ref models) = req.allowed_models {
            gateway_core::validate_model_patterns(models).map_err(StoreError::InvalidInput)?;
        }
        let validated_default_project =
            Self::validate_default_project(req.default_project.as_ref())?;
        let client = self.pool.get().await.map_err(map_pool_error)?;
        let init_model_policy_mode = req.model_policy_mode.unwrap_or_default().as_str();
        let init_allowed_models = req.allowed_models.unwrap_or_default();
        let init_daily_token_cap = req.daily_token_cap.flatten();
        let init_daily_usd_micros_cap = req.daily_usd_micros_cap.flatten();
        let init_default_project = validated_default_project.flatten();
        let init_require_explicit_project = req.require_explicit_project.unwrap_or(false);
        let init_enabled = req.enabled.unwrap_or(true);

        let row = client
            .query_opt(
                "INSERT INTO app_tokens ( \
                     app_name, current_token_hash, previous_token_hash, \
                     previous_expires_at, model_policy_mode, allowed_models, daily_token_cap, \
                     daily_usd_micros_cap, default_project, require_explicit_project, \
                     enabled, created_at, updated_at \
                 ) VALUES ($1, $2, NULL, NULL, $3, $4, $5, $6, $7, $8, $9, $10, $10) \
                 ON CONFLICT (app_name) DO NOTHING \
                 RETURNING app_name, current_token_hash, previous_token_hash, \
                           previous_expires_at, model_policy_mode, allowed_models, daily_token_cap, \
                           daily_usd_micros_cap, default_project, require_explicit_project, \
                           enabled, created_at, updated_at",
                &[
                    &req.app_name,
                    &req.new_token_hash.as_str(),
                    &init_model_policy_mode,
                    &init_allowed_models,
                    &init_daily_token_cap,
                    &init_daily_usd_micros_cap,
                    &init_default_project,
                    &init_require_explicit_project,
                    &init_enabled,
                    &req.now,
                ],
            )
            .await
            .map_err(|e| map_pg_error("create app_tokens failed", e))?;
        let Some(row) = row else {
            return Err(StoreError::Conflict(format!(
                "app \"{}\" already exists",
                req.app_name
            )));
        };
        let record = Self::row_to_auth_record(&row)?;
        Ok(UpsertAppTokenResult {
            created: true,
            rotated: false,
            metadata: record.to_metadata(),
        })
    }

    async fn update_or_rotate_app(
        &self,
        req: UpsertAppTokenRequest,
    ) -> Result<Option<UpsertAppTokenResult>, StoreError> {
        let previous_expires_at = compute_overlap_expiry(req.now, req.overlap_secs)?;
        let validated_default_project =
            Self::validate_default_project(req.default_project.as_ref())?;
        let mut client = self.pool.get().await.map_err(map_pool_error)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| map_pg_error("transaction start failed", e))?;

        let row = tx
            .query_opt(
                "SELECT app_name, current_token_hash, previous_token_hash, previous_expires_at, \
                        model_policy_mode, allowed_models, daily_token_cap, daily_usd_micros_cap, \
                        default_project, require_explicit_project, enabled, created_at, updated_at \
                 FROM app_tokens \
                 WHERE app_name = $1 \
                 FOR UPDATE",
                &[&req.app_name],
            )
            .await
            .map_err(|e| map_pg_error("lock app_tokens failed", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let current_record = Self::row_to_auth_record(&row)?;
        Self::validate_policy_update(
            current_record.model_policy_mode,
            req.model_policy_mode,
            req.allowed_models.as_deref(),
        )?;

        let (next_current_hash, next_prev_hash, next_prev_expires) = if req.rotate {
            let has_active_overlap = current_record.previous_token_hash.is_some()
                && current_record
                    .previous_expires_at
                    .is_some_and(|exp| exp > req.now);
            if has_active_overlap && !req.force {
                return Err(StoreError::Conflict(
                    "previous token overlap window is still active; pass force=true to rotate anyway"
                        .to_string(),
                ));
            }
            let prev_hash = if previous_expires_at.is_some() {
                Some(current_record.current_token_hash.as_str().to_string())
            } else {
                None
            };
            (
                req.new_token_hash.as_str().to_string(),
                prev_hash,
                previous_expires_at,
            )
        } else {
            (
                current_record.current_token_hash.as_str().to_string(),
                current_record
                    .previous_token_hash
                    .as_ref()
                    .map(|h| h.as_str().to_string()),
                current_record.previous_expires_at,
            )
        };

        let model_policy_mode = req
            .model_policy_mode
            .unwrap_or(current_record.model_policy_mode)
            .as_str();
        let allowed_models = req.allowed_models.unwrap_or(current_record.allowed_models);
        let daily_token_cap = match req.daily_token_cap {
            Some(cap) => cap,
            None => current_record.daily_token_cap,
        };
        let daily_usd_micros_cap = match req.daily_usd_micros_cap {
            Some(cap) => cap,
            None => current_record.daily_usd_micros_cap,
        };
        let default_project = match validated_default_project {
            Some(dp) => dp,
            None => current_record.default_project,
        };
        let require_explicit_project = req
            .require_explicit_project
            .unwrap_or(current_record.require_explicit_project);
        let enabled = req.enabled.unwrap_or(current_record.enabled);

        let updated = tx
            .query_one(
                "UPDATE app_tokens \
                 SET current_token_hash = $2, \
                     previous_token_hash = $3, \
                     previous_expires_at = $4, \
                     model_policy_mode = $5, \
                     allowed_models = $6, \
                     daily_token_cap = $7, \
                     daily_usd_micros_cap = $8, \
                     default_project = $9, \
                     require_explicit_project = $10, \
                     enabled = $11, \
                     updated_at = $12 \
                 WHERE app_name = $1 \
                 RETURNING app_name, model_policy_mode, allowed_models, daily_token_cap, \
                           daily_usd_micros_cap, default_project, require_explicit_project, \
                           enabled, \
                           (previous_token_hash IS NOT NULL) AS has_previous_token, \
                           previous_expires_at, created_at, updated_at",
                &[
                    &req.app_name,
                    &next_current_hash,
                    &next_prev_hash,
                    &next_prev_expires,
                    &model_policy_mode,
                    &allowed_models,
                    &daily_token_cap,
                    &daily_usd_micros_cap,
                    &default_project,
                    &require_explicit_project,
                    &enabled,
                    &req.now,
                ],
            )
            .await
            .map_err(|e| map_pg_error("update app_tokens failed", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_error("transaction commit failed", e))?;

        Ok(Some(UpsertAppTokenResult {
            created: false,
            rotated: req.rotate,
            metadata: Self::row_to_metadata(&updated)?,
        }))
    }

    async fn list_apps(&self) -> Result<Vec<AppTokenMetadata>, StoreError> {
        let client = self.pool.get().await.map_err(map_pool_error)?;
        let rows = client
            .query(
                "SELECT app_name, model_policy_mode, allowed_models, daily_token_cap, \
                        daily_usd_micros_cap, default_project, require_explicit_project, enabled, \
                        (previous_token_hash IS NOT NULL) AS has_previous_token, \
                        previous_expires_at, created_at, updated_at \
                 FROM app_tokens \
                 ORDER BY app_name ASC",
                &[],
            )
            .await
            .map_err(|e| map_pg_error("list_apps failed", e))?;
        rows.iter().map(Self::row_to_metadata).collect()
    }

    async fn revoke_app(&self, app_name: &str) -> Result<bool, StoreError> {
        let client = self.pool.get().await.map_err(map_pool_error)?;
        let affected = client
            .execute("DELETE FROM app_tokens WHERE app_name = $1", &[&app_name])
            .await
            .map_err(|e| map_pg_error("revoke_app failed", e))?;
        Ok(affected > 0)
    }
}

#[async_trait]
impl UsageLedgerStore for PostgresStore {
    async fn record_usage(&self, event: UsageEvent) -> Result<(), StoreError> {
        validate_usage_event(&event)?;
        let client = self.pool.get().await.map_err(map_pool_error)?;
        client
            .execute(
                "INSERT INTO usage_ledger ( \
                     app_name, project_id, issue_id, agent_id, session_id, provider, model, track, \
                     input_tokens, output_tokens, cached_tokens, voice_usd_micros, \
                     status_code, latency_ms, created_at \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
                &[
                    &event.app_name,
                    &event.project_id,
                    &event.issue_id,
                    &event.agent_id,
                    &event.session_id,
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
            .map_err(|e| map_pg_error("record_usage failed", e))?;
        Ok(())
    }

    async fn query_usage_summary(
        &self,
        filter: UsageQueryFilter,
    ) -> Result<Vec<UsageSummaryRollup>, StoreError> {
        let client = self.pool.get().await.map_err(map_pool_error)?;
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
            .map_err(|e| map_pg_error("query_usage_summary failed", e))?;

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
