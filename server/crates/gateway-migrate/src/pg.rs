//! Postgres connections that never fall back to plaintext on their own.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use gateway_store::{normalize_postgres_url, validate_tls_policy};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Config, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::error::{describe_pg_error, MigrateError};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    /// PEM file with extra trusted root certificates, for a database with a private authority.
    pub ca_file: Option<PathBuf>,
    /// Allows `sslmode=disable` to a `host` or `hostaddr` that is not a loopback one.
    pub allow_insecure_plaintext_db: bool,
}

/// Connects to `url`. The error never quotes the URL, because it can hold a password.
pub async fn connect(url: &str, options: &ConnectOptions) -> Result<Client, MigrateError> {
    let (normalized_url, url_ca_file) =
        normalize_postgres_url(url).map_err(|err| MigrateError::Config(err.to_string()))?;
    let mut config = Config::from_str(&normalized_url)
        .map_err(|_| MigrateError::Config("a Postgres URL is not valid".to_string()))?;
    let use_tls = validate_tls_policy(&normalized_url, options.allow_insecure_plaintext_db)
        .map_err(|err| MigrateError::Config(err.to_string()))?;
    let mut effective_options = options.clone();
    if effective_options.ca_file.is_none() {
        effective_options.ca_file = url_ca_file.or_else(|| {
            std::env::var("PGSSLROOTCERT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });
    }
    if config.get_connect_timeout().is_none() {
        config.connect_timeout(CONNECT_TIMEOUT);
    }
    if config.get_application_name().is_none() {
        config.application_name("agent-gateway-migrate");
    }
    let failed = |err: tokio_postgres::Error| {
        MigrateError::Config(format!(
            "cannot connect to Postgres: {}",
            describe_pg_error(&err)
        ))
    };
    if use_tls {
        // The client default is to continue in plaintext when the server has no TLS.
        config.ssl_mode(SslMode::Require);
        let (client, connection) = config
            .connect(tls_connector(&effective_options)?)
            .await
            .map_err(failed)?;
        // A lost connection shows up as an error of the next query.
        tokio::spawn(connection);
        Ok(client)
    } else {
        let (client, connection) = config.connect(NoTls).await.map_err(failed)?;
        tokio::spawn(connection);
        Ok(client)
    }
}

fn tls_connector(options: &ConnectOptions) -> Result<MakeRustlsConnect, MigrateError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = &options.ca_file {
        let unreadable =
            || MigrateError::Config(format!("{} is not a PEM certificate file", path.display()));
        let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
            .and_then(Iterator::collect)
            .map_err(|_| unreadable())?;
        if certificates.is_empty() {
            return Err(unreadable());
        }
        for certificate in certificates {
            roots.add(certificate).map_err(|_| unreadable())?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| MigrateError::Config(format!("cannot set up TLS: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(config))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn plaintext_to_a_remote_host_is_refused_before_a_connection() {
        let url = "postgres://user:hunter2@db.example.com/x?sslmode=disable";
        let err = connect(url, &ConnectOptions::default()).await.unwrap_err();
        assert!(err.to_string().contains("plaintext"), "{err}");
        assert!(!err.to_string().contains("hunter2"), "{err}");
    }

    #[tokio::test]
    async fn plaintext_to_a_remote_hostaddr_is_refused_before_a_connection() {
        let url = "postgres://u:pw@localhost:5432/x?sslmode=disable&hostaddr=203.0.113.10";
        let err = connect(url, &ConnectOptions::default()).await.unwrap_err();
        assert!(err.to_string().contains("plaintext"), "{err}");
    }

    #[tokio::test]
    async fn a_server_without_tls_never_gets_a_plaintext_login() {
        for query in ["", "?sslmode=prefer"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 8];
                socket.read_exact(&mut request).await.unwrap();
                // "N" says that the server has no TLS.
                socket.write_all(b"N").await.unwrap();
                let mut login = Vec::new();
                let _ = socket.read_to_end(&mut login).await;
                (request, login)
            });
            let url = format!("postgres://user:hunter2@127.0.0.1:{port}/x{query}");
            assert!(connect(&url, &ConnectOptions::default()).await.is_err());
            let (request, login) = server.await.unwrap();
            assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47], "not an SSLRequest");
            assert!(login.is_empty(), "{query}: {login:?}");
        }

        // Duplicate sslmode parameters are rejected by validate_tls_policy before connecting.
        let dup_url = "postgres://user:hunter2@127.0.0.1:1/x?sslmode=require&sslmode=disable";
        let err = connect(dup_url, &ConnectOptions::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("more than one sslmode"), "{err}");
        assert!(!err.to_string().contains("hunter2"), "{err}");
    }

    #[tokio::test]
    async fn an_invalid_url_is_not_quoted() {
        let err = connect(
            "postgres://user:hunter2@host:port",
            &ConnectOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid arguments: a Postgres URL is not valid"
        );
    }
}
