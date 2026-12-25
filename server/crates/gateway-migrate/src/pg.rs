//! Postgres connections that never fall back to plaintext on their own.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use gateway_store::validate_tls_policy;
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
    /// Allows `sslmode=disable` to a host that is not the local one.
    pub allow_insecure_plaintext_db: bool,
}

/// Connects to `url`. The error never quotes the URL, because it can hold a password.
pub async fn connect(url: &str, options: &ConnectOptions) -> Result<Client, MigrateError> {
    let mut config = Config::from_str(url)
        .map_err(|_| MigrateError::Config("a Postgres URL is not valid".to_string()))?;
    let use_tls = validate_tls_policy(url, options.allow_insecure_plaintext_db)
        .map_err(|err| MigrateError::Config(err.to_string()))?;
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
            .connect(tls_connector(options)?)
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
    use super::*;

    #[tokio::test]
    async fn plaintext_to_a_remote_host_is_refused_before_a_connection() {
        let url = "postgres://user:hunter2@db.example.com/x?sslmode=disable";
        let err = connect(url, &ConnectOptions::default()).await.unwrap_err();
        assert!(err.to_string().contains("plaintext"), "{err}");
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
