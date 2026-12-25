use gateway_core::redact_secrets;
use thiserror::Error;

/// Failure of an import or of the parity harness.
///
/// Messages never carry a source value, a connection URL or a credential.
#[derive(Debug, Error)]
pub enum MigrateError {
    #[error("invalid arguments: {0}")]
    Config(String),

    #[error("cannot read the legacy source: {0}")]
    Source(String),

    #[error("cannot use the target database: {0}")]
    Target(String),

    #[error("reconciliation failed, nothing was committed: {0}")]
    Reconcile(String),

    #[error("parity harness failed: {0}")]
    Parity(String),
}

/// Describes a Postgres error by its code and message only.
///
/// The `DETAIL` and `CONTEXT` lines of a server error can quote row contents, so they are dropped.
pub(crate) fn describe_pg_error(err: &tokio_postgres::Error) -> String {
    let text = match err.as_db_error() {
        Some(db) => format!("{} (SQLSTATE {})", db.message(), db.code().code()),
        None => err.to_string(),
    };
    redact_secrets(&text, &[])
}

pub(crate) fn source_pg(context: &str, err: &tokio_postgres::Error) -> MigrateError {
    MigrateError::Source(format!("{context}: {}", describe_pg_error(err)))
}

pub(crate) fn target_pg(context: &str, err: &tokio_postgres::Error) -> MigrateError {
    MigrateError::Target(format!("{context}: {}", describe_pg_error(err)))
}
