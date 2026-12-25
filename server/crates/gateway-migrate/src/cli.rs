//! The `agent-gateway-migrate` command line.

use std::fmt::Display;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use crate::error::MigrateError;
use crate::import;
use crate::pg::{connect, ConnectOptions};
use crate::registry::{read_registries, Registries};
use crate::report::{ImportReport, Mode};
use crate::source::{DirSource, PostgresSource, Source};
use crate::target::MemoryTarget;
use crate::target_postgres::PostgresTarget;

/// Moves the data of a legacy gateway to agent-gateway.
///
/// The result goes to standard output as JSON and to standard error as text.
#[derive(Debug, Parser)]
#[command(name = "agent-gateway-migrate", version)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Import apps, account pools and the usage history. Without --apply, nothing is written.
    Import(ImportArgs),
}

#[derive(Debug, Args)]
struct ImportArgs {
    /// Postgres URL of the legacy gateway.
    #[arg(
        long,
        value_name = "URL",
        env = "GATEWAY_MIGRATE_SOURCE_PG_URL",
        hide_env_values = true,
        required_unless_present = "source_dir",
        conflicts_with = "source_dir"
    )]
    source_pg_url: Option<String>,

    /// Export directory with gateway_apps.jsonl, gateway_usage.jsonl and identities/<provider>.json.
    #[arg(long, value_name = "DIR")]
    source_dir: Option<PathBuf>,

    /// Account registries for --source-pg-url, one <provider>.json per legacy provider.
    #[arg(long, value_name = "DIR", conflicts_with = "source_dir")]
    identities_dir: Option<PathBuf>,

    /// Postgres URL of agent-gateway. A dry run without it compares with an empty database.
    #[arg(
        long,
        value_name = "URL",
        env = "GATEWAY_MIGRATE_TARGET_PG_URL",
        hide_env_values = true
    )]
    target_pg_url: Option<String>,

    /// Report what an import would do. This is the default.
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,

    /// Write to --target-pg-url in one transaction.
    #[arg(long, requires = "target_pg_url")]
    apply: bool,

    /// Import the other rows when some are rejected.
    #[arg(long)]
    skip_rejected: bool,

    /// PEM file with the certificate authority of a Postgres server.
    #[arg(long, value_name = "FILE")]
    pg_ca_file: Option<PathBuf>,

    /// Allow sslmode=disable for a Postgres server on another host.
    #[arg(long)]
    allow_insecure_plaintext_db: bool,
}

/// Runs a command and prints its report. Returns `false` when rows were rejected.
pub async fn run(cli: Cli) -> Result<bool, MigrateError> {
    match cli.command {
        Command::Import(args) => {
            let report = run_import(&args).await?;
            print(&report)?;
            Ok(accepted(&report, &args))
        }
    }
}

fn accepted(report: &ImportReport, args: &ImportArgs) -> bool {
    report.rejected_rows == 0 || args.skip_rejected
}

fn print(report: &(impl Serialize + Display)) -> Result<(), MigrateError> {
    let json = serde_json::to_string_pretty(report)
        .map_err(|err| MigrateError::Config(format!("cannot encode the report: {err}")))?;
    eprintln!("{report}");
    println!("{json}");
    Ok(())
}

async fn run_import(args: &ImportArgs) -> Result<ImportReport, MigrateError> {
    let options = ConnectOptions {
        ca_file: args.pg_ca_file.clone(),
        allow_insecure_plaintext_db: args.allow_insecure_plaintext_db,
    };
    let mut source_client;
    let mut source: Box<dyn Source + '_> = match (&args.source_dir, &args.source_pg_url) {
        (Some(dir), _) => Box::new(DirSource::open(dir)?),
        (None, Some(url)) => {
            let registries = match &args.identities_dir {
                Some(dir) => read_registries(dir)?,
                None => Registries::new(),
            };
            source_client = connect(url, &options).await?;
            Box::new(PostgresSource::open(&mut source_client, registries).await?)
        }
        (None, None) => {
            return Err(MigrateError::Config("a source is required".to_string()));
        }
    };

    let Some(url) = &args.target_pg_url else {
        let mut target = MemoryTarget::default();
        return import::run(source.as_mut(), &mut target, Mode::DryRun).await;
    };
    let mut target_client = connect(url, &options).await?;
    if !args.apply {
        let mut target = PostgresTarget::open_read_only(&mut target_client).await?;
        return import::run(source.as_mut(), &mut target, Mode::DryRun).await;
    }
    let mut target = PostgresTarget::open(&mut target_client).await?;
    let mut report = import::run(source.as_mut(), &mut target, Mode::Apply).await?;
    // Without the commit, dropping the target rolls everything back.
    if accepted(&report, args) {
        target.commit().await?;
        report.committed = true;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["agent-gateway-migrate"].iter().chain(args))
    }

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn an_import_writes_only_with_apply_and_a_target() {
        let dir = ["import", "--source-dir", "x"];
        let Command::Import(args) = parse(&dir).unwrap().command;
        assert!(!args.apply);
        assert!(parse(&["import"]).is_err());
        assert!(parse(&["import", "--source-dir", "x", "--apply"]).is_err());
        let both = [
            "import",
            "--source-dir",
            "x",
            "--target-pg-url",
            "u",
            "--apply",
            "--dry-run",
        ];
        assert!(parse(&both).is_err());
    }
}
