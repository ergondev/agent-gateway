//! The `agent-gateway-migrate` command line.

use std::fmt::Display;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use crate::error::MigrateError;
use crate::import::{self, ImportOptions};
use crate::parity::{self, LiveUrls, Outcome, Scenarios};
use crate::pg::{connect, ConnectOptions};
use crate::registry::{read_registries, Registries};
use crate::report::{ImportReport, Mode};
use crate::source::{DirSource, PostgresSource, Source};
use crate::target::MemoryTarget;
use crate::target_postgres::PostgresTarget;
use crate::transcripts;

/// Moves the data of a legacy gateway to agent-gateway, and checks that both behave the same.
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
    /// Compare agent-gateway with the recorded contract of the legacy gateway, and with live URLs.
    Parity(ParityArgs),
    /// Idempotently import NDJSON transcripts from a side-by-side legacy gateway during cutover.
    Transcripts(TranscriptArgs),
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

    /// Remove imported usage rows that the source no longer has, for each time in the source. Use it
    /// only with a complete source: a partial export would delete valid history.
    #[arg(long)]
    allow_reconcile_delete: bool,

    /// PEM file with the certificate authority of a Postgres server.
    #[arg(long, value_name = "FILE")]
    pg_ca_file: Option<PathBuf>,

    /// Allow sslmode=disable for a Postgres server on another host.
    #[arg(long)]
    allow_insecure_plaintext_db: bool,
}

#[derive(Debug, Args)]
struct ParityArgs {
    /// Compare with recorded scenarios, which every run does. FILE replaces those of this build.
    #[arg(long, value_name = "FILE")]
    fixtures: Option<Option<PathBuf>>,

    /// Base URL of the running legacy gateway, without credentials, a query or a fragment.
    // Not parsed by clap, because its errors quote the value.
    #[arg(long, value_name = "URL", requires = "candidate_url")]
    legacy_url: Option<String>,

    /// Base URL of the running agent-gateway.
    #[arg(long, value_name = "URL", requires = "legacy_url")]
    candidate_url: Option<String>,
}

#[derive(Debug, Args)]
struct TranscriptArgs {
    /// Path to an NDJSON file of ExternalTranscriptIngest records.
    #[arg(long, value_name = "FILE")]
    input: PathBuf,

    /// Default source_gateway label applied when a record omits it (e.g. ergon-gateway).
    #[arg(long, value_name = "NAME")]
    source_gateway: Option<String>,

    /// Postgres URL of agent-gateway.
    #[arg(
        long,
        value_name = "URL",
        env = "GATEWAY_MIGRATE_TARGET_PG_URL",
        hide_env_values = true
    )]
    target_pg_url: Option<String>,

    /// Validate and simulate deduplication without writing to Postgres. This is the default.
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,

    /// Write deduplicated transcripts to --target-pg-url.
    #[arg(long, requires = "target_pg_url")]
    apply: bool,

    /// Continue importing remaining lines if a line fails validation.
    #[arg(long)]
    skip_rejected: bool,
}

/// The result of a command that ran to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success,
    /// A row was rejected or a gate failed.
    Failure,
    /// Nothing failed, but source rows were not written or a gate has nothing to compare.
    Incomplete,
}

/// Runs a command and prints its report.
pub async fn run(cli: Cli) -> Result<Status, MigrateError> {
    match cli.command {
        Command::Import(args) => {
            let report = run_import(&args).await?;
            print(&report)?;
            Ok(if !accepted(&report, &args) {
                Status::Failure
            } else if report.is_incomplete() {
                Status::Incomplete
            } else {
                Status::Success
            })
        }
        Command::Parity(args) => {
            let scenarios = match args.fixtures.flatten() {
                Some(path) => Scenarios::read(&path)?,
                None => Scenarios::recorded()?,
            };
            let live = args
                .legacy_url
                .zip(args.candidate_url)
                .map(|(legacy, candidate)| LiveUrls::parse(&legacy, &candidate))
                .transpose()?;
            let report = parity::run(&scenarios, live.as_ref()).await?;
            print(&report)?;
            Ok(match report.outcome {
                Outcome::Pass => Status::Success,
                Outcome::Unsupported => Status::Incomplete,
                Outcome::Fail => Status::Failure,
            })
        }
        Command::Transcripts(args) => {
            let report = transcripts::import_transcripts_ndjson(
                &args.input,
                args.source_gateway.as_deref(),
                args.target_pg_url.as_deref(),
                args.apply,
                args.skip_rejected,
            )
            .await?;
            print(&report)?;
            Ok(if report.rejected > 0 && !args.skip_rejected {
                Status::Failure
            } else if report.dry_run {
                Status::Incomplete
            } else {
                Status::Success
            })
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
    let import_options = |mode| ImportOptions {
        mode,
        reconcile_delete: args.allow_reconcile_delete,
    };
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
        return import::run(source.as_mut(), &mut target, import_options(Mode::DryRun)).await;
    };
    let mut target_client = connect(url, &options).await?;
    if !args.apply {
        let mut target = PostgresTarget::open_read_only(&mut target_client).await?;
        return import::run(source.as_mut(), &mut target, import_options(Mode::DryRun)).await;
    }
    let mut target = PostgresTarget::open(&mut target_client).await?;
    let mut report = import::run(source.as_mut(), &mut target, import_options(Mode::Apply)).await?;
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
        let Command::Import(args) = parse(&dir).unwrap().command else {
            panic!("not an import");
        };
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

    #[test]
    fn a_live_comparison_needs_both_urls() {
        assert!(parse(&["parity"]).is_ok());
        assert!(parse(&["parity", "--fixtures"]).is_ok());
        assert!(parse(&["parity", "--legacy-url", "http://127.0.0.1:1"]).is_err());
        assert!(parse(&["parity", "--candidate-url", "http://127.0.0.1:1"]).is_err());
    }
}
