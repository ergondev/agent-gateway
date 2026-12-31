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
use crate::s3_import;
use crate::source::{DirSource, PostgresSource, Source};
use crate::target::MemoryTarget;
use crate::target_postgres::PostgresTarget;
use crate::transcripts;
use gateway_transcripts::S3Config;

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
    /// Import historical legacy gateway_usage rows directly into Hive-partitioned S3 Parquet.
    UsageS3(UsageS3Args),
    /// Verify legacy gateway_usage totals against deduplicated S3 Parquet (`usage_ledger_deduped`).
    VerifyUsageParity(VerifyUsageParityArgs),
}

#[derive(Debug, Args, Default)]
struct S3TargetArgs {
    /// S3-compatible endpoint URL (or env GATEWAY_S3_ENDPOINT).
    #[arg(long, value_name = "URL", env = "GATEWAY_S3_ENDPOINT")]
    s3_endpoint: Option<String>,

    /// Target S3 bucket name (or env GATEWAY_S3_BUCKET).
    #[arg(long, value_name = "BUCKET", env = "GATEWAY_S3_BUCKET")]
    s3_bucket: Option<String>,

    /// S3 key prefix (default: agent-gateway, or env GATEWAY_S3_PREFIX).
    #[arg(long, value_name = "PREFIX", env = "GATEWAY_S3_PREFIX")]
    s3_prefix: Option<String>,

    /// S3 signing region (default: us-east-1, or env GATEWAY_S3_REGION).
    #[arg(long, value_name = "REGION", env = "GATEWAY_S3_REGION")]
    s3_region: Option<String>,

    /// Force path-style S3 requests (`/<bucket>/<key>`).
    #[arg(long)]
    s3_force_path_style: Option<bool>,
}

impl S3TargetArgs {
    fn is_configured(&self) -> bool {
        self.s3_bucket.is_some()
            || self.s3_endpoint.is_some()
            || self.s3_prefix.is_some()
            || self.s3_region.is_some()
            || self.s3_force_path_style.is_some()
    }

    fn into_config(self) -> Result<S3Config, MigrateError> {
        let bucket = self
            .s3_bucket
            .or_else(|| std::env::var("GATEWAY_S3_BUCKET").ok())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                MigrateError::Config(
                    "--s3-bucket (or GATEWAY_S3_BUCKET) is required for S3 mode".to_string(),
                )
            })?;
        let region = self
            .s3_region
            .or_else(|| std::env::var("GATEWAY_S3_REGION").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = self
            .s3_endpoint
            .or_else(|| std::env::var("GATEWAY_S3_ENDPOINT").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let prefix = self
            .s3_prefix
            .or_else(|| std::env::var("GATEWAY_S3_PREFIX").ok())
            .map(|p| gateway_transcripts::normalize_prefix(&p))
            .unwrap_or_else(|| "agent-gateway".to_string());
        let force_path_style = self.s3_force_path_style.unwrap_or_else(|| {
            std::env::var("GATEWAY_S3_FORCE_PATH_STYLE")
                .ok()
                .map(|v| {
                    matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                })
                .unwrap_or(true)
        });
        let access_key_id = std::env::var("GATEWAY_S3_ACCESS_KEY_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("AWS_ACCESS_KEY_ID")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .ok_or_else(|| {
                MigrateError::Config(
                    "GATEWAY_S3_ACCESS_KEY_ID or AWS_ACCESS_KEY_ID is required for S3 mode"
                        .to_string(),
                )
            })?;
        let secret_access_key = std::env::var("GATEWAY_S3_SECRET_ACCESS_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("AWS_SECRET_ACCESS_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .ok_or_else(|| {
                MigrateError::Config(
                    "GATEWAY_S3_SECRET_ACCESS_KEY or AWS_SECRET_ACCESS_KEY is required for S3 mode"
                        .to_string(),
                )
            })?;
        let session_token = std::env::var("GATEWAY_S3_SESSION_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("AWS_SESSION_TOKEN")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        let cfg = S3Config {
            endpoint,
            region,
            bucket,
            prefix,
            force_path_style,
            access_key_id,
            secret_access_key,
            session_token,
            head_check_enabled: true,
            request_timeout: std::time::Duration::from_secs(30),
        };
        cfg.validate()
            .map_err(|e| MigrateError::Config(format!("invalid S3 config: {e}")))?;
        Ok(cfg)
    }
}

#[derive(Debug, Args)]
struct UsageS3Args {
    /// Export directory containing gateway_usage.jsonl.
    #[arg(long, value_name = "DIR")]
    source_dir: PathBuf,

    #[command(flatten)]
    s3: S3TargetArgs,

    /// Validate and summarize without uploading Parquet objects. This is the default.
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,

    /// Upload partitioned usage_ledger Parquet objects to S3.
    #[arg(long)]
    apply: bool,

    /// Continue importing remaining rows if a row fails validation.
    #[arg(long)]
    skip_rejected: bool,
}

#[derive(Debug, Args)]
struct VerifyUsageParityArgs {
    /// Export directory containing gateway_usage.jsonl.
    #[arg(long, value_name = "DIR")]
    source_dir: PathBuf,

    #[command(flatten)]
    s3: S3TargetArgs,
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

    /// Write deduplicated transcripts to --target-pg-url or S3.
    #[arg(long)]
    apply: bool,

    #[command(flatten)]
    s3: S3TargetArgs,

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
            let s3_config = if args.s3.is_configured() {
                Some(args.s3.into_config()?)
            } else {
                None
            };
            let report = transcripts::import_transcripts_ndjson_with_s3(
                &args.input,
                args.source_gateway.as_deref(),
                args.target_pg_url.as_deref(),
                s3_config,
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
        Command::UsageS3(args) => {
            let s3_config = args.s3.into_config()?;
            let mut source = DirSource::open(&args.source_dir)?;
            let report = s3_import::import_usage_to_s3(
                &mut source,
                s3_config,
                args.apply,
                args.skip_rejected,
            )
            .await?;
            print(&report)?;
            Ok(if report.rejected_rows > 0 && !args.skip_rejected {
                Status::Failure
            } else if report.dry_run {
                Status::Incomplete
            } else {
                Status::Success
            })
        }
        Command::VerifyUsageParity(args) => {
            let s3_config = args.s3.into_config()?;
            let report = s3_import::verify_usage_s3_parity(&args.source_dir, s3_config).await?;
            print(&report)?;
            Ok(if report.passed {
                Status::Success
            } else {
                Status::Failure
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
