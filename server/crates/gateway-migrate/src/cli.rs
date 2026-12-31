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
    #[arg(long, value_name = "URL")]
    s3_endpoint: Option<String>,

    /// Target S3 bucket name (or env GATEWAY_S3_BUCKET).
    #[arg(long, value_name = "BUCKET")]
    s3_bucket: Option<String>,

    /// S3 key prefix (default: agent-gateway, or env GATEWAY_S3_PREFIX).
    #[arg(long, value_name = "PREFIX")]
    s3_prefix: Option<String>,

    /// S3 signing region (default: us-east-1, or env GATEWAY_S3_REGION).
    #[arg(long, value_name = "REGION")]
    s3_region: Option<String>,

    /// Force path-style S3 requests (`/<bucket>/<key>`).
    #[arg(long)]
    s3_force_path_style: Option<bool>,
}

impl S3TargetArgs {
    fn has_cli_flags(&self) -> bool {
        self.s3_bucket.is_some()
            || self.s3_endpoint.is_some()
            || self.s3_prefix.is_some()
            || self.s3_region.is_some()
            || self.s3_force_path_style.is_some()
    }

    /// Builds an [`S3Config`] by starting from `S3Config::from_env()` (when configured) and
    /// applying explicit CLI flag overrides, matching server env parsing semantics.
    fn into_config(self) -> Result<S3Config, MigrateError> {
        let env_cfg = S3Config::from_env()
            .map_err(|e| MigrateError::Config(format!("invalid S3 env config: {e}")))?;

        let non_empty = |opt: Option<String>| -> Option<String> {
            opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        };

        let bucket = non_empty(self.s3_bucket)
            .or_else(|| env_cfg.as_ref().map(|c| c.bucket.clone()))
            .or_else(|| gateway_transcripts::s3::env_non_empty("GATEWAY_S3_BUCKET"))
            .ok_or_else(|| {
                MigrateError::Config(
                    "--s3-bucket (or GATEWAY_S3_BUCKET) is required for S3 mode".to_string(),
                )
            })?;
        let region = non_empty(self.s3_region)
            .or_else(|| env_cfg.as_ref().map(|c| c.region.clone()))
            .or_else(|| gateway_transcripts::s3::env_non_empty("GATEWAY_S3_REGION"))
            .unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = non_empty(self.s3_endpoint)
            .or_else(|| env_cfg.as_ref().map(|c| c.endpoint.clone()))
            .or_else(|| gateway_transcripts::s3::env_non_empty("GATEWAY_S3_ENDPOINT"))
            .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let prefix = match non_empty(self.s3_prefix) {
            Some(p) => gateway_transcripts::normalize_prefix(&p),
            None => env_cfg
                .as_ref()
                .map(|c| c.prefix.clone())
                .unwrap_or_else(|| {
                    gateway_transcripts::normalize_prefix(
                        &gateway_transcripts::s3::env_non_empty("GATEWAY_S3_PREFIX")
                            .unwrap_or_else(|| "agent-gateway".to_string()),
                    )
                }),
        };
        let force_path_style = match self.s3_force_path_style {
            Some(v) => v,
            None => match env_cfg {
                Some(ref c) => c.force_path_style,
                None => {
                    gateway_transcripts::s3::parse_env_bool("GATEWAY_S3_FORCE_PATH_STYLE", true)
                        .map_err(|e| MigrateError::Config(format!("invalid S3 env config: {e}")))?
                }
            },
        };
        let head_check_enabled = env_cfg.as_ref().is_none_or(|c| c.head_check_enabled);
        let request_timeout = env_cfg
            .as_ref()
            .map_or_else(|| std::time::Duration::from_secs(30), |c| c.request_timeout);
        let access_key_id = env_cfg
            .as_ref()
            .map(|c| c.access_key_id.clone())
            .or_else(|| gateway_transcripts::s3::env_non_empty("GATEWAY_S3_ACCESS_KEY_ID"))
            .or_else(|| gateway_transcripts::s3::env_non_empty("AWS_ACCESS_KEY_ID"))
            .ok_or_else(|| {
                MigrateError::Config(
                    "GATEWAY_S3_ACCESS_KEY_ID or AWS_ACCESS_KEY_ID is required for S3 mode"
                        .to_string(),
                )
            })?;
        let secret_access_key = env_cfg
            .as_ref()
            .map(|c| c.secret_access_key.clone())
            .or_else(|| gateway_transcripts::s3::env_non_empty("GATEWAY_S3_SECRET_ACCESS_KEY"))
            .or_else(|| gateway_transcripts::s3::env_non_empty("AWS_SECRET_ACCESS_KEY"))
            .ok_or_else(|| {
                MigrateError::Config(
                    "GATEWAY_S3_SECRET_ACCESS_KEY or AWS_SECRET_ACCESS_KEY is required for S3 mode"
                        .to_string(),
                )
            })?;
        let session_token = env_cfg
            .and_then(|c| c.session_token)
            .or_else(|| gateway_transcripts::s3::env_non_empty("GATEWAY_S3_SESSION_TOKEN"))
            .or_else(|| gateway_transcripts::s3::env_non_empty("AWS_SESSION_TOKEN"));

        let cfg = S3Config {
            endpoint,
            region,
            bucket,
            prefix,
            force_path_style,
            access_key_id,
            secret_access_key,
            session_token,
            head_check_enabled,
            request_timeout,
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

    /// Explicitly target S3 using `--s3-*` flags and/or `GATEWAY_S3_*` environment variables.
    #[arg(long)]
    target_s3: bool,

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

    /// Explicitly target S3 using `--s3-*` flags and/or `GATEWAY_S3_*` environment variables.
    #[arg(long)]
    target_s3: bool,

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

    /// Explicitly target S3 using `--s3-*` flags and/or `GATEWAY_S3_*` environment variables.
    #[arg(long)]
    target_s3: bool,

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
            let s3_requested = args.target_s3 || args.s3.has_cli_flags();
            if args.target_pg_url.is_some() && s3_requested {
                return Err(MigrateError::Config(
                    "--target-pg-url and S3 target flags (--target-s3 / --s3-*) are mutually exclusive"
                        .to_string(),
                ));
            }
            let (target_pg_url, s3_config) = if args.target_pg_url.is_some() {
                // Explicit Postgres target always wins; ignore ambient GATEWAY_S3_* env vars.
                (args.target_pg_url.as_deref(), None)
            } else if s3_requested {
                (None, Some(args.s3.into_config()?))
            } else {
                (None, None)
            };
            let report = transcripts::import_transcripts_ndjson_with_s3(
                &args.input,
                args.source_gateway.as_deref(),
                target_pg_url,
                s3_config,
                args.apply,
                args.skip_rejected,
            )
            .await?;
            print(&report)?;
            Ok(
                if (report.rejected > 0 && !args.skip_rejected) || report.dropped_rows > 0 {
                    Status::Failure
                } else if report.dry_run {
                    Status::Incomplete
                } else {
                    Status::Success
                },
            )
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

    #[tokio::test]
    async fn transcripts_explicit_pg_url_ignores_ambient_s3_env_vars() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("t.ndjson");
        std::fs::write(&input, "").unwrap();
        let cli = Cli::try_parse_from([
            "agent-gateway-migrate",
            "transcripts",
            "--input",
            input.to_str().unwrap(),
            "--target-pg-url",
            "postgres://127.0.0.1:1/nonexistent?sslmode=disable",
            "--apply",
        ])
        .unwrap();

        // Set ambient S3 env vars; explicit --target-pg-url must still target Postgres.
        std::env::set_var("GATEWAY_S3_BUCKET", "should-be-ignored");
        std::env::set_var("GATEWAY_S3_ENDPOINT", "http://127.0.0.1:1");
        std::env::set_var("GATEWAY_S3_ACCESS_KEY_ID", "ignored-ak");
        std::env::set_var("GATEWAY_S3_SECRET_ACCESS_KEY", "ignored-sk");
        let res = run(cli).await;
        std::env::remove_var("GATEWAY_S3_BUCKET");
        std::env::remove_var("GATEWAY_S3_ENDPOINT");
        std::env::remove_var("GATEWAY_S3_ACCESS_KEY_ID");
        std::env::remove_var("GATEWAY_S3_SECRET_ACCESS_KEY");

        let err = res.expect_err("expected Postgres connection error, not silent S3 success");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("postgres"),
            "expected Postgres target error, got: {msg}"
        );
    }

    #[tokio::test]
    async fn transcripts_rejects_mutually_exclusive_pg_and_s3_flags() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("t.ndjson");
        std::fs::write(&input, "").unwrap();
        let cli = Cli::try_parse_from([
            "agent-gateway-migrate",
            "transcripts",
            "--input",
            input.to_str().unwrap(),
            "--target-pg-url",
            "postgres://127.0.0.1:5432/gw",
            "--s3-bucket",
            "my-bucket",
            "--apply",
        ])
        .unwrap();
        let err = run(cli).await.unwrap_err();
        assert!(
            err.to_string().contains("mutually exclusive"),
            "unexpected error: {err}"
        );
    }
}
