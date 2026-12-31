//! Idempotent NDJSON transcript importer for dual-track cutovers.
//!
//! Imports `ExternalTranscriptIngest` JSONL/NDJSON records (for example exported from a legacy
//! gateway running side-by-side during partial cutover) into `agent-gateway`'s forever transcript
//! store. Every record is deduplicated on `(source_gateway, source_record_id)` so repeated runs
//! never double-count records and never drop raw payloads.

use std::collections::HashSet;
use std::fmt::{self, Display};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;

use gateway_core::redact_secrets;
use gateway_store::{create_pool, PostgresOptions};
use gateway_transcripts::{
    ExternalTranscriptIngest, ParquetBufferConfig, PostgresTranscriptStore, S3Client, S3Config,
    S3TranscriptStore, TranscriptRecorder, TranscriptRecorderConfig, TranscriptStore,
};
use serde::Serialize;

use crate::error::MigrateError;

/// Summary returned by [`import_transcripts_ndjson`].
#[derive(Debug, Clone, Serialize)]
pub struct TranscriptImportReport {
    pub target: String,
    pub dry_run: bool,
    pub total_lines: usize,
    pub inserted: usize,
    pub deduplicated: usize,
    pub rejected: usize,
    pub dropped_rows: u64,
    pub errors: Vec<String>,
}

impl Display for TranscriptImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = if self.dry_run { "dry-run" } else { "apply" };
        write!(
            f,
            "transcripts ({mode}, target={}): total={} inserted={} deduplicated={} rejected={} dropped={}",
            self.target,
            self.total_lines,
            self.inserted,
            self.deduplicated,
            self.rejected,
            self.dropped_rows
        )
    }
}

/// Imports an NDJSON file of [`ExternalTranscriptIngest`] records into Postgres (or dry-run).
///
/// When `apply` is `true`, writes directly into Postgres after ensuring migration
/// `0006_transcript_storage.sql` is applied. When `apply` is `false` (dry-run), validates every
/// line and simulates deduplication using a lightweight key set (never retaining payloads in
/// memory); if `target_pg_url` is provided, also checks read-only Postgres connectivity without
/// mutating data.
pub async fn import_transcripts_ndjson(
    input_path: &Path,
    default_source_gateway: Option<&str>,
    target_pg_url: Option<&str>,
    apply: bool,
    skip_rejected: bool,
) -> Result<TranscriptImportReport, MigrateError> {
    import_transcripts_ndjson_with_s3(
        input_path,
        default_source_gateway,
        target_pg_url,
        None,
        apply,
        skip_rejected,
    )
    .await
}

/// Imports an NDJSON file of [`ExternalTranscriptIngest`] records into either direct-to-S3
/// Parquet + content-addressed chunks (`s3_config = Some(...)`) or Postgres
/// (`s3_config = None`).
pub async fn import_transcripts_ndjson_with_s3(
    input_path: &Path,
    default_source_gateway: Option<&str>,
    target_pg_url: Option<&str>,
    s3_config: Option<S3Config>,
    apply: bool,
    skip_rejected: bool,
) -> Result<TranscriptImportReport, MigrateError> {
    let file = File::open(input_path).map_err(|err| {
        MigrateError::Source(format!(
            "cannot open transcript NDJSON {}: {err}",
            input_path.display()
        ))
    })?;
    let reader = BufReader::new(file);

    let target = if s3_config.is_some() {
        "s3"
    } else if target_pg_url.is_some() {
        "postgres"
    } else {
        "none"
    }
    .to_string();

    let (recorder, s3_store_to_flush): (
        Option<TranscriptRecorder>,
        Option<Arc<S3TranscriptStore>>,
    ) = if apply {
        if let Some(cfg) = s3_config {
            let client = S3Client::new(cfg)
                .map_err(|err| MigrateError::Target(format!("cannot create S3 client: {err}")))?;
            let s3 = Arc::new(S3TranscriptStore::new(
                client,
                ParquetBufferConfig::default(),
            ));
            let rec = TranscriptRecorder::new(s3.clone(), TranscriptRecorderConfig::default());
            (Some(rec), Some(s3))
        } else {
            let url = target_pg_url.ok_or_else(|| {
                MigrateError::Config(
                    "--target-pg-url or S3 target config is required with --apply".to_string(),
                )
            })?;
            let pool = create_pool(url, &PostgresOptions::default()).map_err(|err| {
                MigrateError::Target(format!("cannot create Postgres pool: {err}"))
            })?;
            let pg = Arc::new(PostgresTranscriptStore::from_pool(pool));
            pg.run_migrations().await.map_err(|err| {
                MigrateError::Target(format!("failed to apply transcript migration 0006: {err}"))
            })?;
            (
                Some(TranscriptRecorder::new(
                    pg,
                    TranscriptRecorderConfig::default(),
                )),
                None,
            )
        }
    } else {
        if let Some(cfg) = s3_config {
            cfg.validate()
                .map_err(|err| MigrateError::Config(format!("invalid S3 config: {err}")))?;
        } else if let Some(url) = target_pg_url {
            let pool = create_pool(url, &PostgresOptions::default()).map_err(|err| {
                MigrateError::Target(format!("cannot create Postgres pool: {err}"))
            })?;
            let client = pool.get().await.map_err(|err| {
                MigrateError::Target(format!("cannot connect to target Postgres: {err}"))
            })?;
            client.simple_query("SELECT 1").await.map_err(|err| {
                MigrateError::Target(format!("target Postgres readiness check failed: {err}"))
            })?;
        }
        (None, None)
    };

    let mut dry_run_keys: HashSet<(String, String)> = HashSet::new();

    let mut report = TranscriptImportReport {
        target,
        dry_run: !apply,
        total_lines: 0,
        inserted: 0,
        deduplicated: 0,
        rejected: 0,
        dropped_rows: 0,
        errors: Vec::new(),
    };

    let mut read_error: Option<MigrateError> = None;
    for (idx, line) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let raw = match line {
            Ok(raw) => raw,
            Err(err) => {
                read_error = Some(MigrateError::Source(format!(
                    "failed reading line {line_no} of {}: {err}",
                    input_path.display()
                )));
                break;
            }
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        report.total_lines += 1;
        let mut item: ExternalTranscriptIngest = match serde_json::from_str(trimmed) {
            Ok(parsed) => parsed,
            Err(err) => {
                report.rejected += 1;
                let safe_err = redact_secrets(&err.to_string(), &[]);
                report
                    .errors
                    .push(format!("line {line_no}: invalid JSON ({safe_err})"));
                if !skip_rejected {
                    break;
                }
                continue;
            }
        };
        if item.source_gateway.trim().is_empty() {
            if let Some(default_gw) = default_source_gateway {
                item.source_gateway = default_gw.to_string();
            }
        }
        if let Some(ref recorder) = recorder {
            match recorder.ingest_external(item).await {
                Ok(outcome) => {
                    if outcome.inserted {
                        report.inserted += 1;
                    } else {
                        report.deduplicated += 1;
                    }
                }
                Err(err) => {
                    report.rejected += 1;
                    let safe_err = redact_secrets(&err.to_string(), &[]);
                    report.errors.push(format!("line {line_no}: {safe_err}"));
                    if !skip_rejected {
                        break;
                    }
                }
            }
        } else {
            // Dry-run: validate the record and track deduplication by key only so large
            // imports never hold payload bytes in memory (L4).
            match gateway_transcripts::validate_external_ingest(&item) {
                Ok(()) => {
                    let key = (
                        item.source_gateway.trim().to_string(),
                        item.source_record_id.trim().to_string(),
                    );
                    if dry_run_keys.insert(key) {
                        report.inserted += 1;
                    } else {
                        report.deduplicated += 1;
                    }
                }
                Err(err) => {
                    report.rejected += 1;
                    let safe_err = redact_secrets(&err.to_string(), &[]);
                    report.errors.push(format!("line {line_no}: {safe_err}"));
                    if !skip_rejected {
                        break;
                    }
                }
            }
        }
    }

    if let Some(s3) = s3_store_to_flush {
        let flush_res = s3.flush().await;
        let dropped = s3.s3_metrics().parquet_dropped_rows_total;
        report.dropped_rows = dropped;
        if dropped > 0 {
            report.errors.push(format!(
                "S3 Parquet buffer dropped {dropped} row(s) during transcript import"
            ));
        }
        if let Some(err) = read_error {
            if let Err(flush_err) = flush_res {
                return Err(MigrateError::Source(format!(
                    "{err} (and failed to flush {} already-ingested S3 row(s): {flush_err})",
                    report.inserted
                )));
            }
            return Err(err);
        }
        flush_res
            .map_err(|err| MigrateError::Target(format!("failed to flush S3 Parquet: {err}")))?;
    } else if let Some(err) = read_error {
        return Err(err);
    }

    Ok(report)
}
