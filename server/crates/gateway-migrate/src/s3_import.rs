//! Historical `gateway_usage` backfill into Hive-partitioned S3 Parquet (`usage_ledger`)
//! and deterministic parity verification against `usage_ledger_deduped` semantics.
//!
//! Writes:
//! - `<prefix>/usage/dt=YYYY-MM-DD/app=<sanitized_app>/part-import-<hash>.parquet`
//!
//! Re-running the import produces the exact same deterministic `ledger_id` for each legacy row
//! (and preserves multiplicity for true identical duplicates via occurrence index within the
//! fingerprint), so `usage_ledger_deduped` yields zero duplicates across repeated runs.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use arrow_array::{Array, BooleanArray, Int64Array, StringArray};
use bytes::Bytes;
use chrono::{DateTime, FixedOffset, Utc};
use gateway_transcripts::{
    encode_usage_parquet, sanitize_partition_value, S3Client, S3Config, UsageParquetRecord,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::error::MigrateError;
use crate::legacy::{decode, LegacyUsage};
use crate::source::{DirSource, Source};
use crate::usage::UsageRecord;

/// Default reporting day offset: ICT (UTC+07:00).
const ICT_OFFSET_SECS: i32 = 7 * 3600;

/// Maximum rows packed into a single Parquet part file during historical backfill.
const DEFAULT_PART_ROWS: usize = 50_000;

/// Deterministic positive-range `ledger_id` derived from a row fingerprint and its 0-based
/// occurrence index among identical rows in the source dataset.
///
/// The high bit is cleared so every value fits cleanly in signed 64-bit SQL `BIGINT` (`1..=i64::MAX`),
/// and bit 62 is set (`>= 1 << 62`) to reduce collision risk with sequential live Postgres IDs.
pub fn deterministic_ledger_id(fingerprint_hex: &str, occurrence: u64) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"agent-gateway-legacy-usage-ledger-id-v1\0");
    hasher.update(fingerprint_hex.as_bytes());
    hasher.update(b"\0");
    hasher.update(occurrence.to_le_bytes());
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest[..8]);
    let raw = u64::from_le_bytes(buf);
    // Keep strictly positive and in the upper half of positive i64 (`0x4000_0000_0000_0000..=i64::MAX`).
    ((raw & 0x3FFF_FFFF_FFFF_FFFF) | 0x4000_0000_0000_0000) as i64
}

/// Converts a UTC timestamp into its ICT (`UTC+07:00`) reporting calendar day (`YYYY-MM-DD`).
pub fn ict_day(ts: DateTime<Utc>) -> String {
    let offset = FixedOffset::east_opt(ICT_OFFSET_SECS).expect("ICT offset is valid");
    ts.with_timezone(&offset).format("%Y-%m-%d").to_string()
}

/// Converts a legacy [`UsageRecord`] into a [`UsageParquetRecord`] matching
/// `spec/sql/hoarddb_athena_tables.sql` (`usage_ledger`).
///
/// Note on token accounting:
/// - In `UsageRecord`, `input_tokens` already equals `legacy.input_tokens + legacy.cache_write_tokens`
///   for legacy Postgres compatibility. In Parquet (`usage_ledger`), `input_tokens` and
///   `cache_write_tokens` are separate columns, so we subtract `cache_write_tokens` here.
/// - Legacy `output_tokens` includes reasoning tokens, whereas live `usage_ledger` stores answer
///   tokens without reasoning (`gateway-metering/src/usage.rs`). We subtract `reasoning_tokens`
///   and clamp at `0` so malformed legacy rows where `reasoning_tokens > output_tokens` never
///   produce negative token counts.
/// - `charged_tokens` follows `Usage::capped_tokens()`: all token classes except cache reads
///   (`input_tokens + cache_write_tokens + output_tokens + reasoning_tokens`).
pub fn usage_record_to_parquet(row: &UsageRecord, ledger_id: i64) -> UsageParquetRecord {
    let uncached_input = row
        .input_tokens
        .saturating_sub(row.cache_write_tokens)
        .max(0);
    let reasoning_tokens = row.reasoning_tokens.unwrap_or(0).max(0);
    let answer_output = row.output_tokens.saturating_sub(reasoning_tokens).max(0);
    let charged_tokens = uncached_input
        .saturating_add(row.cache_write_tokens.max(0))
        .saturating_add(answer_output)
        .saturating_add(reasoning_tokens);
    let has_tokens = row.input_tokens > 0 || row.output_tokens > 0 || row.cached_tokens > 0;
    let unpriced = has_tokens && row.cost_usd_micros.is_none();

    UsageParquetRecord {
        recorded_at: row.created_at,
        admitted_at: None,
        ledger_id,
        app_id: row.app_name.clone(),
        project: row.project_id.clone(),
        issue_id: None,
        agent_id: None,
        session_id: row.session_id.clone(),
        provider: row.provider.clone(),
        account_id: row.account.clone(),
        model: row.model.clone(),
        modality: "text".to_string(),
        track: row.track.clone(),
        status_code: Some(row.status_code),
        input_tokens: uncached_input,
        output_tokens: answer_output,
        cache_read_tokens: row.cached_tokens,
        cache_write_tokens: row.cache_write_tokens,
        reasoning_tokens,
        tts_characters: 0,
        audio_input_ms: 0,
        audio_output_ms: 0,
        cost_usd_micros: row.cost_usd_micros,
        charged_tokens,
        unpriced,
        estimated: false,
    }
}

/// Deterministic grouping key for legacy-vs-Parquet parity checks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ParityBucketKey {
    pub dt: String,
    pub app_id: String,
    pub project: Option<String>,
    pub provider: String,
    pub model: String,
}

impl fmt::Display for ParityBucketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} | {} | {} | {} | {}",
            self.dt,
            self.app_id,
            self.project.as_deref().unwrap_or("unassigned"),
            self.provider,
            self.model
        )
    }
}

/// Aggregated counters compared during legacy-vs-Parquet parity verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ParityTotals {
    pub requests: u64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub charged_tokens: i64,
    pub cost_usd_micros: i64,
    pub unpriced_count: u64,
}

impl ParityTotals {
    pub fn add_parquet(&mut self, row: &UsageParquetRecord) {
        self.add_fields(
            row.input_tokens,
            row.output_tokens,
            row.cache_read_tokens,
            row.cache_write_tokens,
            row.reasoning_tokens,
            row.charged_tokens,
            row.cost_usd_micros,
            row.unpriced,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_fields(
        &mut self,
        input_tokens: i64,
        output_tokens: i64,
        cache_read_tokens: i64,
        cache_write_tokens: i64,
        reasoning_tokens: i64,
        charged_tokens: i64,
        cost_usd_micros: Option<i64>,
        unpriced: bool,
    ) {
        self.requests += 1;
        self.input_tokens = self.input_tokens.saturating_add(input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(output_tokens);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(cache_read_tokens);
        self.cache_write_tokens = self.cache_write_tokens.saturating_add(cache_write_tokens);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(reasoning_tokens);
        self.charged_tokens = self.charged_tokens.saturating_add(charged_tokens);
        self.cost_usd_micros = self
            .cost_usd_micros
            .saturating_add(cost_usd_micros.unwrap_or(0));
        self.unpriced_count += u64::from(unpriced);
    }
}

/// Summary emitted by [`import_usage_to_s3`].
#[derive(Debug, Clone, Serialize)]
pub struct S3UsageImportReport {
    pub dry_run: bool,
    pub bucket: String,
    pub prefix: String,
    pub source_rows: u64,
    pub active_rows: u64,
    pub superseded_rows: u64,
    pub rejected_rows: u64,
    pub rows_prepared: u64,
    pub partitions_written: usize,
    pub parts_written: usize,
    pub parts_skipped_existing: usize,
    pub bytes_written: u64,
    pub totals: ParityTotals,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

impl fmt::Display for S3UsageImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = if self.dry_run { "dry-run" } else { "apply" };
        writeln!(
            f,
            "s3-usage-import ({mode}): bucket={} prefix={} source={} active={} superseded={} rejected={} partitions={} parts_written={} parts_skipped={} bytes={}",
            self.bucket,
            self.prefix,
            self.source_rows,
            self.active_rows,
            self.superseded_rows,
            self.rejected_rows,
            self.partitions_written,
            self.parts_written,
            self.parts_skipped_existing,
            self.bytes_written,
        )?;
        writeln!(
            f,
            "  totals: requests={} input={} output={} cache_read={} cache_write={} reasoning={} charged={} cost_usd_micros={} unpriced={}",
            self.totals.requests,
            self.totals.input_tokens,
            self.totals.output_tokens,
            self.totals.cache_read_tokens,
            self.totals.cache_write_tokens,
            self.totals.reasoning_tokens,
            self.totals.charged_tokens,
            self.totals.cost_usd_micros,
            self.totals.unpriced_count,
        )?;
        for warning in &self.warnings {
            writeln!(f, "  warning: {warning}")?;
        }
        for err in &self.errors {
            writeln!(f, "  error: {err}")?;
        }
        Ok(())
    }
}

/// Difference for a single `(dt, app_id, project, provider, model)` bucket.
#[derive(Debug, Clone, Serialize)]
pub struct ParityMismatch {
    pub key: ParityBucketKey,
    pub expected: ParityTotals,
    pub actual: ParityTotals,
}

/// Report emitted by [`verify_usage_s3_parity`].
#[derive(Debug, Clone, Serialize)]
pub struct S3UsageParityReport {
    pub passed: bool,
    pub bucket: String,
    pub prefix: String,
    pub parquet_files_scanned: usize,
    pub raw_parquet_rows: u64,
    pub deduped_parquet_rows: u64,
    pub duplicate_parquet_rows_ignored: u64,
    pub expected_totals: ParityTotals,
    pub actual_totals: ParityTotals,
    pub mismatches: Vec<ParityMismatch>,
}

impl fmt::Display for S3UsageParityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.passed { "PASS" } else { "FAIL" };
        writeln!(
            f,
            "s3-usage-parity ({status}): bucket={} prefix={} parquet_files={} raw_rows={} deduped_rows={} duplicates_ignored={} mismatches={}",
            self.bucket,
            self.prefix,
            self.parquet_files_scanned,
            self.raw_parquet_rows,
            self.deduped_parquet_rows,
            self.duplicate_parquet_rows_ignored,
            self.mismatches.len(),
        )?;
        writeln!(
            f,
            "  expected: requests={} input={} output={} cache_read={} cache_write={} reasoning={} charged={} cost_usd_micros={} unpriced={}",
            self.expected_totals.requests,
            self.expected_totals.input_tokens,
            self.expected_totals.output_tokens,
            self.expected_totals.cache_read_tokens,
            self.expected_totals.cache_write_tokens,
            self.expected_totals.reasoning_tokens,
            self.expected_totals.charged_tokens,
            self.expected_totals.cost_usd_micros,
            self.expected_totals.unpriced_count,
        )?;
        writeln!(
            f,
            "  actual:   requests={} input={} output={} cache_read={} cache_write={} reasoning={} charged={} cost_usd_micros={} unpriced={}",
            self.actual_totals.requests,
            self.actual_totals.input_tokens,
            self.actual_totals.output_tokens,
            self.actual_totals.cache_read_tokens,
            self.actual_totals.cache_write_tokens,
            self.actual_totals.reasoning_tokens,
            self.actual_totals.charged_tokens,
            self.actual_totals.cost_usd_micros,
            self.actual_totals.unpriced_count,
        )?;
        for m in &self.mismatches {
            writeln!(f, "  mismatch [{}]:", m.key)?;
            writeln!(
                f,
                "    expected: req={} in={} out={} cr={} cw={} rs={} chg={} cost={} unp={}",
                m.expected.requests,
                m.expected.input_tokens,
                m.expected.output_tokens,
                m.expected.cache_read_tokens,
                m.expected.cache_write_tokens,
                m.expected.reasoning_tokens,
                m.expected.charged_tokens,
                m.expected.cost_usd_micros,
                m.expected.unpriced_count,
            )?;
            writeln!(
                f,
                "    actual:   req={} in={} out={} cr={} cw={} rs={} chg={} cost={} unp={}",
                m.actual.requests,
                m.actual.input_tokens,
                m.actual.output_tokens,
                m.actual.cache_read_tokens,
                m.actual.cache_write_tokens,
                m.actual.reasoning_tokens,
                m.actual.charged_tokens,
                m.actual.cost_usd_micros,
                m.actual.unpriced_count,
            )?;
        }
        Ok(())
    }
}

/// Reads active legacy `gateway_usage` rows from a [`Source`] and maps them to deterministic
/// [`UsageParquetRecord`] rows grouped by UTC partition `(dt, sanitized_app)`.
#[allow(clippy::type_complexity)]
pub async fn load_legacy_usage_as_parquet(
    source: &mut dyn Source,
    skip_rejected: bool,
) -> Result<(Vec<UsageParquetRecord>, u64, u64, u64, Vec<String>), MigrateError> {
    let mut source_rows = 0u64;
    let mut active_rows = 0u64;
    let mut superseded_rows = 0u64;
    let mut errors = Vec::new();
    let mut occurrences: HashMap<String, u64> = HashMap::new();
    let mut out = Vec::new();

    loop {
        let batch = source.next_usage().await?;
        if batch.is_empty() {
            break;
        }
        for json in batch {
            source_rows += 1;
            let converted = match decode::<LegacyUsage>(&json).and_then(UsageRecord::from_legacy) {
                Ok(c) => c,
                Err(reason) => {
                    errors.push(format!("gateway_usage row {source_rows}: {reason}"));
                    if !skip_rejected {
                        return Ok((out, source_rows, active_rows, superseded_rows, errors));
                    }
                    continue;
                }
            };
            if !converted.active {
                superseded_rows += 1;
                continue;
            }
            active_rows += 1;
            let fp_hex = converted.record.fingerprint().to_hex();
            let occ = occurrences.entry(fp_hex.clone()).or_insert(0);
            let ledger_id = deterministic_ledger_id(&fp_hex, *occ);
            *occ += 1;
            out.push(usage_record_to_parquet(&converted.record, ledger_id));
        }
    }

    Ok((out, source_rows, active_rows, superseded_rows, errors))
}

/// Imports historical `gateway_usage` rows from `source` into Hive-partitioned S3 Parquet files.
///
/// Each partition chunk gets a deterministic part filename derived from the sorted `ledger_id`s
/// it contains, so re-running against the same dataset skips already-uploaded parts cleanly
/// (and even if a different chunking writes overlapping rows, `usage_ledger_deduped` eliminates
/// duplicates because `ledger_id` is deterministic).
pub async fn import_usage_to_s3(
    source: &mut dyn Source,
    s3_config: S3Config,
    apply: bool,
    skip_rejected: bool,
) -> Result<S3UsageImportReport, MigrateError> {
    s3_config
        .validate()
        .map_err(|e| MigrateError::Config(format!("invalid S3 config: {e}")))?;

    let (records, source_rows, active_rows, superseded_rows, errors) =
        load_legacy_usage_as_parquet(source, skip_rejected).await?;
    let rejected_rows = errors.len() as u64;

    let mut report = S3UsageImportReport {
        dry_run: !apply,
        bucket: s3_config.bucket.clone(),
        prefix: s3_config.prefix.clone(),
        source_rows,
        active_rows,
        superseded_rows,
        rejected_rows,
        rows_prepared: records.len() as u64,
        partitions_written: 0,
        parts_written: 0,
        parts_skipped_existing: 0,
        bytes_written: 0,
        totals: ParityTotals::default(),
        warnings: Vec::new(),
        errors,
    };

    for row in &records {
        report.totals.add_parquet(row);
    }

    if rejected_rows > 0 && !skip_rejected {
        return Ok(report);
    }

    // Group rows by `(utc_dt, sanitized_app)` matching `S3TranscriptStore` Hive layout.
    let mut partitions: BTreeMap<(String, String), Vec<UsageParquetRecord>> = BTreeMap::new();
    for row in records {
        let dt = row.recorded_at.format("%Y-%m-%d").to_string();
        let app = sanitize_partition_value(&row.app_id);
        partitions.entry((dt, app)).or_default().push(row);
    }
    report.partitions_written = partitions.len();

    let client = if apply {
        Some(Arc::new(S3Client::new(s3_config).map_err(|e| {
            MigrateError::Target(format!("cannot create S3 client: {e}"))
        })?))
    } else {
        None
    };

    for ((dt, app), mut rows) in partitions {
        rows.sort_by_key(|r| (r.recorded_at, r.ledger_id));
        for chunk in rows.chunks(DEFAULT_PART_ROWS) {
            let encoded = encode_usage_parquet(chunk).map_err(|e| {
                MigrateError::Target(format!("failed to encode usage Parquet: {e}"))
            })?;
            let part_name = deterministic_part_name(&encoded, chunk);
            if let Some(ref s3) = client {
                let key = s3
                    .config()
                    .usage_parquet_key_sanitized(&dt, &app, &part_name);
                match s3.head_object(&key).await {
                    Ok(true) => {
                        report.parts_skipped_existing += 1;
                    }
                    Ok(false) => {
                        let len = encoded.len() as u64;
                        s3.put_object(&key, encoded, "application/vnd.apache.parquet", &[])
                            .await
                            .map_err(|e| {
                                MigrateError::Target(format!(
                                    "failed to upload usage Parquet {key}: {e}"
                                ))
                            })?;
                        report.parts_written += 1;
                        report.bytes_written += len;
                    }
                    Err(e) => {
                        return Err(MigrateError::Target(format!(
                            "S3 HEAD check failed for {key}: {e}"
                        )));
                    }
                }
            } else {
                report.parts_written += 1;
                report.bytes_written += encoded.len() as u64;
            }
        }
    }

    Ok(report)
}

fn deterministic_part_name(encoded_parquet: &[u8], rows: &[UsageParquetRecord]) -> String {
    let mut hasher = Sha256::new();
    // Include the mapping version tag and full encoded Parquet bytes so a corrected mapping
    // never collides with or silently skips old incorrectly-mapped parts via HEAD.
    hasher.update(b"agent-gateway-usage-import-part-v2\0");
    hasher.update(encoded_parquet);
    hasher.update(b"\0");
    for r in rows {
        hasher.update(r.ledger_id.to_le_bytes());
    }
    let hex_digest = format!("{:x}", hasher.finalize());
    format!("part-import-{}.parquet", &hex_digest[..16])
}

/// Computes expected parity buckets from legacy source rows grouped by ICT day (`dt`), `app_id`,
/// `project`, `provider`, and `model`.
pub fn aggregate_expected_buckets(
    records: &[UsageParquetRecord],
) -> (BTreeMap<ParityBucketKey, ParityTotals>, ParityTotals) {
    let mut buckets: BTreeMap<ParityBucketKey, ParityTotals> = BTreeMap::new();
    let mut grand = ParityTotals::default();
    for row in records {
        let key = ParityBucketKey {
            dt: ict_day(row.recorded_at),
            app_id: row.app_id.clone(),
            project: row.project.clone(),
            provider: row.provider.clone(),
            model: row.model.clone(),
        };
        buckets.entry(key).or_default().add_parquet(row);
        grand.add_parquet(row);
    }
    (buckets, grand)
}

#[derive(Debug, Clone)]
struct DedupCandidate {
    estimated: bool,
    recorded_at: DateTime<Utc>,
    key: ParityBucketKey,
    input_tokens: i64,
    output_tokens: i64,
    cache_read_tokens: i64,
    cache_write_tokens: i64,
    reasoning_tokens: i64,
    charged_tokens: i64,
    cost_usd_micros: Option<i64>,
    unpriced: bool,
}

/// Verifies legacy `gateway_usage` source totals against imported S3 Parquet rows, applying the
/// exact deduplication rule of `usage_ledger_deduped` (`estimated ASC, recorded_at DESC` per
/// `ledger_id`).
pub async fn verify_usage_s3_parity(
    source_dir: &Path,
    s3_config: S3Config,
) -> Result<S3UsageParityReport, MigrateError> {
    let mut source = DirSource::open(source_dir)?;
    verify_usage_s3_parity_from_source(&mut source, s3_config).await
}

/// Same as [`verify_usage_s3_parity`], accepting any [`Source`] implementation.
pub async fn verify_usage_s3_parity_from_source(
    source: &mut dyn Source,
    s3_config: S3Config,
) -> Result<S3UsageParityReport, MigrateError> {
    s3_config
        .validate()
        .map_err(|e| MigrateError::Config(format!("invalid S3 config: {e}")))?;
    let (expected_rows, _src, _act, _sup, errors) =
        load_legacy_usage_as_parquet(source, false).await?;
    if let Some(first) = errors.first() {
        return Err(MigrateError::Source(format!(
            "legacy usage source has rejected row(s): {first}"
        )));
    }
    let (expected_buckets, expected_totals) = aggregate_expected_buckets(&expected_rows);

    let s3 = S3Client::new(s3_config.clone())
        .map_err(|e| MigrateError::Target(format!("cannot create S3 client: {e}")))?;
    let list_prefix = if s3_config.prefix.is_empty() {
        "usage/".to_string()
    } else {
        format!("{}/usage/", s3_config.prefix)
    };
    let keys = s3
        .list_objects(&list_prefix)
        .await
        .map_err(|e| MigrateError::Target(format!("S3 list failed for {list_prefix}: {e}")))?;

    let mut parquet_files_scanned = 0usize;
    let mut raw_parquet_rows = 0u64;
    let mut deduped: HashMap<i64, DedupCandidate> = HashMap::new();

    for key in keys {
        if !key.ends_with(".parquet") {
            continue;
        }
        parquet_files_scanned += 1;
        let Some(bytes) = s3
            .get_object(&key)
            .await
            .map_err(|e| MigrateError::Target(format!("S3 GET failed for {key}: {e}")))?
        else {
            continue;
        };
        let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(bytes))
            .map_err(|e| MigrateError::Target(format!("invalid Parquet {key}: {e}")))?
            .build()
            .map_err(|e| MigrateError::Target(format!("cannot read Parquet {key}: {e}")))?;

        for batch in reader {
            let batch = batch
                .map_err(|e| MigrateError::Target(format!("Parquet batch error in {key}: {e}")))?;
            let col_str = |name: &str| -> Result<&StringArray, MigrateError> {
                batch
                    .column_by_name(name)
                    .and_then(|c| c.as_any().downcast_ref::<StringArray>())
                    .ok_or_else(|| {
                        MigrateError::Target(format!(
                            "missing or non-string column {name} in {key}"
                        ))
                    })
            };
            let col_i64 = |name: &str| -> Result<&Int64Array, MigrateError> {
                batch
                    .column_by_name(name)
                    .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
                    .ok_or_else(|| {
                        MigrateError::Target(format!("missing or non-int64 column {name} in {key}"))
                    })
            };
            let col_bool = |name: &str| -> Result<&BooleanArray, MigrateError> {
                batch
                    .column_by_name(name)
                    .and_then(|c| c.as_any().downcast_ref::<BooleanArray>())
                    .ok_or_else(|| {
                        MigrateError::Target(format!("missing or non-bool column {name} in {key}"))
                    })
            };

            let recorded_at_col = col_str("recorded_at")?;
            let ledger_id_col = col_i64("ledger_id")?;
            let app_id_col = col_str("app_id")?;
            let project_col = col_str("project")?;
            let provider_col = col_str("provider")?;
            let model_col = col_str("model")?;
            let input_col = col_i64("input_tokens")?;
            let output_col = col_i64("output_tokens")?;
            let cr_col = col_i64("cache_read_tokens")?;
            let cw_col = col_i64("cache_write_tokens")?;
            let rs_col = col_i64("reasoning_tokens")?;
            let charged_col = col_i64("charged_tokens")?;
            let cost_col = col_i64("cost_usd_micros")?;
            let unpriced_col = col_bool("unpriced")?;
            let estimated_col = col_bool("estimated")?;

            for i in 0..batch.num_rows() {
                raw_parquet_rows += 1;
                let recorded_at_raw = recorded_at_col.value(i);
                let recorded_at = DateTime::parse_from_rfc3339(recorded_at_raw)
                    .map_err(|e| {
                        MigrateError::Target(format!(
                            "invalid recorded_at '{recorded_at_raw}' in {key}: {e}"
                        ))
                    })?
                    .with_timezone(&Utc);
                let lid = ledger_id_col.value(i);
                let candidate = DedupCandidate {
                    estimated: estimated_col.value(i),
                    recorded_at,
                    key: ParityBucketKey {
                        dt: ict_day(recorded_at),
                        app_id: app_id_col.value(i).to_string(),
                        project: if project_col.is_null(i) {
                            None
                        } else {
                            Some(project_col.value(i).to_string())
                        },
                        provider: provider_col.value(i).to_string(),
                        model: model_col.value(i).to_string(),
                    },
                    input_tokens: input_col.value(i),
                    output_tokens: output_col.value(i),
                    cache_read_tokens: cr_col.value(i),
                    cache_write_tokens: cw_col.value(i),
                    reasoning_tokens: rs_col.value(i),
                    charged_tokens: charged_col.value(i),
                    cost_usd_micros: if cost_col.is_null(i) {
                        None
                    } else {
                        Some(cost_col.value(i))
                    },
                    unpriced: unpriced_col.value(i),
                };

                // Match `usage_ledger_deduped`: `ORDER BY estimated ASC, recorded_at DESC`.
                let replace = match deduped.get(&lid) {
                    None => true,
                    Some(existing) => {
                        (!candidate.estimated && existing.estimated)
                            || (candidate.estimated == existing.estimated
                                && candidate.recorded_at > existing.recorded_at)
                    }
                };
                if replace {
                    deduped.insert(lid, candidate);
                }
            }
        }
    }

    let deduped_parquet_rows = deduped.len() as u64;
    let duplicate_parquet_rows_ignored = raw_parquet_rows.saturating_sub(deduped_parquet_rows);

    let mut actual_buckets: BTreeMap<ParityBucketKey, ParityTotals> = BTreeMap::new();
    let mut actual_totals = ParityTotals::default();
    for row in deduped.into_values() {
        actual_buckets.entry(row.key).or_default().add_fields(
            row.input_tokens,
            row.output_tokens,
            row.cache_read_tokens,
            row.cache_write_tokens,
            row.reasoning_tokens,
            row.charged_tokens,
            row.cost_usd_micros,
            row.unpriced,
        );
        actual_totals.add_fields(
            row.input_tokens,
            row.output_tokens,
            row.cache_read_tokens,
            row.cache_write_tokens,
            row.reasoning_tokens,
            row.charged_tokens,
            row.cost_usd_micros,
            row.unpriced,
        );
    }

    let mut all_keys: std::collections::BTreeSet<ParityBucketKey> =
        expected_buckets.keys().cloned().collect();
    all_keys.extend(actual_buckets.keys().cloned());

    let mut mismatches = Vec::new();
    for key in all_keys {
        let exp = expected_buckets.get(&key).copied().unwrap_or_default();
        let act = actual_buckets.get(&key).copied().unwrap_or_default();
        if exp != act {
            mismatches.push(ParityMismatch {
                key,
                expected: exp,
                actual: act,
            });
        }
    }

    let passed = mismatches.is_empty() && expected_totals == actual_totals;
    Ok(S3UsageParityReport {
        passed,
        bucket: s3_config.bucket,
        prefix: s3_config.prefix,
        parquet_files_scanned,
        raw_parquet_rows,
        deduped_parquet_rows,
        duplicate_parquet_rows_ignored,
        expected_totals,
        actual_totals,
        mismatches,
    })
}
