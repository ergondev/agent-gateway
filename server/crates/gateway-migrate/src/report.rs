//! The result of an import, as JSON for tools and as text for people.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

use crate::mapping::{AppSettings, MappingRule, MAPPING, NOT_IMPORTED};
use crate::text::{label, line};
use crate::usage::UsageTotals;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Every count says what an import would do. Nothing is written.
    DryRun,
    Apply,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct EntityCounts {
    pub imported: u64,
    pub updated: u64,
    pub unchanged: u64,
    /// Changed or removed on the target since the last import, so the importer does not touch them.
    pub left_as_is: u64,
    /// Imported earlier, and not in the source any more. They stay on the target.
    pub missing_from_source: u64,
}

/// What happened to every usage row of the source, and to rows of earlier imports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct UsageCounts {
    pub source_rows: u64,
    pub imported: u64,
    /// Already in the target with the same content.
    pub unchanged: u64,
    /// Changed in the source since the last import, for example by a price correction.
    pub replaced: u64,
    /// Imported earlier, and superseded in the source. With `--allow-reconcile-delete`, also those that
    /// the source does not have any more for a time that it has.
    pub removed: u64,
    /// Imported earlier, not in the source any more, and kept: the source can be a partial export.
    pub unmatched: u64,
    /// Source rows that were not written, because the target keeps `unmatched` rows of their time. One
    /// can be the new version of the other, and then both together would count the usage twice.
    pub conflicting: u64,
    /// Imported rows that somebody changed on the target after the import.
    pub drifted: u64,
    /// History rows that the legacy ledger does not count.
    pub superseded: u64,
    /// Not written because the target has pruned the ledger rows of that time.
    pub pruned: u64,
    /// Not written because another row of the same time was rejected after an earlier import.
    pub held: u64,
    pub rejected: u64,
    /// Imported earlier for a time that the source no longer has. They stay in the target.
    pub missing_from_source: u64,
    /// The exact cost minus the imported cost, summed over all rows.
    pub cost_rounding_nanos: i64,
}

/// Rows of one source that were refused for the same reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rejection {
    pub source: String,
    pub reason: String,
    pub rows: u64,
    pub first: String,
}

#[derive(Debug, Serialize)]
pub struct ImportReport {
    pub mode: Mode,
    /// `true` only after the target transaction was committed.
    pub committed: bool,
    pub accounts_imported: u64,
    pub pools_imported: u64,
    pub apps_imported: u64,
    pub usage_rows_imported: u64,
    /// Usage rows that an earlier run imported and that did not change since.
    pub skipped_duplicates: u64,
    /// Cost of the source rows that the target holds after the run. A repeat gives the same number.
    pub total_cost_micros: i64,
    /// Tokens of the source rows that the target holds after the run. A repeat gives the same number.
    pub total_tokens: i64,
    pub usage: UsageCounts,
    pub usage_by_provider: BTreeMap<String, UsageTotals>,
    pub pools: EntityCounts,
    pub accounts: EntityCounts,
    pub apps: EntityCounts,
    /// `agent-gateway` has no per-app column for these. Decide on them before you issue a token.
    pub app_settings_not_imported: Vec<AppSettings>,
    pub warnings: Vec<String>,
    pub rejected_rows: u64,
    pub rejected: Vec<Rejection>,
    pub mapping: &'static [MappingRule],
    pub not_imported: &'static [MappingRule],
}

impl ImportReport {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            committed: false,
            accounts_imported: 0,
            pools_imported: 0,
            apps_imported: 0,
            usage_rows_imported: 0,
            skipped_duplicates: 0,
            total_cost_micros: 0,
            total_tokens: 0,
            usage: UsageCounts::default(),
            usage_by_provider: BTreeMap::new(),
            pools: EntityCounts::default(),
            accounts: EntityCounts::default(),
            apps: EntityCounts::default(),
            app_settings_not_imported: Vec::new(),
            warnings: Vec::new(),
            rejected_rows: 0,
            rejected: Vec::new(),
            mapping: MAPPING,
            not_imported: NOT_IMPORTED,
        }
    }

    /// Source rows are missing from the target, although nothing failed.
    pub fn is_incomplete(&self) -> bool {
        self.usage.conflicting > 0
    }

    pub fn warn(&mut self, warning: &str) {
        self.warnings.push(line(warning));
    }

    pub fn reject(&mut self, source: &str, row: &str, reason: &str) {
        self.rejected_rows += 1;
        let (row, reason) = (label(row), label(reason));
        let same = |known: &&mut Rejection| known.source == source && known.reason == reason;
        match self.rejected.iter_mut().find(same) {
            Some(known) => known.rows += 1,
            None => self.rejected.push(Rejection {
                source: source.to_string(),
                reason,
                rows: 1,
                first: row,
            }),
        }
    }
}

/// Formats micro-USD as dollars, for example `12.345678`.
fn dollars(micros: i64) -> String {
    format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

impl fmt::Display for ImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let title = match (self.mode, self.committed) {
            (Mode::DryRun, _) => {
                "Dry run: nothing was written. The counts say what --apply would do."
            }
            (Mode::Apply, true) => "Import committed.",
            (Mode::Apply, false) => "Import rolled back: nothing was written.",
        };
        writeln!(f, "{title}\n")?;

        writeln!(
            f,
            "{:<10}{:>12}{:>12}{:>12}{:>12}{:>15}",
            "", "imported", "updated", "unchanged", "left as is", "not in source"
        )?;
        for (name, counts) in [
            ("pools", &self.pools),
            ("accounts", &self.accounts),
            ("apps", &self.apps),
        ] {
            writeln!(
                f,
                "{name:<10}{:>12}{:>12}{:>12}{:>12}{:>15}",
                counts.imported,
                counts.updated,
                counts.unchanged,
                counts.left_as_is,
                counts.missing_from_source
            )?;
        }

        let usage = &self.usage;
        writeln!(f, "\nUsage rows in the source: {}", usage.source_rows)?;
        for (name, count) in [
            ("imported", usage.imported),
            ("already imported", usage.unchanged),
            ("replaced", usage.replaced),
            ("removed", usage.removed),
            ("kept without a match", usage.unmatched),
            ("in conflict, not written", usage.conflicting),
            ("changed on the target", usage.drifted),
            ("superseded in the source", usage.superseded),
            ("pruned on the target", usage.pruned),
            ("held back", usage.held),
            ("rejected", usage.rejected),
            ("missing from the source", usage.missing_from_source),
        ] {
            writeln!(f, "  {name:<26}{count:>14}")?;
        }

        writeln!(
            f,
            "\n{:<12}{:>12}{:>18}{:>18}{:>10}",
            "provider", "rows", "tokens", "cost (USD)", "unpriced"
        )?;
        for (provider, totals) in &self.usage_by_provider {
            writeln!(
                f,
                "{provider:<12}{:>12}{:>18}{:>18}{:>10}",
                totals.rows,
                totals.tokens().unwrap_or(i64::MAX),
                dollars(totals.cost_micros),
                totals.unpriced_rows
            )?;
        }
        writeln!(
            f,
            "{:<12}{:>12}{:>18}{:>18}",
            "total",
            self.usage_by_provider.values().map(|t| t.rows).sum::<i64>(),
            self.total_tokens,
            dollars(self.total_cost_micros)
        )?;

        for (title, rules) in [
            ("Mapping", self.mapping),
            ("Not imported", self.not_imported),
        ] {
            writeln!(f, "\n{title}")?;
            for rule in rules {
                write!(f, "  {} -> {}", rule.source, rule.target)?;
                if !rule.note.is_empty() {
                    write!(f, " ({})", rule.note)?;
                }
                writeln!(f)?;
            }
        }
        if !self.warnings.is_empty() {
            writeln!(f, "\nWarnings")?;
            for warning in &self.warnings {
                writeln!(f, "  - {warning}")?;
            }
        }
        if !self.rejected.is_empty() {
            writeln!(f, "\nRejected rows")?;
            for rejection in &self.rejected {
                writeln!(
                    f,
                    "  - {} x{}: {} (first: {})",
                    rejection.source, rejection.rows, rejection.reason, rejection.first
                )?;
            }
        }
        Ok(())
    }
}
