//! Reconciles a legacy gateway with the target.
//!
//! The legacy ledger has no primary key, and the legacy gateway rewrites rows after it inserts them:
//! price corrections, project repairs and history revisions. So no column identifies a row. The
//! importer compares whole rows instead, for each time in the source. A repeat finds equal rows and
//! changes nothing.
//!
//! A row that was imported earlier and that the source no longer has can be an old version, or a row
//! that a partial export left out. The rows alone do not tell which. So the importer keeps it, unless
//! the operator says that the source is complete ([`ImportOptions::reconcile_delete`]). A row that the
//! source still has and marks as superseded is no such guess, so it is always removed.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, SecondsFormat, Utc};

use crate::catalog::LegacyProvider;
use crate::digest::Digest;
use crate::error::MigrateError;
use crate::legacy::{decode, LegacyApp, LegacyUsage, UsageTime};
use crate::mapping::{app_settings, catalogue_warnings, map_app, map_registry, INVALID_NAME};
use crate::report::{EntityCounts, ImportReport, Mode};
use crate::source::Source;
use crate::target::{Entity, EntityKind, EntityState, ImportedUsage, Target};
use crate::text::label;
use crate::usage::{UsageRecord, UsageTotals};

/// Usage rows written at a time. Rows of one time always go together.
const BATCH_ROWS: usize = 1_000;

#[derive(Debug, Clone, Copy)]
pub struct ImportOptions {
    pub mode: Mode,
    /// The source is complete, so an imported row that it no longer has is removed from the target.
    pub reconcile_delete: bool,
}

/// The safe default: rows that the source no longer has are kept.
impl From<Mode> for ImportOptions {
    fn from(mode: Mode) -> Self {
        Self {
            mode,
            reconcile_delete: false,
        }
    }
}

/// Runs the import inside the transaction of `target`. The caller commits or drops the target.
pub async fn run(
    source: &mut dyn Source,
    target: &mut dyn Target,
    options: impl Into<ImportOptions>,
) -> Result<ImportReport, MigrateError> {
    let options = options.into();
    let mut report = ImportReport::new(options.mode);
    // Usage goes first, so the locks on the entity rows are held for a short time only.
    UsageImport::new(target, &mut report, options.reconcile_delete)
        .run(source)
        .await?;
    import_entities(source, target, &mut report).await?;
    Ok(report)
}

/// The source rows of one time.
struct Group {
    at: DateTime<Utc>,
    rows: Vec<UsageRecord>,
    /// Rows that the source has and no longer counts.
    superseded: Vec<UsageRecord>,
    has_rejected: bool,
}

/// Facts about rows that are imported as they are.
#[derive(Default)]
struct Notes {
    model_missing: u64,
    unusual_attribution: u64,
    odd_parts: u64,
    unknown_providers: BTreeSet<String>,
}

struct UsageImport<'a> {
    target: &'a mut dyn Target,
    report: &'a mut ImportReport,
    reconcile_delete: bool,
    /// Source rows that the target holds after the run.
    totals: UsageTotals,
    /// Rows of earlier imports that stay on the target without an equal source row.
    kept: UsageTotals,
    notes: Notes,
    /// Rows of earlier imports whose time the source still has.
    found_earlier: i64,
}

impl<'a> UsageImport<'a> {
    fn new(
        target: &'a mut dyn Target,
        report: &'a mut ImportReport,
        reconcile_delete: bool,
    ) -> Self {
        Self {
            target,
            report,
            reconcile_delete,
            totals: UsageTotals::default(),
            kept: UsageTotals::default(),
            notes: Notes::default(),
            found_earlier: 0,
        }
    }

    async fn run(mut self, source: &mut dyn Source) -> Result<(), MigrateError> {
        let imported_before = self.target.imported_rows().await?;
        let mut batch: Vec<Group> = Vec::new();
        let mut batch_rows = 0;
        loop {
            let rows = source.next_usage().await?;
            if rows.is_empty() {
                break;
            }
            for json in rows {
                self.report.usage.source_rows += 1;
                let number = self.report.usage.source_rows;
                let row = decode::<LegacyUsage>(&json);
                let at = match &row {
                    Ok(row) => row.ts,
                    Err(_) => {
                        decode::<UsageTime>(&json)
                            .map_err(|reason| {
                                MigrateError::Source(format!(
                                    "gateway_usage row {number}: {reason}"
                                ))
                            })?
                            .ts
                    }
                };
                if batch.last().is_none_or(|group| group.at != at) {
                    if batch.last().is_some_and(|group| group.at > at) {
                        return Err(MigrateError::Source(
                            "gateway_usage rows are not in time order".to_string(),
                        ));
                    }
                    if batch_rows >= BATCH_ROWS {
                        self.reconcile(std::mem::take(&mut batch)).await?;
                        batch_rows = 0;
                    }
                    batch.push(Group {
                        at,
                        rows: Vec::new(),
                        superseded: Vec::new(),
                        has_rejected: false,
                    });
                }
                batch_rows += 1;
                if let Some(group) = batch.last_mut() {
                    self.convert(row, number, group);
                }
            }
        }
        self.reconcile(batch).await?;
        self.finish(imported_before).await
    }

    fn convert(&mut self, row: Result<LegacyUsage, String>, number: u64, group: &mut Group) {
        let converted = match row.and_then(UsageRecord::from_legacy) {
            Ok(converted) => converted,
            Err(reason) => {
                let at = group.at.to_rfc3339_opts(SecondsFormat::Micros, true);
                self.report.usage.rejected += 1;
                let place = format!("row {number} in time order, at {at}");
                self.report.reject("gateway_usage", &place, &reason);
                group.has_rejected = true;
                return;
            }
        };
        if !converted.active {
            self.report.usage.superseded += 1;
            group.superseded.push(converted.record);
            return;
        }
        let record = converted.record;
        self.report.usage.cost_rounding_nanos += converted.cost_residual_nanos;
        self.notes.model_missing += u64::from(converted.model_missing);
        self.notes.unusual_attribution += u64::from(converted.unusual_attribution);
        self.notes.odd_parts += u64::from(
            record.cache_write_1h_tokens > record.cache_write_tokens
                || record.reasoning_tokens.unwrap_or(0) > record.output_tokens,
        );
        if LegacyProvider::find(&record.legacy_provider).is_none() {
            self.notes
                .unknown_providers
                .insert(label(&record.legacy_provider));
        }
        group.rows.push(record);
    }

    /// Compares the imported rows of each time with the source rows of that time, and writes the changes.
    async fn reconcile(&mut self, groups: Vec<Group>) -> Result<(), MigrateError> {
        let times: Vec<DateTime<Utc>> = groups.iter().map(|group| group.at).collect();
        let mut earlier: HashMap<DateTime<Utc>, Vec<ImportedUsage>> = HashMap::new();
        for row in self.target.imported_usage(&times).await? {
            self.found_earlier += 1;
            earlier.entry(row.source_ts).or_default().push(row);
        }

        let mut insert = Vec::new();
        let mut remove = Vec::new();
        for group in groups {
            let earlier = earlier.remove(&group.at).unwrap_or_default();
            let rows = group.rows.len() as u64;
            // Without the ledger row, or the rejected one, the importer cannot tell what replaces what.
            let is_pruned = earlier.iter().any(|row| row.stored.is_none());
            if is_pruned || (group.has_rejected && !earlier.is_empty()) {
                if is_pruned {
                    self.report.usage.pruned += rows;
                } else {
                    self.report.usage.held += rows;
                }
                for row in earlier.iter().filter_map(|row| row.stored.as_ref()) {
                    add(&mut self.kept, row)?;
                }
                continue;
            }
            self.reconcile_time(group, earlier, &mut insert, &mut remove)?;
        }

        if self.report.mode == Mode::DryRun {
            return Ok(());
        }
        if !remove.is_empty() {
            self.target.remove_usage(&remove).await?;
        }
        if !insert.is_empty() {
            let mut wanted: Vec<Digest> = insert.iter().map(UsageRecord::fingerprint).collect();
            let mut stored = self.target.insert_usage(&insert).await?;
            wanted.sort_unstable();
            stored.sort_unstable();
            if wanted != stored {
                return Err(MigrateError::Reconcile(
                    "usage rows read back from the target differ from the rows written".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Decides what happens to the source rows and to the imported rows of one time.
    ///
    /// The comparison uses the rows as the tables hold them now, and not the recorded fingerprint, so a
    /// change that somebody made on the target does not stay hidden.
    fn reconcile_time(
        &mut self,
        group: Group,
        earlier: Vec<ImportedUsage>,
        insert: &mut Vec<UsageRecord>,
        remove: &mut Vec<i64>,
    ) -> Result<(), MigrateError> {
        let mut changed = Vec::new();
        let mut stored: HashMap<Digest, Vec<(ImportedUsage, UsageRecord)>> = HashMap::new();
        for mut row in earlier {
            let Some(record) = row.stored.take() else {
                continue;
            };
            if row.has_foreign_values {
                changed.push((row, record));
            } else {
                let rows = stored.entry(record.fingerprint()).or_default();
                rows.push((row, record));
            }
        }
        let mut unequal = Vec::new();
        for row in group.rows {
            if stored
                .get_mut(&row.fingerprint())
                .and_then(Vec::pop)
                .is_some()
            {
                self.count(&row)?;
                self.report.usage.unchanged += 1;
            } else {
                unequal.push(row);
            }
        }

        // The importer wrote these rows from a source row that is still there, and somebody changed them
        // on the target. The recorded fingerprint proves which row it was, so the row is repaired.
        let mut written: HashMap<Digest, Vec<(ImportedUsage, UsageRecord)>> = HashMap::new();
        changed.extend(stored.into_values().flatten());
        for (row, record) in changed {
            let is_changed = row.has_foreign_values || row.written != record.fingerprint();
            self.report.usage.drifted += u64::from(is_changed);
            written.entry(row.written).or_default().push((row, record));
        }
        let mut added = Vec::new();
        for row in unequal {
            match written.get_mut(&row.fingerprint()).and_then(Vec::pop) {
                Some((changed, _)) => {
                    self.count(&row)?;
                    self.report.usage.replaced += 1;
                    remove.push(changed.ledger_id);
                    insert.push(row);
                }
                None => added.push(row),
            }
        }

        let mut gone = Vec::new();
        for row in &group.superseded {
            gone.extend(written.get_mut(&row.fingerprint()).and_then(Vec::pop));
        }
        let superseded = gone.len();
        gone.extend(written.into_values().flatten());
        if gone.len() > superseded && !self.reconcile_delete {
            self.report.usage.unmatched += gone.len() as u64;
            self.report.usage.conflicting += added.len() as u64;
            for (_, record) in &gone {
                add(&mut self.kept, record)?;
            }
            return Ok(());
        }
        let replaced = added.len().min(gone.len());
        self.report.usage.replaced += replaced as u64;
        self.report.usage.imported += (added.len() - replaced) as u64;
        self.report.usage.removed += (gone.len() - replaced) as u64;
        for row in &added {
            self.count(row)?;
        }
        insert.append(&mut added);
        remove.extend(gone.iter().map(|(row, _)| row.ledger_id));
        Ok(())
    }

    fn count(&mut self, row: &UsageRecord) -> Result<(), MigrateError> {
        let provider = match LegacyProvider::find(&row.legacy_provider) {
            Some(known) => known.name.to_string(),
            None => label(&row.legacy_provider),
        };
        add(
            self.report.usage_by_provider.entry(provider).or_default(),
            row,
        )?;
        add(&mut self.totals, row)
    }

    async fn finish(self, imported_before: i64) -> Result<(), MigrateError> {
        let usage = &mut self.report.usage;
        usage.missing_from_source = (imported_before - self.found_earlier).max(0) as u64;
        let usage = *usage;
        self.report.usage_rows_imported = usage.imported;
        self.report.skipped_duplicates = usage.unchanged;
        self.report.total_cost_micros = self.totals.cost_micros;
        self.report.total_tokens = self.totals.tokens().ok_or_else(out_of_range)?;

        if self.report.mode == Mode::Apply {
            let expected = imported_before + usage.imported as i64 - usage.removed as i64;
            let actual = self.target.imported_rows().await?;
            if actual != expected {
                return Err(MigrateError::Reconcile(format!(
                    "the target has {actual} imported usage rows instead of {expected}"
                )));
            }
            let expected = self.totals.plus(&self.kept).ok_or_else(out_of_range)?;
            let comparable = usage.missing_from_source == 0;
            if comparable && self.target.usage_totals().await? != expected {
                return Err(MigrateError::Reconcile(
                    "the usage totals of the target differ from the source".to_string(),
                ));
            }
        }
        for warning in usage_warnings(&usage, &self.totals, &self.notes) {
            self.report.warn(&warning);
        }
        Ok(())
    }
}

fn add(totals: &mut UsageTotals, row: &UsageRecord) -> Result<(), MigrateError> {
    totals.add(row).ok_or_else(out_of_range)
}

fn out_of_range() -> MigrateError {
    MigrateError::Source("a usage total is out of range".to_string())
}

fn usage_warnings(
    usage: &crate::report::UsageCounts,
    totals: &UsageTotals,
    notes: &Notes,
) -> Vec<String> {
    let unpriced = totals.unpriced_rows.max(0) as u64;
    let mut warnings: Vec<String> = [
        (unpriced, "usage rows have tokens but no price: the total cost is a lower bound"),
        (notes.model_missing, "usage rows have no model and are stored as \"unknown\""),
        (
            notes.unusual_attribution,
            "usage rows have a project or session that agent-gateway would refuse in a header: they are stored as they are",
        ),
        (
            notes.odd_parts,
            "usage rows have more reasoning than output tokens, or more 1-hour than total cache writes: they are stored as they are",
        ),
        (
            usage.removed,
            "usage rows of an earlier import are removed from the target, because the source does not have them or no longer counts them",
        ),
        (
            usage.unmatched,
            "usage rows of an earlier import are not in the source, which has other rows of their time: they stay in the target. Add --allow-reconcile-delete only when the source is complete",
        ),
        (
            usage.conflicting,
            "source rows were not written, because each can be a new version of a row that stays in the target: writing both would count the usage twice",
        ),
        (
            usage.drifted,
            "imported usage rows were changed on the target after the import: a row that is still in the source gets its imported content again",
        ),
        (
            usage.pruned,
            "usage rows were not written, because the target has pruned the ledger rows of their time",
        ),
        (
            usage.held,
            "usage rows were not written, because another row of the same time was rejected",
        ),
        (
            usage.missing_from_source,
            "usage rows of an earlier import are no longer in the source: they stay in the target",
        ),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, text)| format!("{count} {text}"))
    .collect();
    if !notes.unknown_providers.is_empty() {
        let names: Vec<&str> = notes.unknown_providers.iter().map(String::as_str).collect();
        warnings.push(format!(
            "usage of unknown providers is stored under its own name, without a track: {}",
            names.join(", ")
        ));
    }
    warnings
}

async fn import_entities(
    source: &mut dyn Source,
    target: &mut dyn Target,
    report: &mut ImportReport,
) -> Result<(), MigrateError> {
    let mut entities = Vec::new();
    let mut apps = Vec::new();
    for (number, json) in (1..).zip(source.apps().await?) {
        let app =
            decode::<LegacyApp>(&json).and_then(|app| map_app(&app).map(|entity| (app, entity)));
        match app {
            Ok((app, entity)) => {
                apps.push(app);
                entities.push(entity);
            }
            Err(reason) => report.reject("gateway_apps", &format!("row {number}"), &reason),
        }
    }
    for (name, registry) in source.registries() {
        let Some(provider) = LegacyProvider::find(name) else {
            continue;
        };
        let (mapped, invalid_names) = map_registry(provider, registry);
        entities.extend(mapped);
        for invalid in invalid_names {
            let place = format!("{name}.json: \"{}\"", label(&invalid));
            report.reject("identities", &place, INVALID_NAME);
        }
    }
    let mut names = BTreeSet::new();
    entities.retain(|entity| {
        let name = format!("{} {}", entity.kind().as_str(), entity.key());
        let is_new = names.insert(name.clone());
        if !is_new {
            let source = match entity.kind() {
                EntityKind::App => "gateway_apps",
                EntityKind::Pool | EntityKind::Account => "identities",
            };
            report.reject(source, &name, "the name is there more than once");
        }
        is_new
    });
    for warning in catalogue_warnings(&apps, source.registries()) {
        report.warn(&warning);
    }
    report.app_settings_not_imported = apps.iter().map(app_settings).collect();

    for kind in [EntityKind::Pool, EntityKind::Account, EntityKind::App] {
        let states = target.entities(kind).await?;
        let mut counts = EntityCounts::default();
        let wanted: BTreeSet<&str> = entities
            .iter()
            .filter(|entity| entity.kind() == kind)
            .map(Entity::key)
            .collect();
        let missing: Vec<&str> = states
            .iter()
            .filter(|(key, state)| {
                state.current.is_some()
                    && state.imported.is_some()
                    && !wanted.contains(key.as_str())
            })
            .map(|(key, _)| key.as_str())
            .collect();
        if !missing.is_empty() {
            counts.missing_from_source = missing.len() as u64;
            report.warn(&format!(
                "{} {} of an earlier import are not in the source, or were rejected: they stay on the \
                 target as they are. Disable or remove the ones you do not want: {}",
                missing.len(),
                match kind {
                    EntityKind::Pool => "pools",
                    EntityKind::Account => "accounts",
                    EntityKind::App => "apps",
                },
                missing.join(", ")
            ));
        }
        for entity in entities.iter().filter(|entity| entity.kind() == kind) {
            let state = states.get(entity.key()).copied().unwrap_or_default();
            match decide(state, entity.fingerprint()) {
                Decision::Insert => {
                    counts.imported += 1;
                    if report.mode == Mode::Apply {
                        target.insert_entity(entity).await?;
                    }
                }
                Decision::Update => {
                    counts.updated += 1;
                    if report.mode == Mode::Apply {
                        target.update_entity(entity).await?;
                    }
                }
                Decision::Unchanged => counts.unchanged += 1,
                Decision::Leave => {
                    counts.left_as_is += 1;
                    report.warn(&left_as_is(entity, state));
                }
            }
        }
        match kind {
            EntityKind::Pool => report.pools = counts,
            EntityKind::Account => report.accounts = counts,
            EntityKind::App => report.apps = counts,
        }
    }
    report.pools_imported = report.pools.imported;
    report.accounts_imported = report.accounts.imported;
    report.apps_imported = report.apps.imported;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Insert,
    Update,
    Unchanged,
    Leave,
}

fn decide(state: EntityState, wanted: Digest) -> Decision {
    match (state.current, state.imported) {
        (None, None) => Decision::Insert,
        (Some(current), _) if current == wanted => Decision::Unchanged,
        // Nobody touched the row since the importer wrote it, so the change is in the source.
        (Some(current), Some(imported)) if current == imported => Decision::Update,
        _ => Decision::Leave,
    }
}

fn left_as_is(entity: &Entity, state: EntityState) -> String {
    let what = match (state.current, state.imported) {
        (None, _) => "was removed from the target after the import",
        (_, None) => "exists on the target and does not come from an import",
        _ => "was changed on the target after the import",
    };
    let action = match entity {
        Entity::App { enabled: false, .. } => ". It is disabled in the source: check the target",
        _ => "",
    };
    format!(
        "{} {} {what}, so it is left as it is{action}",
        entity.kind().as_str(),
        entity.key()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::FieldHasher;

    #[test]
    fn an_entity_is_written_only_when_nobody_else_changed_it() {
        let digest = |name: &str| FieldHasher::new(name).finish();
        let (old, new, theirs) = (digest("old"), digest("new"), digest("theirs"));
        let decision = |current, imported| decide(EntityState { current, imported }, new);
        assert_eq!(decision(None, None), Decision::Insert);
        assert_eq!(decision(Some(new), Some(new)), Decision::Unchanged);
        assert_eq!(decision(Some(new), None), Decision::Unchanged);
        assert_eq!(decision(Some(old), Some(old)), Decision::Update);
        assert_eq!(decision(Some(theirs), Some(old)), Decision::Leave);
        assert_eq!(decision(Some(theirs), None), Decision::Leave);
        assert_eq!(decision(None, Some(old)), Decision::Leave);
    }
}
