//! Reconciles a legacy gateway with the target.
//!
//! The legacy ledger has no primary key, and the legacy gateway rewrites rows after it inserts them:
//! price corrections, project repairs and history revisions. So no column identifies a row. The
//! importer compares whole rows instead: for each time in the source, the rows it imported earlier
//! become exactly the rows that the source has now. A repeat finds equal rows and changes nothing.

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
use crate::usage::{UsageRecord, UsageTotals};

/// Usage rows written at a time. Rows of one time always go together.
const BATCH_ROWS: usize = 1_000;

/// Runs the import inside the transaction of `target`. The caller commits or drops the target.
pub async fn run(
    source: &mut dyn Source,
    target: &mut dyn Target,
    mode: Mode,
) -> Result<ImportReport, MigrateError> {
    let mut report = ImportReport::new(mode);
    // Usage goes first, so the locks on the entity rows are held for a short time only.
    UsageImport::new(target, &mut report).run(source).await?;
    import_entities(source, target, &mut report).await?;
    Ok(report)
}

/// The source rows of one time.
struct Group {
    at: DateTime<Utc>,
    rows: Vec<UsageRecord>,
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
    totals: UsageTotals,
    notes: Notes,
    /// Rows of earlier imports whose time the source still has.
    found_earlier: i64,
    /// The target keeps rows that are not in `totals`, because a time was pruned or held.
    left_alone: bool,
}

impl<'a> UsageImport<'a> {
    fn new(target: &'a mut dyn Target, report: &'a mut ImportReport) -> Self {
        Self {
            target,
            report,
            totals: UsageTotals::default(),
            notes: Notes::default(),
            found_earlier: 0,
            left_alone: false,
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
                self.report.reject("gateway_usage", place, reason);
                group.has_rejected = true;
                return;
            }
        };
        if !converted.active {
            self.report.usage.superseded += 1;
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
                .insert(record.legacy_provider.clone());
        }
        group.rows.push(record);
    }

    /// Makes the imported rows of each time equal to the source rows of that time.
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
            if earlier.iter().any(|row| !row.in_ledger) {
                self.report.usage.pruned += rows;
                self.left_alone = true;
                continue;
            }
            // Without the rejected row, the importer cannot tell which earlier row it replaces.
            if group.has_rejected && !earlier.is_empty() {
                self.report.usage.held += rows;
                self.left_alone = true;
                continue;
            }
            let mut unmatched: HashMap<Digest, Vec<i64>> = HashMap::new();
            for row in earlier {
                unmatched
                    .entry(row.fingerprint)
                    .or_default()
                    .push(row.ledger_id);
            }
            let already_queued = insert.len();
            for row in group.rows {
                self.count(&row)?;
                let same = unmatched.get_mut(&row.fingerprint()).and_then(Vec::pop);
                if same.is_none() {
                    insert.push(row);
                }
            }
            let added = (insert.len() - already_queued) as u64;
            let before = remove.len();
            remove.extend(unmatched.into_values().flatten());
            let gone = (remove.len() - before) as u64;
            let replaced = added.min(gone);
            self.report.usage.unchanged += rows - added;
            self.report.usage.replaced += replaced;
            self.report.usage.imported += added - replaced;
            self.report.usage.removed += gone - replaced;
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

    fn count(&mut self, row: &UsageRecord) -> Result<(), MigrateError> {
        let by_provider = self
            .report
            .usage_by_provider
            .entry(row.legacy_provider.clone())
            .or_default();
        by_provider
            .add(row)
            .and_then(|()| self.totals.add(row))
            .ok_or_else(|| MigrateError::Source("a usage total is out of range".to_string()))
    }

    async fn finish(self, imported_before: i64) -> Result<(), MigrateError> {
        let usage = &mut self.report.usage;
        usage.missing_from_source = (imported_before - self.found_earlier).max(0) as u64;
        let usage = *usage;
        self.report.usage_rows_imported = usage.imported;
        self.report.skipped_duplicates = usage.unchanged;
        self.report.total_cost_micros = self.totals.cost_micros;
        self.report.total_tokens = self
            .totals
            .tokens()
            .ok_or_else(|| MigrateError::Source("a usage total is out of range".to_string()))?;

        if self.report.mode == Mode::Apply {
            let expected = imported_before + usage.imported as i64 - usage.removed as i64;
            let actual = self.target.imported_rows().await?;
            if actual != expected {
                return Err(MigrateError::Reconcile(format!(
                    "the target has {actual} imported usage rows instead of {expected}"
                )));
            }
            let comparable = !self.left_alone && usage.missing_from_source == 0;
            if comparable && self.target.usage_totals().await? != self.totals {
                return Err(MigrateError::Reconcile(
                    "the usage totals of the target differ from the source".to_string(),
                ));
            }
        }
        self.report.warnings.extend(usage_warnings(
            &self.report.usage,
            &self.totals,
            &self.notes,
        ));
        Ok(())
    }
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
            Err(reason) => report.reject("gateway_apps", format!("row {number}"), reason),
        }
    }
    for (name, registry) in source.registries() {
        let Some(provider) = LegacyProvider::find(name) else {
            continue;
        };
        let (mapped, invalid_names) = map_registry(provider, registry);
        entities.extend(mapped);
        for invalid in invalid_names {
            let place = format!("{name}.json: {invalid:?}");
            report.reject("identities", place, INVALID_NAME.to_string());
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
            report.reject(source, name, "the name is there more than once".to_string());
        }
        is_new
    });
    report
        .warnings
        .extend(catalogue_warnings(&apps, source.registries()));
    report.app_settings_not_imported = apps.iter().map(app_settings).collect();

    for kind in [EntityKind::Pool, EntityKind::Account, EntityKind::App] {
        let states = target.entities(kind).await?;
        let mut counts = EntityCounts::default();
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
                    report.warnings.push(left_as_is(entity, state));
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
