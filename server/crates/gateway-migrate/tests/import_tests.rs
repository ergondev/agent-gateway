use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_migrate::digest::Digest;
use gateway_migrate::import::{run, ImportOptions};
use gateway_migrate::registry::{read_registries, Registries, Registry};
use gateway_migrate::report::{EntityCounts, ImportReport, Mode, UsageCounts};
use gateway_migrate::source::{DirSource, MemorySource, Source};
use gateway_migrate::target::{
    Entity, EntityKind, EntityState, ImportedUsage, MemoryTarget, Target,
};
use gateway_migrate::usage::{UsageRecord, UsageTotals};
use gateway_migrate::MigrateError;
use serde_json::{json, Value};

const TOKENS: i64 = 5_130;
const COST_MICROS: i64 = 1_812_301;

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/legacy-export")
}

fn rows(table: &str) -> Vec<Value> {
    std::fs::read_to_string(export_dir().join(format!("{table}.jsonl")))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn source(apps: &[Value], usage: &[Value]) -> MemorySource {
    let text = |rows: &[Value]| rows.iter().map(Value::to_string).collect();
    let registries = read_registries(&export_dir().join("identities")).unwrap();
    MemorySource::new(text(apps), registries, text(usage)).unwrap()
}

/// The options of `--allow-reconcile-delete`.
fn complete(mode: Mode) -> ImportOptions {
    ImportOptions {
        mode,
        reconcile_delete: true,
    }
}

async fn import(target: &mut MemoryTarget, usage: &[Value]) -> ImportReport {
    import_with(target, usage, Mode::Apply.into()).await
}

async fn import_with(
    target: &mut MemoryTarget,
    usage: &[Value],
    options: ImportOptions,
) -> ImportReport {
    let mut source = source(&rows("gateway_apps"), usage);
    let report = run(&mut source, target, options).await.unwrap();
    let counts = &report.usage;
    let accounted = counts.imported
        + counts.unchanged
        + counts.replaced
        + counts.superseded
        + counts.pruned
        + counts.held
        + counts.conflicting
        + counts.rejected;
    assert_eq!(counts.source_rows, accounted, "{counts:?}");
    report
}

/// A target that already holds the fixture export.
async fn imported() -> MemoryTarget {
    let mut target = MemoryTarget::default();
    import(&mut target, &rows("gateway_usage")).await;
    target
}

fn totals(target: &MemoryTarget) -> UsageTotals {
    let mut totals = UsageTotals::default();
    for row in target.ledger.values() {
        totals.add(row).unwrap();
    }
    totals
}

/// The usage counts of a run, without the parts that every run of the fixture shares.
fn changes(report: &ImportReport) -> UsageCounts {
    UsageCounts {
        source_rows: 0,
        superseded: 0,
        rejected: 0,
        cost_rounding_nanos: 0,
        ..report.usage
    }
}

fn warned(report: &ImportReport, text: &str) -> bool {
    report.warnings.iter().any(|warning| warning.contains(text))
}

fn app<'a>(target: &'a MemoryTarget, name: &str) -> &'a Entity {
    &target.entities[&(EntityKind::App, name.to_string())]
}

#[tokio::test]
async fn the_export_imports_with_exact_counts_and_sums() {
    let mut target = MemoryTarget::default();
    let mut source = DirSource::open(&export_dir()).unwrap();
    let report = run(&mut source, &mut target, Mode::Apply).await.unwrap();

    assert_eq!(
        (
            report.pools_imported,
            report.accounts_imported,
            report.apps_imported
        ),
        (1, 4, 4)
    );
    assert_eq!(
        (report.usage_rows_imported, report.skipped_duplicates),
        (9, 0)
    );
    assert_eq!(
        (report.total_tokens, report.total_cost_micros),
        (TOKENS, COST_MICROS)
    );
    assert_eq!(report.usage.superseded, 1);
    assert_eq!(report.rejected_rows, 0);

    let stored = totals(&target);
    assert_eq!(stored.rows, 9);
    assert_eq!(stored.tokens(), Some(TOKENS));
    assert_eq!(stored.cost_micros, COST_MICROS);
    assert_eq!(stored.unpriced_rows, 1);

    let row = target
        .ledger
        .values()
        .find(|row| row.latency_ms == 900)
        .unwrap();
    assert_eq!(
        (row.input_tokens, row.output_tokens, row.cached_tokens),
        (410, 20, 3_000)
    );
    assert_eq!(
        (row.cache_write_tokens, row.cache_write_1h_tokens),
        (400, 100)
    );
    assert_eq!(row.cost_usd_micros, Some(12_300));
    assert_eq!(row.project_id.as_deref(), Some("acme/shop"));
    assert_eq!(row.session_id.as_deref(), Some("session-1"));
    assert_eq!(row.account.as_deref(), Some("alpha"));
    assert_eq!(row.created_at.to_rfc3339(), "2026-06-01T10:00:00.123+00:00");
}

#[tokio::test]
async fn a_second_import_changes_nothing() {
    let mut target = imported().await;
    let (ledger, entities) = (target.ledger.clone(), target.entities.clone());

    let report = import(&mut target, &rows("gateway_usage")).await;

    assert_eq!(target.ledger, ledger);
    assert_eq!(target.entities, entities);
    let expected = UsageCounts {
        unchanged: 9,
        ..UsageCounts::default()
    };
    assert_eq!(changes(&report), expected);
    assert_eq!(
        (report.usage_rows_imported, report.skipped_duplicates),
        (0, 9)
    );
    assert_eq!(
        (report.total_tokens, report.total_cost_micros),
        (TOKENS, COST_MICROS)
    );
    let unchanged = |count| EntityCounts {
        unchanged: count,
        ..EntityCounts::default()
    };
    assert_eq!(report.pools, unchanged(1));
    assert_eq!(report.accounts, unchanged(4));
    assert_eq!(report.apps, unchanged(4));
}

#[tokio::test]
async fn a_dry_run_writes_nothing_and_predicts_the_import() {
    let mut changed = rows("gateway_usage");
    changed[0]["est_cost_usd"] = json!(0.5);
    changed.remove(1);
    let mut target = imported().await;
    let before = (target.ledger.clone(), target.entities.clone());

    let mut dry_source = source(&rows("gateway_apps"), &changed);
    let dry = run(&mut dry_source, &mut target, complete(Mode::DryRun))
        .await
        .unwrap();
    assert_eq!((target.ledger.clone(), target.entities.clone()), before);

    let applied = import_with(&mut target, &changed, complete(Mode::Apply)).await;
    assert_eq!(dry.usage, applied.usage);
    assert_eq!(dry.usage_by_provider, applied.usage_by_provider);
    assert_eq!((dry.usage.replaced, dry.usage.removed), (1, 1));
}

#[tokio::test]
async fn a_corrected_row_is_replaced_and_not_added() {
    // The legacy gateway changes prices, projects and token counts of rows it wrote earlier.
    for (column, value) in [
        ("est_cost_usd", json!(0.02)),
        ("project", json!("acme/other")),
        ("output_tokens", json!(21)),
        ("cache_write_1h_tokens", json!(400)),
    ] {
        let mut target = imported().await;
        let mut changed = rows("gateway_usage");
        changed[0][column] = value;

        // One row cannot tell whether it is a correction or another request of the same time.
        let ledger = target.ledger.clone();
        let report = import(&mut target, &changed).await;
        let expected = UsageCounts {
            unchanged: 8,
            unmatched: 1,
            conflicting: 1,
            ..UsageCounts::default()
        };
        assert_eq!(changes(&report), expected, "{column}");
        assert_eq!(target.ledger, ledger, "{column}");
        assert!(report.is_incomplete() && warned(&report, "count the usage twice"));

        let report = import_with(&mut target, &changed, complete(Mode::Apply)).await;
        assert!(!report.is_incomplete());
        let expected = UsageCounts {
            unchanged: 8,
            replaced: 1,
            ..UsageCounts::default()
        };
        assert_eq!(changes(&report), expected, "{column}");
        assert_eq!(target.ledger.len(), 9, "{column}");
        assert_eq!(
            totals(&target).cost_micros,
            report.total_cost_micros,
            "{column}"
        );
    }
}

#[tokio::test]
async fn a_history_revision_never_counts_an_event_twice() {
    let mut target = imported().await;
    let mut revised = rows("gateway_usage");
    revised[5]["historical_active"] = json!(false);
    revised[6]["historical_active"] = json!(true);
    // The new version of an event can have another time than the old one.
    revised[6]["ts"] = json!("2026-06-02T12:00:00+00:00");

    let report = import(&mut target, &revised).await;

    let expected = UsageCounts {
        imported: 1,
        unchanged: 8,
        removed: 1,
        ..UsageCounts::default()
    };
    assert_eq!(changes(&report), expected);
    assert_eq!(target.ledger.len(), 9);
    assert_eq!(totals(&target).tokens(), Some(TOKENS - 1_500 + 1_300));
    assert!(warned(
        &report,
        "1 usage rows of an earlier import are removed"
    ));
}

#[tokio::test]
async fn a_partial_export_of_one_time_removes_nothing_by_default() {
    let mut target = imported().await;
    let ledger = target.ledger.clone();
    // Rows 2 and 3 of the fixture have the same time.
    let one = [rows("gateway_usage")[1].clone()];

    for mode in [Mode::DryRun, Mode::Apply] {
        let report = import_with(&mut target, &one, mode.into()).await;
        assert_eq!((report.usage.unchanged, report.usage.unmatched), (1, 1));
        assert_eq!((report.usage.removed, report.usage.replaced), (0, 0));
        assert_eq!(target.ledger, ledger);
        assert!(warned(&report, "Add --allow-reconcile-delete only when"));
    }

    let report = import_with(&mut target, &one, complete(Mode::Apply)).await;
    assert_eq!((report.usage.unchanged, report.usage.removed), (1, 1));
    assert_eq!(target.ledger.len(), 8);
    assert!(warned(
        &report,
        "1 usage rows of an earlier import are removed"
    ));
}

#[tokio::test]
async fn a_superseded_row_stays_while_its_new_version_cannot_be_written() {
    let mut target = imported().await;
    let mut usage = rows("gateway_usage");
    let mut other = usage[5].clone();
    other["latency_ms"] = json!(77);
    usage.push(other);
    import(&mut target, &usage).await;
    let ledger = target.ledger.clone();

    // The time of the revision has an unknown gap too: `other` is not in this export.
    let mut revised = rows("gateway_usage");
    revised[5]["historical_active"] = json!(false);
    revised[6]["historical_active"] = json!(true);
    let report = import(&mut target, &revised).await;
    assert_eq!((report.usage.unmatched, report.usage.conflicting), (2, 1));
    assert_eq!(target.ledger, ledger);
}

#[tokio::test]
async fn a_row_that_changed_on_the_target_is_found_and_repaired() {
    let mut target = imported().await;
    let ledger = |target: &MemoryTarget| {
        let mut rows: Vec<_> = target
            .ledger
            .values()
            .map(UsageRecord::fingerprint)
            .collect();
        rows.sort_unstable();
        rows
    };
    let before = ledger(&target);
    let row = target.ledger.values_mut().find(|row| row.latency_ms == 900);
    row.unwrap().output_tokens = 0;

    let mut same = source(&rows("gateway_apps"), &rows("gateway_usage"));
    let dry = run(&mut same, &mut target, Mode::DryRun).await.unwrap();
    assert_eq!((dry.usage.drifted, dry.usage.replaced), (1, 1));
    assert_ne!(ledger(&target), before);

    let report = import(&mut target, &rows("gateway_usage")).await;
    let expected = UsageCounts {
        unchanged: 8,
        replaced: 1,
        drifted: 1,
        ..UsageCounts::default()
    };
    assert_eq!(changes(&report), expected);
    assert_eq!(ledger(&target), before);
    assert!(warned(
        &report,
        "were changed on the target after the import"
    ));
}

#[tokio::test]
async fn equal_rows_are_all_kept() {
    let mut target = imported().await;
    let refused = |target: &MemoryTarget| {
        let refused = |row: &&UsageRecord| row.status == "rejected";
        target.ledger.values().filter(refused).count()
    };
    assert_eq!(refused(&target), 2);

    let mut usage = rows("gateway_usage");
    usage.push(usage[1].clone());
    let report = import(&mut target, &usage).await;
    assert_eq!((report.usage.imported, refused(&target)), (1, 3));

    usage.truncate(10);
    usage.remove(1);
    let report = import_with(&mut target, &usage, complete(Mode::Apply)).await;
    assert_eq!((report.usage.removed, refused(&target)), (2, 1));
}

#[tokio::test]
async fn a_late_row_with_an_old_time_is_imported() {
    let mut target = imported().await;
    let mut usage = rows("gateway_usage");
    let mut late = usage[0].clone();
    late["ts"] = json!("2026-01-01T00:00:00+00:00");
    usage.push(late);
    let report = import(&mut target, &usage).await;
    assert_eq!((report.usage.imported, report.usage.unchanged), (1, 9));
}

#[tokio::test]
async fn a_partial_export_removes_nothing() {
    let mut target = imported().await;
    let report = import(&mut target, &rows("gateway_usage")[..1]).await;
    assert_eq!(report.usage.missing_from_source, 8);
    assert_eq!(target.ledger.len(), 9);
    assert!(warned(&report, "no longer in the source"));

    // The flag is about the times that the source has, so it does not touch the others.
    let first = &rows("gateway_usage")[..1];
    let report = import_with(&mut target, first, complete(Mode::Apply)).await;
    assert_eq!((report.usage.removed, target.ledger.len()), (0, 9));
}

#[tokio::test]
async fn rows_that_the_target_pruned_do_not_come_back() {
    let mut target = imported().await;
    let pruned = *target
        .ledger
        .iter()
        .find(|(_, row)| row.latency_ms == 900)
        .unwrap()
        .0;
    target.ledger.remove(&pruned);

    let report = import(&mut target, &rows("gateway_usage")).await;

    assert_eq!((report.usage.pruned, report.usage.imported), (1, 0));
    assert_eq!(target.ledger.len(), 8);
    assert_eq!(report.total_tokens, TOKENS - 3_430);
}

#[tokio::test]
async fn a_rejected_row_is_reported_and_never_removes_the_imported_one() {
    let mut broken = rows("gateway_usage");
    broken[0]["input_tokens"] = json!(-1);
    broken[1]["http_status"] = json!("must-not-appear");

    let mut target = MemoryTarget::default();
    let report = import(&mut target, &broken).await;
    assert_eq!((report.rejected_rows, report.usage.imported), (2, 7));

    let mut target = imported().await;
    let report = import(&mut target, &broken).await;
    assert_eq!((report.rejected_rows, report.usage.held), (2, 1));
    assert_eq!((report.usage.removed, target.ledger.len()), (0, 9));
    assert_eq!(
        report.rejected[0].first,
        "row 4 in time order, at 2026-06-01T10:00:00.123000Z"
    );
    assert_eq!(report.rejected[0].reason, "input_tokens is negative");
    assert!(!serde_json::to_string(&report)
        .unwrap()
        .contains("must-not-appear"));
}

#[tokio::test]
async fn an_imported_row_stays_when_the_only_row_of_its_time_is_rejected() {
    let mut target = imported().await;
    let ledger = target.ledger.clone();
    let mut broken = rows("gateway_usage");
    broken[0]["input_tokens"] = json!(-1);

    let report = import(&mut target, &broken).await;

    assert_eq!((report.usage.rejected, report.usage.unchanged), (1, 8));
    assert_eq!(target.ledger, ledger);
}

#[tokio::test]
async fn a_name_that_is_there_twice_is_rejected() {
    let mut apps = rows("gateway_apps");
    apps.push(apps[2].clone());
    let mut twice = source(&apps, &[]);
    let mut target = MemoryTarget::default();
    let report = run(&mut twice, &mut target, Mode::Apply).await.unwrap();
    assert_eq!((report.apps.imported, report.rejected_rows), (4, 1));
    assert_eq!(report.rejected[0].source, "gateway_apps");
    assert_eq!(report.usage.rejected, 0);
}

#[tokio::test]
async fn an_operator_change_survives_the_next_import() {
    let mut target = imported().await;
    let shop = (EntityKind::App, "shop".to_string());
    if let Some(Entity::App {
        daily_token_cap, ..
    }) = target.entities.get_mut(&shop)
    {
        *daily_token_cap = Some(1);
    }
    let tools = (EntityKind::App, "tools".to_string());
    target.entities.remove(&tools);

    let mut apps = rows("gateway_apps");
    apps[2]["state"] = json!("revoked");
    let mut changed = source(&apps, &rows("gateway_usage"));
    let report = run(&mut changed, &mut target, Mode::Apply).await.unwrap();

    assert_eq!((report.apps.left_as_is, report.apps.unchanged), (2, 2));
    assert!(matches!(
        app(&target, "shop"),
        Entity::App {
            daily_token_cap: Some(1),
            enabled: true,
            ..
        }
    ));
    assert!(!target.entities.contains_key(&tools));
    let warned = |text: &str| warned(&report, text);
    assert!(warned(
        "app shop was changed on the target after the import"
    ));
    assert!(warned("It is disabled in the source: check the target"));
    assert!(warned(
        "app tools was removed from the target after the import"
    ));
}

#[tokio::test]
async fn a_source_change_updates_an_untouched_app() {
    let mut target = imported().await;
    let mut apps = rows("gateway_apps");
    apps[2]["models"] = json!(["model-z"]);
    let mut changed = source(&apps, &rows("gateway_usage"));
    let report = run(&mut changed, &mut target, Mode::Apply).await.unwrap();
    assert_eq!((report.apps.updated, report.apps.unchanged), (1, 3));
    let Entity::App { allowed_models, .. } = app(&target, "shop") else {
        panic!("not an app");
    };
    assert_eq!(allowed_models, &["model-z"]);
}

#[tokio::test]
async fn settings_without_a_target_column_and_missing_registries_are_reported() {
    let mut target = MemoryTarget::default();
    let report = import(&mut target, &rows("gateway_usage")).await;
    let shop = report
        .app_settings_not_imported
        .iter()
        .find(|settings| settings.app == "shop")
        .unwrap();
    assert_eq!(shop.reserve_percent, Some(90.0));
    assert_eq!(shop.default_project.as_deref(), Some("acme/shop"));
    let text = report.to_string();
    for lost in [
        "app shop loses the reserve limit (90%)",
        "app tools loses the account (pin a)",
    ] {
        assert!(text.contains(lost), "{lost}: {text}");
    }
    assert!(matches!(
        app(&target, "shop"),
        Entity::App {
            default_project: Some(ref p),
            ..
        } if p == "acme/shop"
    ));
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("registry was given for zai")));
    assert!(matches!(
        app(&target, "old-agent"),
        Entity::App { enabled: false, .. }
    ));
}

#[tokio::test]
async fn the_report_holds_no_field_that_can_carry_a_secret() {
    let export = std::fs::read_to_string(export_dir().join("gateway_apps.jsonl")).unwrap();
    assert!(
        export.contains("must-not-appear"),
        "the fixture must plant the marker"
    );
    let mut target = MemoryTarget::default();
    let report = import(&mut target, &rows("gateway_usage")).await;
    for text in [
        serde_json::to_string(&report).unwrap(),
        report.to_string(),
        format!("{:?}{:?}", target.entities, target.ledger),
    ] {
        assert!(!text.contains("must-not-appear"));
    }
}

#[tokio::test]
async fn what_the_source_no_longer_has_is_named_and_stays() {
    let mut target = imported().await;
    let entities = target.entities.clone();
    let apps: Vec<Value> = rows("gateway_apps").drain(..3).collect();
    let text = |rows: &[Value]| rows.iter().map(Value::to_string).collect();
    let usage = text(&rows("gateway_usage"));
    let mut smaller = MemorySource::new(text(&apps), Registries::new(), usage).unwrap();
    let report = run(&mut smaller, &mut target, Mode::Apply).await.unwrap();

    assert_eq!(target.entities, entities);
    let missing = |counts: EntityCounts| counts.missing_from_source;
    assert_eq!(
        (
            missing(report.pools),
            missing(report.accounts),
            missing(report.apps)
        ),
        (1, 4, 1)
    );
    assert!(warned(
        &report,
        "1 apps of an earlier import are not in the source"
    ));
    assert!(warned(&report, "the ones you do not want: tools"));
    assert!(warned(
        &report,
        "claude-alpha, claude-beta, claude-gamma, codex-alpha"
    ));
}

#[tokio::test]
async fn source_text_cannot_leak_a_credential_or_control_a_terminal() {
    const TOKEN: &str = "sk-ant-oat01-hunter2hunter2";
    let escape = "\u{1b}[2J\u{1b}]0;x\u{7}\u{202e}";
    let hostile = format!("{escape}{TOKEN}\nline{}", "x".repeat(5_000));

    let mut apps = rows("gateway_apps");
    apps[0]["provider"] = json!(hostile);
    apps[2]["default_project"] = json!(hostile);
    apps[3]["target"] = json!({ "kind": "pin", "identity": hostile });
    apps.push(
        json!({ "name": hostile, "provider": "claude", "target": { "kind": "pool" },
        "state": "active", "created_at": "2026-03-01T00:00:00Z" }),
    );
    let mut usage = rows("gateway_usage");
    usage[9]["provider"] = json!(hostile);
    let registry = json!({ "version": 1, "identities": [
        { "name": hostile, "label": "x", "configDir": "/x" },
        { "name": "main", "label": "x", "configDir": "/p", "swapPool": { "accounts": [hostile] } },
        { "name": hostile, "label": "x", "configDir": "/q", "swapPool": { "accounts": [hostile] } },
    ]});
    let registry = Registry::parse(&registry.to_string()).unwrap();
    let registries = Registries::from([("codex".to_string(), registry)]);
    let text = |rows: &[Value]| rows.iter().map(Value::to_string).collect();
    let mut source = MemorySource::new(text(&apps), registries, text(&usage)).unwrap();
    let report = run(&mut source, &mut MemoryTarget::default(), Mode::Apply)
        .await
        .unwrap();

    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("[REDACTED]") && report.rejected_rows >= 3);
    for text in [json, report.to_string()] {
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains(&"x".repeat(300)));
        assert!(!text.contains("\\u001b") && !text.contains("\\u0007"));
        let hidden = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
        assert!(!text.contains(hidden), "{text:?}");
    }
}

#[tokio::test]
async fn a_group_larger_than_a_batch_stays_together() {
    let template = rows("gateway_usage")[0].clone();
    let usage: Vec<Value> = (0..3_500)
        .map(|number| {
            let mut row = template.clone();
            // 1,700 rows share one time, across two chunks of the source.
            let second = if (600..2_300).contains(&number) {
                0
            } else {
                number
            };
            let ts = DateTime::<Utc>::from_timestamp(1_780_000_000 + second, 0).unwrap();
            row["ts"] = json!(ts);
            row["latency_ms"] = json!(number % 7);
            row
        })
        .collect();
    let mut target = MemoryTarget::default();
    let first = import(&mut target, &usage).await;
    let second = import(&mut target, &usage).await;
    assert_eq!(
        (first.usage.imported, second.usage.unchanged),
        (3_500, 3_500)
    );
    assert_eq!(changes(&second).imported, 0);
    assert_eq!(target.ledger.len(), 3_500);
    assert_eq!(first.total_cost_micros, second.total_cost_micros);
}

#[tokio::test]
async fn a_json_array_gives_the_same_import_as_json_lines() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("json-export");
    std::fs::create_dir_all(&dir).unwrap();
    for table in ["gateway_apps", "gateway_usage"] {
        let array = Value::from(rows(table)).to_string();
        std::fs::write(dir.join(format!("{table}.json")), array).unwrap();
    }
    let mut target = imported().await;
    let mut array = DirSource::open(&dir).unwrap();
    let report = run(&mut array, &mut target, Mode::Apply).await.unwrap();
    assert_eq!((report.usage.unchanged, report.usage.imported), (9, 0));
    assert_eq!(report.apps.unchanged, 4);
}

#[test]
fn an_export_without_a_table_or_with_a_broken_time_is_refused() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("broken-export");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("gateway_apps.jsonl"), "").unwrap();
    let _ = std::fs::remove_file(dir.join("gateway_usage.jsonl"));
    let open = || DirSource::open(&dir).err().unwrap().to_string();
    assert!(open().contains("neither gateway_usage.jsonl nor gateway_usage.json"));

    std::fs::write(dir.join("gateway_usage.jsonl"), "{\"ts\":\"hunter2\"}\n").unwrap();
    let err = open();
    assert!(
        err.contains("gateway_usage row 1") && !err.contains("hunter2"),
        "{err}"
    );
}

struct Unsorted(Registries, Vec<String>);

#[async_trait]
impl Source for Unsorted {
    async fn apps(&mut self) -> Result<Vec<String>, MigrateError> {
        Ok(Vec::new())
    }
    fn registries(&self) -> &Registries {
        &self.0
    }
    async fn next_usage(&mut self) -> Result<Vec<String>, MigrateError> {
        Ok(std::mem::take(&mut self.1))
    }
}

#[tokio::test]
async fn a_source_that_breaks_the_time_order_is_refused() {
    let usage = rows("gateway_usage").iter().map(Value::to_string).collect();
    let mut source = Unsorted(Registries::new(), usage);
    let err = run(&mut source, &mut MemoryTarget::default(), Mode::Apply)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not in time order"), "{err}");
}

/// A target that loses one token of every row, or one row of every batch.
struct Lossy {
    inner: MemoryTarget,
    drop_row: bool,
}

#[async_trait]
impl Target for Lossy {
    async fn imported_rows(&mut self) -> Result<i64, MigrateError> {
        self.inner.imported_rows().await
    }
    async fn imported_usage(
        &mut self,
        times: &[DateTime<Utc>],
    ) -> Result<Vec<ImportedUsage>, MigrateError> {
        self.inner.imported_usage(times).await
    }
    async fn insert_usage(&mut self, rows: &[UsageRecord]) -> Result<Vec<Digest>, MigrateError> {
        let mut rows = rows.to_vec();
        if self.drop_row {
            rows.pop();
        } else {
            rows[0].output_tokens += 1;
        }
        self.inner.insert_usage(&rows).await
    }
    async fn remove_usage(&mut self, ledger_ids: &[i64]) -> Result<(), MigrateError> {
        self.inner.remove_usage(ledger_ids).await
    }
    async fn usage_totals(&mut self) -> Result<UsageTotals, MigrateError> {
        self.inner.usage_totals().await
    }
    async fn entities(
        &mut self,
        kind: EntityKind,
    ) -> Result<BTreeMap<String, EntityState>, MigrateError> {
        self.inner.entities(kind).await
    }
    async fn insert_entity(&mut self, entity: &Entity) -> Result<(), MigrateError> {
        self.inner.insert_entity(entity).await
    }
    async fn update_entity(&mut self, entity: &Entity) -> Result<(), MigrateError> {
        self.inner.update_entity(entity).await
    }
}

#[tokio::test]
async fn a_target_that_stores_other_data_stops_the_import() {
    for drop_row in [false, true] {
        let mut target = Lossy {
            inner: MemoryTarget::default(),
            drop_row,
        };
        let mut source = source(&rows("gateway_apps"), &rows("gateway_usage"));
        let err = run(&mut source, &mut target, Mode::Apply)
            .await
            .unwrap_err();
        assert!(matches!(err, MigrateError::Reconcile(_)), "{err}");
    }
}
