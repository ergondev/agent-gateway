//! Imports between real Postgres databases.
//!
//! The server comes from `GATEWAY_MIGRATE_TEST_DATABASE_URL`, whose role must be allowed to create
//! databases. On a GitHub runner, the test starts the Postgres that the runner image ships with.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use gateway_core::AppToken;
use gateway_migrate::import::{run, ImportOptions};
use gateway_migrate::pg::{connect, ConnectOptions};
use gateway_migrate::registry::read_registries;
use gateway_migrate::report::{ImportReport, Mode};
use gateway_migrate::source::{DirSource, PostgresSource};
use gateway_migrate::target_postgres::PostgresTarget;
use gateway_migrate::MigrateError;
use gateway_store::{
    AppTokenStore, PostgresOptions, PostgresStore, UpsertAppTokenRequest, UsageLedgerStore,
    UsageQueryFilter,
};
use tokio_postgres::Client;

const TEST_URL: &str = "GATEWAY_MIGRATE_TEST_DATABASE_URL";

const LEGACY_SCHEMA: &str = "
    CREATE TABLE gateway_apps (
        name text PRIMARY KEY, owner text NOT NULL, namespace text NOT NULL, provider text NOT NULL,
        style text NOT NULL, target jsonb NOT NULL, models jsonb, daily_tokens bigint,
        reserve_percent double precision, state text NOT NULL, created_at timestamptz NOT NULL,
        last_used_at timestamptz, consumer text, default_project text);
    CREATE TABLE gateway_usage (
        ts timestamptz NOT NULL, app text NOT NULL, provider text NOT NULL, identity text NOT NULL,
        model text, input_tokens bigint NOT NULL, output_tokens bigint NOT NULL,
        cache_read_tokens bigint NOT NULL, cache_write_tokens bigint NOT NULL,
        est_cost_usd double precision, status text NOT NULL, http_status integer NOT NULL,
        latency_ms integer NOT NULL, streamed boolean NOT NULL, session_key text, client text,
        ttfb_ms integer, stop_reason text, tool_calls integer, tool_names text, tool_errors integer,
        project text, route_kind text, requested_model text, reasoning_tokens bigint,
        historical_key text, historical_active boolean NOT NULL DEFAULT true, attempt_number integer,
        attempt_key text, cache_write_1h_tokens bigint NOT NULL DEFAULT 0, thought_level text);";

/// A Postgres server for this test run. A server that the test started stops with it.
struct Server {
    base_url: String,
    started: Option<(Child, PathBuf)>,
    created: Mutex<Vec<String>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some((process, dir)) = &mut self.started {
            let _ = process.kill();
            let _ = process.wait();
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl Server {
    async fn find() -> Option<Self> {
        if let Ok(url) = std::env::var(TEST_URL) {
            return Some(Self {
                base_url: url,
                started: None,
                created: Mutex::default(),
            });
        }
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            return Some(Self::start().await);
        }
        eprintln!("skipped: set {TEST_URL} to test against a Postgres server");
        None
    }

    async fn start() -> Self {
        let bin = std::fs::read_dir("/usr/lib/postgresql")
            .expect("the runner image has no Postgres")
            .map(|entry| entry.unwrap().path().join("bin"))
            .max()
            .expect("the runner image has no Postgres");
        let dir =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("postgres-{}", std::process::id()));
        let initdb = Command::new(bin.join("initdb"))
            .args(["--username=postgres", "--auth=trust", "--encoding=UTF8"])
            .args(["--no-sync", "--pgdata"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(initdb.status.success(), "{initdb:?}");
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();
        let process = Command::new(bin.join("postgres"))
            .arg("-D")
            .arg(&dir)
            .args(["-c", "listen_addresses=127.0.0.1"])
            .args(["-c", "unix_socket_directories="])
            .args(["-c", "fsync=off"])
            .args(["-c", &format!("port={port}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let server = Self {
            base_url: format!("postgres://postgres@127.0.0.1:{port}/postgres?sslmode=disable"),
            started: Some((process, dir)),
            created: Mutex::default(),
        };
        for _ in 0..100 {
            if connect(&server.base_url, &ConnectOptions::default())
                .await
                .is_ok()
            {
                return server;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("Postgres did not start");
    }

    /// Creates an empty database and returns its URL.
    async fn database(&self, name: &str) -> String {
        let started = chrono::Utc::now().timestamp_micros();
        let name = format!("migrate_test_{}_{started}_{name}", std::process::id());
        client(&self.base_url)
            .await
            .batch_execute(&format!("CREATE DATABASE {}", quoted(&name)))
            .await
            .unwrap();
        let mut url = url::Url::parse(&self.base_url).unwrap();
        url.set_path(&name);
        self.created.lock().unwrap().push(name);
        url.into()
    }

    /// Drops the databases that this run created, by their exact names. The server can have others.
    async fn drop_databases(&self) {
        let admin = client(&self.base_url).await;
        let created = std::mem::take(&mut *self.created.lock().unwrap());
        for name in created {
            admin
                .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", quoted(&name)))
                .await
                .unwrap();
        }
    }
}

/// `name` as an SQL identifier.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

async fn client(url: &str) -> Client {
    connect(url, &ConnectOptions::default()).await.unwrap()
}

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/legacy-export")
}

/// A legacy database with the rows of the fixture export.
async fn legacy_database(server: &Server, name: &str) -> String {
    let url = server.database(name).await;
    let legacy = client(&url).await;
    legacy.batch_execute(LEGACY_SCHEMA).await.unwrap();
    for table in ["gateway_apps", "gateway_usage"] {
        let insert = format!(
            "INSERT INTO {table} SELECT r.* FROM jsonb_populate_record(NULL::{table}, \
             '{{\"cache_write_1h_tokens\":0,\"historical_active\":true}}'::jsonb || $1::text::jsonb) r"
        );
        let rows = std::fs::read_to_string(export_dir().join(format!("{table}.jsonl"))).unwrap();
        for row in rows.lines() {
            legacy.execute(&insert, &[&row]).await.unwrap();
        }
    }
    url
}

async fn import_from(
    legacy: &str,
    target: &str,
    options: impl Into<ImportOptions>,
) -> Result<ImportReport, MigrateError> {
    let options = options.into();
    let registries = read_registries(&export_dir().join("identities"))?;
    let mut legacy = client(legacy).await;
    let mut source = PostgresSource::open(&mut legacy, registries).await?;
    let mut target_client = client(target).await;
    if options.mode == Mode::DryRun {
        let mut target = PostgresTarget::open_read_only(&mut target_client).await?;
        return run(&mut source, &mut target, options).await;
    }
    let mut target = PostgresTarget::open(&mut target_client).await?;
    let report = run(&mut source, &mut target, options).await?;
    target.commit().await?;
    Ok(report)
}

async fn number(url: &str, sql: &str) -> i64 {
    client(url).await.query_one(sql, &[]).await.unwrap().get(0)
}

/// Everything the importer wrote, as text.
async fn contents(url: &str) -> Vec<String> {
    let sql = "
        SELECT to_jsonb(t)::text FROM usage_ledger t
        UNION ALL SELECT to_jsonb(t)::text FROM legacy_import_usage t
        UNION ALL SELECT to_jsonb(t)::text FROM legacy_import_entities t
        UNION ALL SELECT to_jsonb(t)::text FROM app_tokens t
        UNION ALL SELECT to_jsonb(t)::text FROM pools t
        UNION ALL SELECT to_jsonb(t)::text FROM provider_accounts t
        ORDER BY 1";
    let rows = client(url).await.query(sql, &[]).await.unwrap();
    rows.iter().map(|row| row.get(0)).collect()
}

#[tokio::test]
async fn imports_between_postgres_databases() {
    let Some(server) = Server::find().await else {
        return;
    };
    a_repeated_import_is_a_no_op_from_either_source(&server).await;
    a_dry_run_needs_no_tables_and_creates_none(&server).await;
    changes_in_the_legacy_ledger_reach_the_target(&server).await;
    a_change_on_the_target_is_repaired(&server).await;
    an_import_without_a_commit_leaves_nothing(&server).await;
    two_imports_cannot_run_together(&server).await;
    an_issued_token_survives_the_next_import(&server).await;
    only_the_databases_of_this_run_are_dropped(&server).await;
}

async fn only_the_databases_of_this_run_are_dropped(server: &Server) {
    // A name that the former `LIKE` pattern matched, and that needs quotes.
    let foreign = format!("migrate_test_{}_\"Other\" run", std::process::id());
    let admin = client(&server.base_url).await;
    let create = format!("CREATE DATABASE {}", quoted(&foreign));
    admin.batch_execute(&create).await.unwrap();
    let created = server.created.lock().unwrap().clone();
    assert!(!created.is_empty());

    server.drop_databases().await;

    let exists = "SELECT count(*) FROM pg_database WHERE datname = ANY($1)";
    let count = |names: Vec<String>| {
        let admin = &admin;
        async move {
            admin
                .query_one(exists, &[&names])
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    let (mine, others) = (count(created).await, count(vec![foreign.clone()]).await);
    let drop = format!("DROP DATABASE {}", quoted(&foreign));
    admin.batch_execute(&drop).await.unwrap();
    assert_eq!((mine, others), (0, 1));
}

async fn a_repeated_import_is_a_no_op_from_either_source(server: &Server) {
    let legacy = legacy_database(server, "repeat_legacy").await;
    let target = server.database("repeat_target").await;

    let first = import_from(&legacy, &target, Mode::Apply).await.unwrap();
    assert_eq!((first.usage.imported, first.usage.superseded), (9, 1));
    assert_eq!(
        (first.total_tokens, first.total_cost_micros),
        (5_130, 1_812_301)
    );
    assert_eq!(
        (
            first.pools.imported,
            first.accounts.imported,
            first.apps.imported
        ),
        (1, 4, 4)
    );
    let stored = contents(&target).await;

    let second = import_from(&legacy, &target, Mode::Apply).await.unwrap();
    assert_eq!((second.usage.imported, second.usage.unchanged), (0, 9));
    assert_eq!(
        (second.total_tokens, second.total_cost_micros),
        (5_130, 1_812_301)
    );
    assert_eq!(contents(&target).await, stored);

    // The same rows from files have the same fingerprints.
    let mut files = DirSource::open(&export_dir()).unwrap();
    let mut target_client = client(&target).await;
    let mut from_files = PostgresTarget::open(&mut target_client).await.unwrap();
    let third = run(&mut files, &mut from_files, Mode::Apply).await.unwrap();
    from_files.commit().await.unwrap();
    assert_eq!((third.usage.imported, third.usage.unchanged), (0, 9));
    assert_eq!(contents(&target).await, stored);

    let sums = "SELECT sum(input_tokens + output_tokens + cached_tokens)::bigint FROM usage_ledger";
    assert_eq!(number(&target, sums).await, 5_130);
    let cost = "SELECT sum(cost_usd_micros)::bigint FROM legacy_import_usage";
    assert_eq!(number(&target, cost).await, 1_812_301);
    // An imported account cannot be used before someone signs in and enables it.
    let usable = "SELECT count(*) FROM provider_accounts
                  WHERE NOT disabled OR length(encrypted_credentials) > 0";
    assert_eq!(number(&target, usable).await, 0);

    let summary = store(&target)
        .query_usage_summary(UsageQueryFilter::default())
        .await
        .unwrap();
    assert_eq!(summary.iter().map(|sum| sum.request_count).sum::<i64>(), 9);
}

async fn a_dry_run_needs_no_tables_and_creates_none(server: &Server) {
    let legacy = legacy_database(server, "dry_legacy").await;
    let target = server.database("dry_target").await;
    let report = import_from(&legacy, &target, Mode::DryRun).await.unwrap();
    assert_eq!((report.usage.imported, report.apps.imported), (9, 4));
    let tables = "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'";
    assert_eq!(number(&target, tables).await, 0);

    import_from(&legacy, &target, Mode::Apply).await.unwrap();
    let report = import_from(&legacy, &target, Mode::DryRun).await.unwrap();
    assert_eq!((report.usage.imported, report.usage.unchanged), (0, 9));
}

async fn changes_in_the_legacy_ledger_reach_the_target(server: &Server) {
    let legacy = legacy_database(server, "change_legacy").await;
    let target = server.database("change_target").await;
    import_from(&legacy, &target, Mode::Apply).await.unwrap();

    client(&legacy)
        .await
        .batch_execute(
            "UPDATE gateway_usage SET est_cost_usd = 0.25 WHERE latency_ms = 40;
             UPDATE gateway_usage SET historical_active = NOT historical_active
                 WHERE historical_key LIKE 'hh:%';
             UPDATE gateway_apps SET daily_tokens = 7 WHERE name = 'shop';",
        )
        .await
        .unwrap();
    client(&target)
        .await
        .batch_execute("DELETE FROM usage_ledger WHERE provider = 'kimi'")
        .await
        .unwrap();

    // The history revision is explicit in the source. The new price can be another request.
    let report = import_from(&legacy, &target, Mode::DryRun).await.unwrap();
    assert_eq!((report.usage.replaced, report.usage.unmatched), (1, 1));
    assert_eq!((report.usage.conflicting, report.usage.removed), (1, 0));

    let complete = ImportOptions {
        mode: Mode::Apply,
        reconcile_delete: true,
    };
    let report = import_from(&legacy, &target, complete).await.unwrap();
    assert_eq!((report.usage.replaced, report.usage.imported), (2, 0));
    assert_eq!((report.usage.pruned, report.usage.unchanged), (1, 6));
    assert_eq!((report.apps.updated, report.apps.unchanged), (1, 3));
    assert_eq!(
        number(&target, "SELECT count(*) FROM usage_ledger").await,
        8
    );
    let cost = "SELECT sum(i.cost_usd_micros)::bigint
                FROM legacy_import_usage i JOIN usage_ledger l ON l.id = i.ledger_id";
    assert_eq!(
        number(&target, cost).await,
        1_812_301 + 250_000 - 1_500_000 + 1_200_000
    );
    let cap = "SELECT daily_token_cap FROM app_tokens WHERE app_name = 'shop'";
    assert_eq!(number(&target, cap).await, 7);
}

async fn a_change_on_the_target_is_repaired(server: &Server) {
    let legacy = legacy_database(server, "drift_legacy").await;
    let target = server.database("drift_target").await;
    import_from(&legacy, &target, Mode::Apply).await.unwrap();
    // The recorded fingerprints stay as they are, so only the columns show the change.
    client(&target)
        .await
        .batch_execute(
            "UPDATE usage_ledger SET output_tokens = 0 WHERE latency_ms = 900;
             UPDATE usage_ledger SET voice_usd_micros = 5 WHERE latency_ms = 1200;
             UPDATE legacy_import_usage SET cost_usd_micros = 0 WHERE status = 'stream_error';",
        )
        .await
        .unwrap();

    let report = import_from(&legacy, &target, Mode::DryRun).await.unwrap();
    assert_eq!((report.usage.drifted, report.usage.unchanged), (3, 6));
    let report = import_from(&legacy, &target, Mode::Apply).await.unwrap();
    assert_eq!((report.usage.drifted, report.usage.replaced), (3, 3));
    let sums = "SELECT sum(input_tokens + output_tokens + cached_tokens)::bigint FROM usage_ledger";
    assert_eq!(number(&target, sums).await, 5_130);
    let unpriced = "SELECT count(*) FROM legacy_import_usage
                    WHERE status = 'stream_error' AND cost_usd_micros IS NULL";
    assert_eq!(number(&target, unpriced).await, 1);
    let report = import_from(&legacy, &target, Mode::Apply).await.unwrap();
    assert_eq!((report.usage.drifted, report.usage.unchanged), (0, 9));
}

async fn an_import_without_a_commit_leaves_nothing(server: &Server) {
    let target = server.database("rollback_target").await;
    let mut target_client = client(&target).await;
    let mut files = DirSource::open(&export_dir()).unwrap();
    let mut uncommitted = PostgresTarget::open(&mut target_client).await.unwrap();
    run(&mut files, &mut uncommitted, Mode::Apply)
        .await
        .unwrap();
    drop(uncommitted);
    drop(target_client);
    // Tables, sequences and indexes are rolled back too.
    let relations = "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = 'public'";
    assert_eq!(number(&target, relations).await, 0);
}

async fn two_imports_cannot_run_together(server: &Server) {
    let target = server.database("lock_target").await;
    let (mut first, mut second) = (client(&target).await, client(&target).await);
    let running = PostgresTarget::open(&mut first).await.unwrap();
    let err = PostgresTarget::open(&mut second).await.err().unwrap();
    assert!(err.to_string().contains("another import"), "{err}");
    drop(running);
}

async fn an_issued_token_survives_the_next_import(server: &Server) {
    let legacy = legacy_database(server, "token_legacy").await;
    let target = server.database("token_target").await;
    import_from(&legacy, &target, Mode::Apply).await.unwrap();

    let store = store(&target);
    let token = AppToken::generate().unwrap();
    store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "shop".to_string(),
            new_token_hash: token.hash(),
            overlap_secs: 0,
            rotate: true,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: chrono::Utc::now(),
        })
        .await
        .unwrap();
    client(&legacy)
        .await
        .batch_execute("UPDATE gateway_apps SET daily_tokens = 7 WHERE name = 'shop'")
        .await
        .unwrap();

    let report = import_from(&legacy, &target, Mode::Apply).await.unwrap();
    assert_eq!(report.apps.updated, 1);
    let found = store
        .lookup_by_token_hash(token.hash().as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (found.app_name.as_str(), found.daily_token_cap),
        ("shop", Some(7))
    );
}

fn store(url: &str) -> PostgresStore {
    PostgresStore::from_url_with_options(url, PostgresOptions::default()).unwrap()
}
