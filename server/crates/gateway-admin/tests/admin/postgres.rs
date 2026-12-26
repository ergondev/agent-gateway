//! Real-PostgreSQL REST integration tests for the Admin API (`gateway-admin` + `gateway-pools`).
//!
//! Runs automatically in CI (where PostgreSQL binaries are installed) and locally when
//! `initdb`/`pg_ctl` are available (or `GATEWAY_TEST_PG_BIN` is set).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use deadpool_postgres::{Manager, Pool as ConnectionPool, Runtime};
use gateway_admin::{AdminApi, LocalReplica, PoolsDirectory, StoreAdminProvider};
use gateway_core::{AdminToken, DrainController};
use gateway_pools::{EnvelopeKeys, PoolScheduler, PostgresPoolStore, SchedulerConfig};
use gateway_store::{PostgresOptions, PostgresStore};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio_postgres::NoTls;
use tower::ServiceExt;

use crate::TOKEN;

struct PgServer {
    bin: PathBuf,
    dir: PathBuf,
    port: u16,
    password: String,
}

static SERVER: Mutex<Weak<PgServer>> = Mutex::new(Weak::new());
static DATABASES: AtomicU32 = AtomicU32::new(0);

impl PgServer {
    fn shared() -> Option<Arc<Self>> {
        let mut shared = SERVER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(server) = shared.upgrade() {
            return Some(server);
        }
        let Some(bin) = find_pg_binaries() else {
            assert!(
                std::env::var_os("CI").is_none(),
                "PostgreSQL is not installed, and CI must not skip its tests"
            );
            eprintln!("skipped: no PostgreSQL found, set GATEWAY_TEST_PG_BIN to its bin folder");
            return None;
        };
        let server = Arc::new(Self::start(bin));
        *shared = Arc::downgrade(&server);
        Some(server)
    }

    fn start(bin: PathBuf) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("admin-pg-{}", rand_hex()));
        let password = rand_hex();
        std::fs::create_dir_all(&dir).expect("server folder");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("private folder");
        }
        let password_file = dir.join("password");
        std::fs::write(&password_file, &password).expect("password file");
        let output = Command::new(bin.join("initdb"))
            .args(["--username=gateway", "--auth=password", "--no-sync"])
            .args(["--encoding=UTF8", "--locale=C"])
            .arg("--pwfile")
            .arg(&password_file)
            .arg("--pgdata")
            .arg(dir.join("data"))
            .output()
            .expect("initdb");
        let _ = std::fs::remove_file(&password_file);
        assert!(
            output.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&output.stderr).replace(&password, "[REDACTED]")
        );

        for _ in 0..5 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .expect("free port")
                .port();
            let options = format!(
                "-c listen_addresses=127.0.0.1 -c port={port} -c unix_socket_directories='' \
                 -c fsync=off -c synchronous_commit=off -c full_page_writes=off \
                 -c max_connections=100"
            );
            let started = Command::new(bin.join("pg_ctl"))
                .args(["start", "--wait", "--silent", "--options", &options])
                .arg("--log")
                .arg(dir.join("log"))
                .arg("--pgdata")
                .arg(dir.join("data"))
                .status()
                .expect("pg_ctl");
            if started.success() {
                return Self {
                    bin,
                    dir,
                    port,
                    password,
                };
            }
        }
        let log = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
        panic!(
            "PostgreSQL did not start:\n{}",
            log.replace(&password, "[REDACTED]")
        );
    }

    fn url(&self, db: &str) -> String {
        format!(
            "postgres://gateway:{}@127.0.0.1:{}/{db}?sslmode=disable",
            self.password, self.port
        )
    }
}

impl Drop for PgServer {
    fn drop(&mut self) {
        let _ = Command::new(self.bin.join("pg_ctl"))
            .args(["stop", "--mode=immediate", "--silent", "--pgdata"])
            .arg(self.dir.join("data"))
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn rand_hex() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("random");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn find_pg_binaries() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("GATEWAY_TEST_PG_BIN") {
        return Some(dir.into());
    }
    let packages = std::fs::read_dir("/usr/lib/postgresql")
        .into_iter()
        .flatten()
        .flatten()
        .map(|version| version.path().join("bin"));
    let path = std::env::var_os("PATH").unwrap_or_default();
    packages
        .chain(std::env::split_paths(&path))
        .find(|dir| dir.join("initdb").is_file() && dir.join("pg_ctl").is_file())
}

fn connect(url: &str) -> ConnectionPool {
    let config: tokio_postgres::Config = url.parse().expect("pg url");
    ConnectionPool::builder(Manager::new(config, NoTls))
        .max_size(16)
        .runtime(Runtime::Tokio1)
        .build()
        .expect("pg pool")
}

struct PgAdminHarness {
    _server: Arc<PgServer>,
    pool: ConnectionPool,
    router: Router,
}

impl PgAdminHarness {
    async fn new() -> Option<Self> {
        let server = PgServer::shared()?;
        let db_name = format!("admin_test_{}", DATABASES.fetch_add(1, Ordering::Relaxed));
        let admin = connect(&server.url("postgres"));
        admin
            .get()
            .await
            .expect("pg admin conn")
            .batch_execute(&format!("CREATE DATABASE {db_name}"))
            .await
            .expect("create database");

        let url = server.url(&db_name);
        let pg_store = Arc::new(
            PostgresStore::from_url_with_options(&url, PostgresOptions::default())
                .expect("postgres store"),
        );
        pg_store.run_migrations().await.expect("0001 migrations");

        let pool = connect(&url);
        let pool_store = Arc::new(PostgresPoolStore::from_pool(pool.clone()));
        pool_store.run_migrations().await.expect("0002 migrations");

        let scheduler = PoolScheduler::new(
            pool_store.clone(),
            pool_store.clone(),
            SchedulerConfig::default(),
        );
        let keys = Arc::new(EnvelopeKeys::ephemeral().expect("keys"));
        let pools_dir = Arc::new(PoolsDirectory::new(
            pool_store.clone(),
            pool_store.clone(),
            pool_store,
            scheduler,
            Some(keys),
        ));
        let drain = DrainController::new(Duration::ZERO, Duration::ZERO, 1);
        let replica = LocalReplica::new("pg-admin-test", drain);
        let provider = Arc::new(
            StoreAdminProvider::new(pg_store.clone(), pg_store, replica).with_pools(pools_dir),
        );
        let router = AdminApi::new(provider, AdminToken::new(TOKEN)).router();
        Some(Self {
            _server: server,
            pool,
            router,
        })
    }

    async fn sql(&self, query: &str) {
        self.pool
            .get()
            .await
            .expect("conn")
            .batch_execute(query)
            .await
            .expect("sql");
    }

    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(format!("/v1/admin{path}"))
            .header(AUTHORIZATION, format!("Bearer {TOKEN}"));
        let payload = match body {
            Some(v) => {
                req = req.header(CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(req.body(payload).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value)
    }
}

#[tokio::test]
async fn postgres_rest_unreadable_pool_and_account_do_not_break_admin_api() {
    let Some(harness) = PgAdminHarness::new().await else {
        return;
    };

    // Create a healthy pool and healthy account through the REST API.
    let (status, _) = harness
        .call(
            "POST",
            "/pools",
            Some(json!({ "name": "good-pool", "provider": "anthropic" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = harness
        .call(
            "POST",
            "/accounts",
            Some(json!({
                "id": "good-acc",
                "pool": "good-pool",
                "provider": "anthropic",
                "auth_class": "none",
                "priority": 1
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // Seed BOTH an unreadable pool row (retired provider + unknown strategy) and an unreadable
    // account row in that retired pool directly in PostgreSQL.
    harness
        .sql(
            "INSERT INTO pools (name, provider, strategy, enabled) \
             VALUES ('old-pool', 'retired_provider_v99', 'unknown_strategy_v99', true); \
             INSERT INTO accounts (id, uid, pool_name, provider, auth_class) \
             VALUES ('old-acc', 'uid-old-acc', 'old-pool', 'retired_provider_v99', 'api_key');",
        )
        .await;

    // GET /pools succeeds and lists the healthy pool while skipping the unreadable row.
    let (status, pools_body) = harness.call("GET", "/pools", None).await;
    assert_eq!(status, StatusCode::OK, "GET /pools failed: {pools_body}");
    let pools = pools_body["pools"].as_array().expect("pools array");
    assert!(pools.iter().any(|p| p["name"] == "good-pool"));
    assert!(pools.iter().all(|p| p["name"] != "old-pool"));

    // GET /accounts succeeds and lists the healthy account while skipping the unreadable row.
    let (status, accs_body) = harness.call("GET", "/accounts", None).await;
    assert_eq!(status, StatusCode::OK, "GET /accounts failed: {accs_body}");
    let accounts = accs_body["accounts"].as_array().expect("accounts array");
    assert!(accounts.iter().any(|a| a["id"] == "good-acc"));
    assert!(accounts.iter().all(|a| a["id"] != "old-acc"));

    // DELETE /accounts/good-acc succeeds.
    let (status, body) = harness.call("DELETE", "/accounts/good-acc", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "delete good-acc: {body}");

    // DELETE /pools/old-pool fails with 409 Conflict while old-acc still references it.
    let (status, body) = harness.call("DELETE", "/pools/old-pool", None).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "delete non-empty old-pool: {body}"
    );

    // DELETE /accounts/old-acc succeeds despite unreadable account and pool metadata.
    let (status, body) = harness.call("DELETE", "/accounts/old-acc", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "delete old-acc: {body}");

    // DELETE /pools/old-pool now succeeds cleanly.
    let (status, body) = harness.call("DELETE", "/pools/old-pool", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "delete old-pool: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_rest_concurrent_partial_updates_preserve_both_fields() {
    let Some(harness) = PgAdminHarness::new().await else {
        return;
    };
    let harness = Arc::new(harness);

    for round in 0..10 {
        let pool_name = format!("race-pool-{round}");
        let acc_id = format!("race-acc-{round}");

        let (status, _) = harness
            .call(
                "POST",
                "/pools",
                Some(json!({ "name": pool_name, "provider": "anthropic" })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, _) = harness
            .call(
                "POST",
                "/accounts",
                Some(json!({
                    "id": acc_id,
                    "pool": pool_name,
                    "provider": "anthropic",
                    "auth_class": "none",
                    "priority": 1
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);

        // Concurrent account PATCH: enabled=false vs priority=99.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let h1 = harness.clone();
        let b1 = barrier.clone();
        let path1 = format!("/accounts/{acc_id}");
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            h1.call("PATCH", &path1, Some(json!({ "enabled": false })))
                .await
        });
        let h2 = harness.clone();
        let b2 = barrier.clone();
        let path2 = format!("/accounts/{acc_id}");
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            h2.call("PATCH", &path2, Some(json!({ "priority": 99 })))
                .await
        });
        let (s1, body1) = t1.await.unwrap();
        let (s2, body2) = t2.await.unwrap();
        assert_eq!(s1, StatusCode::OK, "round {round} enabled patch: {body1}");
        assert_eq!(s2, StatusCode::OK, "round {round} priority patch: {body2}");

        let (status, body) = harness.call("GET", "/accounts", None).await;
        assert_eq!(status, StatusCode::OK);
        let acc = body["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == acc_id)
            .expect("account present");
        assert_eq!(acc["enabled"], json!(false), "round {round}: enabled lost");
        assert_eq!(acc["priority"], json!(99), "round {round}: priority lost");

        // Concurrent pool PATCH: enabled=false vs reserve_threshold_pct=60.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let h1 = harness.clone();
        let b1 = barrier.clone();
        let ppath1 = format!("/pools/{pool_name}");
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            h1.call("PATCH", &ppath1, Some(json!({ "enabled": false })))
                .await
        });
        let h2 = harness.clone();
        let b2 = barrier.clone();
        let ppath2 = format!("/pools/{pool_name}");
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            h2.call(
                "PATCH",
                &ppath2,
                Some(json!({ "reserve_threshold_pct": 60 })),
            )
            .await
        });
        let (s1, body1) = t1.await.unwrap();
        let (s2, body2) = t2.await.unwrap();
        assert_eq!(s1, StatusCode::OK, "round {round} pool enabled: {body1}");
        assert_eq!(s2, StatusCode::OK, "round {round} pool reserve: {body2}");

        let (status, body) = harness.call("GET", "/pools", None).await;
        assert_eq!(status, StatusCode::OK);
        let pool = body["pools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == pool_name)
            .expect("pool present");
        assert_eq!(
            pool["enabled"],
            json!(false),
            "round {round}: pool enabled lost"
        );
        assert_eq!(
            pool["reserve_threshold_pct"],
            json!(60),
            "round {round}: pool reserve_threshold_pct lost"
        );
    }
}
