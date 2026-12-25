use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use deadpool_postgres::{Manager, Pool as ConnectionPool, Runtime};
use gateway_core::{CredentialKind, ProviderKind};
use gateway_pools::{
    Account, AccountRef, AffinityStore, CredentialStore, Pool, PoolStore, PostgresLimits,
    PostgresPoolStore, Strategy,
};
use gateway_store::{PostgresOptions, PostgresStore};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_postgres::NoTls;

pub trait Store: PoolStore + AffinityStore + CredentialStore {}
impl<T: PoolStore + AffinityStore + CredentialStore> Store for T {}

/// Makes two tests of every scenario: one in memory, one on PostgreSQL.
macro_rules! on_every_store {
    ($($scenario:ident),+ $(,)?) => {
        mod in_memory {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $scenario() {
                let store = std::sync::Arc::new(gateway_pools::InMemoryPoolStore::new());
                crate::common::in_a_minute(super::$scenario(store)).await;
            })+
        }
        mod postgres {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $scenario() {
                if let Some(db) = crate::common::Database::with_tables().await {
                    let store = std::sync::Arc::new(db.store());
                    crate::common::in_a_minute(super::$scenario(store)).await;
                }
            })+
        }
    };
}

/// Fails a scenario that hangs. Without this, the whole CI job runs out of time and names no test.
pub async fn in_a_minute(scenario: impl std::future::Future<Output = ()>) {
    let limit = Duration::from_secs(60);
    let done = tokio::time::timeout(limit, scenario).await;
    done.expect("the scenario hangs");
}

/// A fixed start time: 15 January 2027, 15:00 in Bangkok.
pub fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).expect("test time") + TimeDelta::seconds(secs)
}

pub fn oauth_account(id: &str) -> Account {
    Account::new(id, "p", ProviderKind::Anthropic, CredentialKind::OAuth)
}

/// Pool `p` with one OAuth account for each id.
pub async fn oauth_pool(store: &dyn Store, strategy: Strategy, ids: &[&str]) {
    let pool = Pool::new("p", ProviderKind::Anthropic, strategy);
    store.put_pool(&pool, at(0)).await.expect("pool");
    for id in ids {
        store
            .put_account(&oauth_account(id), at(0))
            .await
            .expect("account");
    }
}

/// The account that has this id now, as the store returns it.
pub async fn stored(store: &dyn Store, id: &str) -> Account {
    let found = store.account(id).await.expect("read");
    found.expect("account")
}

/// Names the account that has this id now.
pub async fn owner(store: &dyn Store, id: &str) -> AccountRef {
    let account = stored(store, id).await;
    account.reference().expect("a stored account has a uid")
}

/// Runs `n` calls at the same time and returns their results.
pub async fn together<T, F>(n: usize, call: impl Fn(usize) -> F) -> Vec<T>
where
    T: Send + 'static,
    F: std::future::Future<Output = T> + Send + 'static,
{
    let start = Arc::new(tokio::sync::Barrier::new(n));
    let tasks: Vec<_> = (0..n)
        .map(|i| {
            let (start, call) = (start.clone(), call(i));
            tokio::spawn(async move {
                start.wait().await;
                call.await
            })
        })
        .collect();
    let mut results = Vec::new();
    for task in tasks {
        results.push(task.await.expect("task"));
    }
    results
}

/// A PostgreSQL server that exists only while tests use it.
struct Server {
    bin: PathBuf,
    dir: PathBuf,
    port: u16,
    password: String,
}

/// The server that runs now. The last test that uses it stops it.
static SERVER: Mutex<Weak<Server>> = Mutex::new(Weak::new());
static DATABASES: AtomicU32 = AtomicU32::new(0);

impl Server {
    fn shared() -> Option<Arc<Self>> {
        let mut shared = SERVER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(server) = shared.upgrade() {
            return Some(server);
        }
        let Some(bin) = find_binaries() else {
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
        // The name of the folder shows up in logs and in the process list. The password must not.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pg-{}", uuid()));
        let password = uuid();
        std::fs::create_dir_all(&dir).expect("server folder");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let only_owner = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(&dir, only_owner).expect("private folder");
        }
        let password_file = dir.join("password");
        std::fs::write(&password_file, &password).expect("password file");
        // The password keeps other users of this machine out. SCRAM would do so too, but it is very
        // slow for the client in a debug build.
        let mut initdb = Command::new(bin.join("initdb"));
        initdb
            .args(["--username=gateway", "--auth=password", "--no-sync"])
            .args(["--encoding=UTF8", "--locale=C"])
            .arg("--pwfile")
            .arg(&password_file)
            .arg("--pgdata")
            .arg(dir.join("data"));
        if let Err(problem) = run(&mut initdb, &password) {
            panic!("{problem}");
        }
        std::fs::remove_file(&password_file).expect("password file");

        // Another process can take the free port before the server does.
        for _ in 0..5 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .expect("free port")
                .port();
            let options = format!(
                "-c listen_addresses=127.0.0.1 -c port={port} -c unix_socket_directories='' \
                 -c fsync=off -c synchronous_commit=off -c full_page_writes=off \
                 -c max_connections=200"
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
        let log = without(&log, &password);
        panic!("PostgreSQL does not start:\n{log}");
    }

    fn url(&self, database: &str) -> String {
        format!(
            "postgres://gateway:{}@127.0.0.1:{}/{database}?sslmode=disable",
            self.password, self.port
        )
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new(self.bin.join("pg_ctl"))
            .args(["stop", "--mode=immediate", "--silent", "--pgdata"])
            .arg(self.dir.join("data"))
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Runs a command. The error says what went wrong, but never shows the password.
fn run(command: &mut Command, password: &str) -> Result<(), String> {
    let output = command.output().expect("command");
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(without(&format!("{command:?} failed: {error}"), password))
}

fn without(text: &str, password: &str) -> String {
    text.replace(password, "[REDACTED]")
}

#[test]
fn a_failure_of_the_test_server_does_not_show_its_password() {
    let password = uuid();
    let shell = |script: &str| {
        let mut command = Command::new("sh");
        command.args(["-c", script, "sh", &password]);
        run(&mut command, &password)
    };
    assert_eq!(shell("exit 0"), Ok(()));
    let problem = shell("echo \"the password $1 is wrong\" >&2; exit 1").expect_err("it fails");
    assert!(!problem.contains(&password));
    assert!(problem.contains("the password [REDACTED] is wrong"));
}

fn uuid() -> String {
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).expect("random");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The folder with `initdb`: from `GATEWAY_TEST_PG_BIN`, from the packages of Debian and Ubuntu, or
/// from `PATH`.
fn find_binaries() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("GATEWAY_TEST_PG_BIN") {
        return Some(dir.into());
    }
    let packages = std::fs::read_dir("/usr/lib/postgresql")
        .into_iter()
        .flatten();
    let packages = packages.flatten().map(|version| version.path().join("bin"));
    let path = std::env::var_os("PATH").unwrap_or_default();
    packages
        .chain(std::env::split_paths(&path))
        .find(|dir| dir.join("initdb").is_file() && dir.join("pg_ctl").is_file())
}

/// An empty database of its own for one test.
pub struct Database {
    pub url: String,
    pub pool: ConnectionPool,
    server: Arc<Server>,
}

impl Database {
    /// `None` when PostgreSQL is not installed.
    pub async fn empty() -> Option<Self> {
        let server = Server::shared()?;
        let name = format!("test{}", DATABASES.fetch_add(1, Ordering::Relaxed));
        let admin = connect(&server.url("postgres"));
        let client = admin.get().await.expect("connection");
        client
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .expect("database");
        let url = server.url(&name);
        Some(Self {
            pool: connect(&url),
            url,
            server,
        })
    }

    pub async fn with_tables() -> Option<Self> {
        let db = Self::empty().await?;
        db.create_first_tables().await;
        db.store().run_migrations().await.expect("migration 0002");
        Some(db)
    }

    /// The tables that this crate builds on.
    pub async fn create_first_tables(&self) {
        PostgresStore::from_url_with_options(&self.url, PostgresOptions::default())
            .expect("store")
            .run_migrations()
            .await
            .expect("migration 0001");
    }

    pub fn store(&self) -> PostgresPoolStore {
        patient(self.pool.clone())
    }

    /// The store of a replica that has only `connections` to the database.
    pub fn small_store(&self, connections: usize) -> PostgresPoolStore {
        PostgresPoolStore::from_pool(connect_with(&self.url, connections))
    }

    /// Runs SQL that no store would run.
    pub async fn sql(&self, sql: &str) {
        let client = self.pool.get().await.expect("connection");
        client.batch_execute(sql).await.expect("SQL");
    }

    /// The first column of the first row.
    pub async fn value<T: for<'a> tokio_postgres::types::FromSql<'a>>(&self, sql: &str) -> T {
        let client = self.pool.get().await.expect("connection");
        client.query_one(sql, &[]).await.expect("SQL").get(0)
    }

    /// The store of a replica that loses its network when `lost` becomes true. Its connections stay
    /// open, but nothing passes any more.
    pub async fn store_until(&self, lost: watch::Receiver<bool>) -> PostgresPoolStore {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("port");
        let port = listener.local_addr().expect("address").port();
        let server = self.server.port;
        tokio::spawn(async move {
            while let Ok((mut near, _)) = listener.accept().await {
                let mut lost = lost.clone();
                let lost = async move {
                    let _ = lost.wait_for(|lost| *lost).await;
                };
                tokio::spawn(async move {
                    let far = TcpStream::connect(("127.0.0.1", server)).await;
                    let mut far = far.expect("server");
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                        () = lost => std::future::pending().await,
                    }
                });
            }
        });
        let url = self
            .url
            .replace(&format!(":{server}/"), &format!(":{port}/"));
        patient(connect(&url))
    }
}

/// A store that has time for sessions. A slow test machine must not change a result.
fn patient(pool: ConnectionPool) -> PostgresPoolStore {
    PostgresPoolStore::from_pool(pool).with_limits(PostgresLimits {
        affinity: Duration::from_secs(20),
        ..PostgresLimits::default()
    })
}

pub fn connect(url: &str) -> ConnectionPool {
    connect_with(url, 16)
}

fn connect_with(url: &str, connections: usize) -> ConnectionPool {
    let manager = Manager::new(url.parse().expect("URL"), NoTls);
    let limit = Some(Duration::from_secs(20));
    ConnectionPool::builder(manager)
        .max_size(connections)
        .runtime(Runtime::Tokio1)
        .wait_timeout(limit)
        .create_timeout(limit)
        .build()
        .expect("connection pool")
}

/// A name that no other test uses, to find its log lines.
pub fn unique(name: &str) -> String {
    format!("{name}-{}", uuid())
}

/// Everything that any test has logged so far, also by the database driver.
pub fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
}

static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut logs = LOGS.lock().unwrap_or_else(|e| e.into_inner());
        logs.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn capture_logs() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(|| LogWriter)
            .init();
    });
}
