//! One contract for both stores, in real time, because Postgres uses its own clock.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use deadpool_postgres::{Client, Config, Runtime};
use gateway_core::RequestAttribution;
use gateway_runner::{
    AccountSignal, ClassBError, ClassBStore, CooldownPolicy, Custody, CustodyConfig, EndedBy,
    Engine, InMemoryClassBStore, NewSession, PostgresClassBStore, Revoker, RouteClass, SessionEnd,
    SessionUsage,
};
use tokio::time::{sleep, timeout};
use tokio_postgres::NoTls;

use crate::support::{keyring, login, login_of, RUNNER};

const ENGINE: Engine = Engine::Claude;
const OLD: &str = "vendor-access-token-0001";
const NEW: &str = "vendor-access-token-0002";
const SHORT: Duration = Duration::from_millis(500);
const PATIENCE: Duration = Duration::from_secs(20);

#[tokio::test]
async fn the_in_memory_store_keeps_the_contract() {
    check_contract(Arc::new(InMemoryClassBStore::new())).await;
}

/// Uses the database in `GATEWAY_TEST_DATABASE_URL`. In CI, where nobody may skip this test, it
/// starts the installed PostgreSQL instead.
#[tokio::test]
async fn the_postgres_store_keeps_the_contract() {
    let given = std::env::var("GATEWAY_TEST_DATABASE_URL").ok();
    let server = match given {
        None if std::env::var_os("CI").is_some() => Some(Server::start()),
        _ => None,
    };
    let Some(url) = given.or_else(|| server.as_ref().map(Server::url)) else {
        eprintln!("skipped: GATEWAY_TEST_DATABASE_URL is not set");
        return;
    };
    let config = Config {
        url: Some(url),
        ..Config::default()
    };
    let pool = config
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("a valid database URL");
    let store = PostgresClassBStore::from_pool(pool.clone());
    // Replicas that start together, and then a restart.
    let migrated = tokio::join!(
        store.run_migrations(),
        store.run_migrations(),
        store.run_migrations(),
    );
    for result in [migrated.0, migrated.1, migrated.2] {
        result.expect("a parallel migration");
    }
    store.run_migrations().await.expect("idempotent migration");

    let run = check_contract(Arc::new(store.clone())).await;
    let client = pool.get().await.expect("a connection");
    a_lease_that_nobody_received_ends(&client, store, format!("lost-{run}")).await;
    let query = "SELECT state, error_code, input_tokens FROM runner_sessions WHERE session_id = $1";
    let row = client.query_one(query, &[&format!("run-{run}")]).await;
    let row = row.expect("the recorded session");
    let recorded: (String, Option<String>, i64) = (row.get(0), row.get(1), row.get(2));
    let expected = ("cancelled".to_string(), Some("runaway".to_string()), 3);
    assert_eq!(recorded, expected);
}

/// The commit takes longer than the caller waits, so the lease exists before anybody knows it.
async fn a_lease_that_nobody_received_ends(
    client: &Client,
    store: PostgresClassBStore,
    account: String,
) {
    let slow_commit = "\
        DROP FUNCTION IF EXISTS gateway_test_wait() CASCADE; \
        CREATE FUNCTION gateway_test_wait() RETURNS trigger LANGUAGE plpgsql AS \
            'BEGIN PERFORM pg_sleep(1); RETURN NULL; END'; \
        CREATE CONSTRAINT TRIGGER gateway_test_wait AFTER INSERT ON class_b_leases \
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
            WHEN (NEW.holder = 'impatient') EXECUTE FUNCTION gateway_test_wait();";
    client.batch_execute(slow_commit).await.expect("a trigger");
    let custody = |store_timeout| {
        let config = CustodyConfig {
            store_timeout,
            ..CustodyConfig::default()
        };
        Custody::new(Arc::new(store.clone()), keyring(&["k1"]), config).expect("valid")
    };
    let vault = custody(PATIENCE);
    enrol(&vault, &account, OLD).await;

    let refused = custody(Duration::from_millis(200))
        .issue_lease(ENGINE, Some(&account), "impatient", None)
        .await;
    assert!(matches!(refused, Err(ClassBError::Store(_))));
    let freed = async {
        while issue(&vault, &account, None).await.is_err() {
            sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(PATIENCE, freed).await.expect("the lease ends");
    let query = "SELECT state, ended_by FROM class_b_leases \
                 WHERE account_id = $1 AND holder = 'impatient'";
    let row = client.query_one(query, &[&account]).await;
    let row = row.expect("the commit went through");
    let ended: (String, Option<String>) = (row.get(0), row.get(1));
    assert_eq!(ended, ("revoked".to_string(), Some("holder".to_string())));
    let clean_up = "DROP FUNCTION gateway_test_wait() CASCADE";
    client.batch_execute(clean_up).await.expect("dropped");
}

/// A PostgreSQL server for this test. Only the user of the test can open its socket.
struct Server {
    bin: PathBuf,
    dir: PathBuf,
}

impl Server {
    fn start() -> Self {
        let bin = installed_postgres().expect("PostgreSQL is installed");
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pg-{}", std::process::id()));
        let mut private = DirBuilder::new();
        private.recursive(true).mode(0o700);
        private.create(&dir).expect("created");
        // From here on, a failure removes the directory.
        let server = Self { bin, dir };
        let created = server
            .command("initdb")
            .args(["--username=gateway", "--auth=trust", "--no-sync"])
            .args(["--encoding=UTF8", "--locale=C"])
            .status();
        assert!(created.expect("initdb runs").success());
        let sockets = server.dir.display();
        let options =
            format!("-c listen_addresses='' -c unix_socket_directories='{sockets}' -c fsync=off");
        let started = server
            .command("pg_ctl")
            .args(["start", "--wait", "--options", &options])
            .arg("--log")
            .arg(server.dir.join("log"))
            .status();
        let log = fs::read_to_string(server.dir.join("log")).unwrap_or_default();
        assert!(started.expect("pg_ctl runs").success(), "{log}");
        server
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(self.bin.join(program));
        command.arg("--pgdata").arg(self.dir.join("data"));
        command
    }

    fn url(&self) -> String {
        format!("host='{}' user=gateway dbname=postgres", self.dir.display())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let stop = ["stop", "--mode=immediate"];
        let _ = self.command("pg_ctl").args(stop).status();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Finds the programs in the packages of Debian and Ubuntu, or in `PATH`.
fn installed_postgres() -> Option<PathBuf> {
    let versions = fs::read_dir("/usr/lib/postgresql").into_iter().flatten();
    let packages = versions.flatten().map(|version| version.path().join("bin"));
    let path = std::env::var_os("PATH").unwrap_or_default();
    packages
        .chain(std::env::split_paths(&path))
        .find(|dir| dir.join("initdb").is_file() && dir.join("pg_ctl").is_file())
}

/// Returns the part of the names that belongs to this run.
async fn check_contract(store: Arc<dyn ClassBStore>) -> u128 {
    let started = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    // New names on each run, so a test database can be used again.
    let run = started.expect("a clock after 1970").as_nanos();
    let custody = |keys: &[&str]| {
        Custody::new(store.clone(), keyring(keys), CustodyConfig::default()).expect("valid")
    };
    let vault = custody(&["k1"]);
    tokio::join!(
        only_one_holder_wins(&vault, format!("race-{run}")),
        a_login_moves_with_its_lease(&vault, format!("move-{run}")),
        nobody_swaps_the_login_of_an_account(&vault, format!("swap-{run}")),
        a_lease_has_a_longest_lifetime(&store, format!("life-{run}")),
        an_expired_lease_gives_way(&vault, format!("late-{run}")),
        an_operator_revoke_reserves_the_login(&vault, format!("stop-{run}")),
        a_cooldown_ends(&vault, format!("rest-{run}")),
        a_session_is_recorded(&vault, format!("run-{run}")),
    );
    // Alone, because it moves every row to a key that the cases above do not hold.
    a_key_rotation_skips_changed_rows(&vault, custody(&["k2", "k1"]), format!("keys-{run}")).await;
    run
}

async fn enrol(vault: &Custody, account: &str, token: &str) {
    let stored = vault.enrol(account, &login(ENGINE, token), false).await;
    stored.expect("the login is stored");
}

/// Leases `account` and returns the lease id with the login that came with it.
async fn issue(
    vault: &Custody,
    account: &str,
    ttl: Option<Duration>,
) -> Result<(String, Vec<u8>), ClassBError> {
    let issued = vault
        .issue_lease(ENGINE, Some(account), RUNNER, ttl)
        .await?;
    Ok((issued.lease.lease_id, issued.login.expose().to_vec()))
}

fn holder() -> Revoker {
    Revoker::Holder(RUNNER.to_string())
}

fn token(token: &str) -> Vec<u8> {
    login(ENGINE, token).expose().to_vec()
}

async fn only_one_holder_wins(vault: &Custody, account: String) {
    enrol(vault, &account, OLD).await;
    let attempts: Vec<_> = (0..8)
        .map(|_| {
            let (vault, account) = (vault.clone(), account.clone());
            tokio::spawn(async move { issue(&vault, &account, None).await })
        })
        .collect();
    let mut winners = 0;
    for attempt in attempts {
        match attempt.await.expect("no panic") {
            Ok(_) => winners += 1,
            Err(err) => assert!(matches!(err, ClassBError::NoLoginAvailable), "{err}"),
        }
    }
    assert_eq!(winners, 1);
}

async fn a_login_moves_with_its_lease(vault: &Custody, account: String) {
    enrol(vault, &account, OLD).await;
    let (id, first) = issue(vault, &account, None).await.expect("free");
    assert_eq!(first, token(OLD));
    let found = vault.store().find_lease(ENGINE, &id).await;
    let lease = found.expect("the store works").expect("a lease");
    assert!(lease.is_live(lease.issued_at));

    let longer = Some(Duration::from_secs(1800));
    let renewed = vault.renew_lease(ENGINE, &id, RUNNER, longer, None).await;
    assert!(renewed.expect("live").expires_at > lease.expires_at);
    let stranger = vault.renew_lease(ENGINE, &id, "other", None, None).await;
    assert!(matches!(stranger, Err(ClassBError::LeaseNotFound)));

    let refreshed = login(ENGINE, NEW);
    let ended = vault
        .revoke_lease(ENGINE, &id, &holder(), Some(&refreshed))
        .await
        .expect("the holder ends its lease");
    assert!(ended.login_stored);
    let again = vault
        .revoke_lease(ENGINE, &id, &holder(), Some(&refreshed))
        .await;
    assert!(!again.expect("a repeat is not an error").login_stored);
    let (_, second) = issue(vault, &account, None).await.expect("free again");
    assert_eq!(second, token(NEW));
}

/// `work@example.com` keeps its own login, whatever comes back from an app or from a CLI.
async fn nobody_swaps_the_login_of_an_account(vault: &Custody, run: String) {
    let account = format!("work@example.com/{run}");
    let owned = login_of(ENGINE, OLD, "work");
    let stored = vault.enrol(&account, &owned, false).await;
    stored.expect("the login is stored");
    for (name, returned) in [
        ("app", login_of(ENGINE, NEW, "thief")),
        ("app", login_of(ENGINE, NEW, "work")),
        ("app", login(ENGINE, NEW)),
        (RUNNER, login_of(ENGINE, NEW, "thief")),
        (RUNNER, login(ENGINE, NEW)),
    ] {
        let refused = |result: Result<(), ClassBError>| match result {
            Err(ClassBError::LoginNotAccepted) => name == "app",
            Err(ClassBError::AnotherAccount) => name == RUNNER,
            _ => false,
        };
        let issued = vault.issue_lease(ENGINE, Some(&account), name, None).await;
        let issued = issued.expect("free");
        assert_eq!(issued.login.expose(), owned.expose(), "{name}");
        let id = &issued.lease.lease_id;
        let renewed = vault.renew_lease(ENGINE, id, name, None, Some(&returned));
        assert!(refused(renewed.await.map(drop)), "{name}");
        let by = Revoker::Holder(name.to_string());
        let revoked = vault.revoke_lease(ENGINE, id, &by, Some(&returned)).await;
        assert!(refused(revoked.map(drop)), "{name}");
        let ended = vault.revoke_lease(ENGINE, id, &by, None).await;
        ended.expect("the lease is still open");
    }

    let (id, _) = issue(vault, &account, None).await.expect("free");
    let refreshed = login_of(ENGINE, NEW, "work");
    let ended = vault
        .revoke_lease(ENGINE, &id, &holder(), Some(&refreshed))
        .await;
    assert!(ended.expect("the same account").login_stored);
    let (_, stored) = issue(vault, &account, None).await.expect("free");
    assert_eq!(stored, refreshed.expose());
}

async fn a_lease_has_a_longest_lifetime(store: &Arc<dyn ClassBStore>, account: String) {
    let lifetime = Duration::from_secs(1000);
    let config = CustodyConfig {
        default_ttl: SHORT,
        max_ttl: lifetime,
        max_lease_lifetime: Some(lifetime),
        ..CustodyConfig::default()
    };
    let vault = Custody::new(store.clone(), keyring(&["k1"]), config).expect("valid");
    enrol(&vault, &account, OLD).await;
    let ttl = Some(Duration::from_secs(60));
    let issued = vault.issue_lease(ENGINE, Some(&account), "app", ttl).await;
    let lease = issued.expect("free").lease;
    sleep(Duration::from_millis(20)).await;
    let renewed = vault.renew_lease(ENGINE, &lease.lease_id, "app", Some(lifetime), None);
    let renewed = renewed.await.expect("live");
    assert_eq!(renewed.expires_at, lease.issued_at + lifetime);
}

async fn an_expired_lease_gives_way(vault: &Custody, account: String) {
    enrol(vault, &account, OLD).await;
    let (first, _) = issue(vault, &account, Some(SHORT)).await.expect("free");
    sleep(SHORT).await;
    let renewed = vault.renew_lease(ENGINE, &first, RUNNER, None, None).await;
    assert!(matches!(renewed, Err(ClassBError::LeaseExpired)));

    let (_, second) = issue(vault, &account, None).await.expect("free again");
    assert_eq!(second, token(OLD));
    let late = login(ENGINE, NEW);
    let ended = vault
        .revoke_lease(ENGINE, &first, &holder(), Some(&late))
        .await;
    let ended = ended.expect("a late return is not an error");
    assert!(!ended.login_stored);
    assert_eq!(ended.lease.ended_by, Some(EndedBy::Expiry));
}

async fn an_operator_revoke_reserves_the_login(vault: &Custody, account: String) {
    enrol(vault, &account, OLD).await;
    let (id, _) = issue(vault, &account, None).await.expect("free");
    let ended = vault
        .revoke_lease(ENGINE, &id, &Revoker::Operator, None)
        .await;
    let ended = ended.expect("the lease exists").lease;
    assert_eq!(ended.ended_by, Some(EndedBy::Operator));
    let blocked = issue(vault, &account, None).await;
    assert!(matches!(blocked, Err(ClassBError::NoLoginAvailable)));

    let fresh = login(ENGINE, NEW);
    let refused = vault.enrol(&account, &fresh, false).await;
    assert!(matches!(refused, Err(ClassBError::LoginInUse)));
    let agreed = vault.enrol(&account, &fresh, true).await;
    agreed.expect("the owner agreed");
    let (_, login) = issue(vault, &account, None).await.expect("free again");
    assert_eq!(login, token(NEW));
}

async fn a_cooldown_ends(vault: &Custody, account: String) {
    enrol(vault, &account, OLD).await;
    let policy = CooldownPolicy {
        min_retry_after: Duration::ZERO,
        ..CooldownPolicy::default()
    };
    for retry_after in [Duration::from_secs(2), Duration::ZERO] {
        let signal = AccountSignal::from_status(429, Some(retry_after));
        let verdict = policy.judge(RouteClass::Model, ENGINE, &account, signal);
        let order = verdict.cooldown.expect("a cooldown");
        let stored = vault.store().cool_down(&order).await;
        stored.expect("the store works");
    }
    let resting = issue(vault, &account, None).await;
    assert!(matches!(resting, Err(ClassBError::NoLoginAvailable)));
    let rested = async {
        while issue(vault, &account, None).await.is_err() {
            sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(PATIENCE, rested).await.expect("the cooldown ends");
}

async fn a_key_rotation_skips_changed_rows(vault: &Custody, rotating: Custody, account: String) {
    enrol(vault, &account, OLD).await;
    let rows = vault.store().logins_on_other_keys("k2").await;
    let rows = rows.expect("the store works");
    let stale = rows
        .into_iter()
        .find(|row| row.account_id == account)
        .expect("the row still uses the old key");
    assert!(rotating.rewrap().await.expect("both keys are loaded") >= 1);
    // The row changed since it was read, so a second replica cannot overwrite it.
    let replaced = vault.store().replace_key_wrap(&stale, &stale.sealed).await;
    assert!(!replaced.expect("the store works"));
    let (_, login) = issue(&rotating, &account, None).await.expect("free");
    assert_eq!(login, token(OLD));
}

async fn a_session_is_recorded(vault: &Custody, account: String) {
    enrol(vault, &account, OLD).await;
    let (lease_id, _) = issue(vault, &account, None).await.expect("free");
    let session = NewSession {
        session_id: account.clone(),
        lease_id,
        engine: ENGINE,
        account_id: account.clone(),
        model: "model".to_string(),
        attribution: RequestAttribution {
            app_name: "app".to_string(),
            project: Some("project".to_string()),
            issue: None,
            agent: None,
            session: None,
        },
    };
    let store = vault.store();
    let started = store.start_session(&session).await;
    started.expect("the store works");
    let usage = SessionUsage {
        input_tokens: 3,
        ..SessionUsage::default()
    };
    for end in [SessionEnd::Runaway, SessionEnd::Completed] {
        let finished = store.finish_session(&account, end, usage).await;
        finished.expect("a repeat is not an error");
    }
}
