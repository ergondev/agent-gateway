//! The scheduler of several replicas on one store.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, ProviderKind, Track};
use gateway_pools::{
    Account, AffinityStore, Binding, Failure, FailureKind, InMemoryPoolStore, Pool, PoolScheduler,
    QuotaLimit, QuotaReading, SchedulerConfig, SealedCredentials, SelectError, SelectRequest,
    Selection, SessionKey, SkipReason, Strategy, WindowKind,
};
use gateway_store::StoreError;

use crate::common::{at, capture_logs, logs, oauth_pool, owner, together, Database, Store};

on_every_store!(
    a_session_stays_on_its_account,
    a_session_moves_when_its_account_rests,
    a_session_moves_at_the_reserve,
    a_session_moves_when_its_account_failed_for_the_request,
    replicas_agree_on_a_new_session,
    a_quiet_session_is_forgotten,
    round_robin_takes_turns,
    a_pool_without_open_accounts_says_when,
    a_server_error_does_not_end_the_limit_of_the_provider,
    tokens_count_for_the_limit_of_the_operator,
    a_login_that_has_ended_is_skipped,
    a_late_report_leaves_a_new_account_open,
    a_corrected_report_counts_once,
    a_name_that_no_limit_can_count_gets_no_account,
);

type TestStore = Arc<dyn Store>;

fn scheduler(store: &TestStore) -> PoolScheduler {
    capture_logs();
    let config = SchedulerConfig {
        // A slow test machine must not change the result.
        affinity_timeout: Duration::from_secs(20),
        store_timeout: Duration::from_secs(20),
        ..SchedulerConfig::default()
    };
    PoolScheduler::new(store.clone(), store.clone(), config)
}

/// Pool `p` with accounts that need no login.
async fn local_pool(store: &TestStore, strategy: Strategy, ids: &[&str]) {
    let pool = Pool::new("p", ProviderKind::LocalLlm, strategy);
    store.put_pool(&pool, at(0)).await.expect("pool");
    for id in ids {
        let account = Account::new(*id, "p", ProviderKind::LocalLlm, CredentialKind::Local);
        store.put_account(&account, at(0)).await.expect("account");
    }
}

fn request(session: Option<&str>) -> SelectRequest {
    SelectRequest {
        session: session.map(str::to_string),
        ..SelectRequest::new("p", "app", Track::DirectHttp, "request")
    }
}

async fn choose(scheduler: &PoolScheduler, session: &str, now: i64) -> Selection {
    let chosen = scheduler.select(&request(Some(session)), at(now)).await;
    chosen.expect("an account")
}

async fn limited(store: &TestStore, id: &str, sent: i64, retry: i64) -> Failure {
    Failure {
        account: owner(&**store, id).await,
        model: None,
        kind: FailureKind::RateLimited,
        retry_at: Some(at(retry)),
        sent_at: at(sent),
    }
}

fn weekly(used_pct: f64) -> QuotaReading {
    QuotaReading {
        kind: WindowKind::Weekly,
        model: None,
        used_pct,
        resets_at: Some(at(86_400)),
    }
}

async fn a_session_stays_on_its_account(store: TestStore) {
    local_pool(&store, Strategy::LeastUsed, &["a", "b", "c"]).await;
    let first = choose(&scheduler(&store), "session-SECRET", 0).await;
    assert!(!first.sticky);
    let id = &first.account.id;

    // Now every other account has more quota left. That is no reason to move.
    let report = scheduler(&store);
    let reported = report
        .report_usage(&owner(&*store, id).await, None, 0, &[weekly(80.0)], at(1))
        .await;
    reported.expect("usage");
    for _ in 0..3 {
        let again = choose(&scheduler(&store), "session-SECRET", 2).await;
        assert_eq!((&again.account.id, again.sticky), (id, true));
    }
    let new = choose(&scheduler(&store), "other", 2).await;
    assert_ne!(&new.account.id, id);
    assert!(!logs().contains("SECRET"));
}

async fn a_session_moves_when_its_account_rests(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a", "b", "c"]).await;
    let scheduler = scheduler(&store);
    let first = choose(&scheduler, "s", 0).await.account.id;
    let rest = scheduler
        .report_failure(&limited(&store, &first, 0, 30).await, at(1))
        .await;
    assert_eq!(rest.expect("failure").expect("a rest").until, at(30));

    let second = choose(&scheduler, "s", 2).await;
    assert_ne!(second.account.id, first);
    assert!(!second.sticky);
    // The first account is back, but the session stays where it is now.
    let third = choose(&scheduler, "s", 31).await;
    assert_eq!((third.account.id, third.sticky), (second.account.id, true));
}

async fn a_session_moves_at_the_reserve(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a", "b"]).await;
    let mut pool = Pool::new("p", ProviderKind::LocalLlm, Strategy::Priority);
    pool.reserve_threshold_pct = Some(90);
    store.put_pool(&pool, at(0)).await.expect("pool");
    let scheduler = scheduler(&store);
    let first = choose(&scheduler, "s", 0).await.account.id;

    for (used_pct, stays) in [(89.9, true), (90.0, false)] {
        let readings = [weekly(used_pct)];
        let reported = scheduler
            .report_usage(&owner(&*store, &first).await, None, 0, &readings, at(1))
            .await;
        reported.expect("usage");
        let next = choose(&scheduler, "s", 2).await.account.id;
        assert_eq!(next == first, stays, "{used_pct} percent used");
    }
}

async fn a_session_moves_when_its_account_failed_for_the_request(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a", "b", "c"]).await;
    let scheduler = scheduler(&store);
    let mut retry = request(Some("s"));
    for _ in 0..3 {
        let chosen = scheduler.select(&retry, at(0)).await.expect("an account");
        assert!(retry.exclude.insert(chosen.account.id), "tried twice");
    }
    let Err(SelectError::NoAccount { skipped, .. }) = scheduler.select(&retry, at(0)).await else {
        panic!("every account was tried");
    };
    assert!(skipped.iter().all(|s| s.reason == SkipReason::Excluded));
    assert!(choose(&scheduler, "s", 1).await.sticky);
}

async fn replicas_agree_on_a_new_session(store: TestStore) {
    // Round robin gives every replica another account, so only the shared binding can decide.
    local_pool(&store, Strategy::RoundRobin, &["a", "b", "c", "d"]).await;
    let ids = together(24, |_| {
        let scheduler = scheduler(&store);
        async move { choose(&scheduler, "s", 0).await.account.id }
    })
    .await;
    assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
}

async fn a_quiet_session_is_forgotten(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a", "b"]).await;
    let scheduler = scheduler(&store);
    let key = SessionKey::new("p", "app", "s");
    let ends = |now: i64| {
        let (store, key) = (store.clone(), key.clone());
        async move {
            store
                .binding(&key, at(now))
                .await
                .expect("binding")
                .expect("bound")
        }
    };
    let ttl = 6 * 3600;
    choose(&scheduler, "s", 0).await;
    assert!(choose(&scheduler, "s", ttl / 4).await.sticky);
    assert_eq!(
        ends(ttl / 4).await.expires_at,
        at(ttl),
        "no write is needed yet"
    );
    assert!(choose(&scheduler, "s", ttl - 1).await.sticky);
    assert_eq!(ends(ttl - 1).await.expires_at, at(2 * ttl - 1));
    assert!(!choose(&scheduler, "s", 2 * ttl - 1).await.sticky);
}

async fn round_robin_takes_turns(store: TestStore) {
    local_pool(&store, Strategy::RoundRobin, &["a", "b", "c"]).await;
    let mut turns = String::new();
    for _ in 0..7 {
        let chosen = scheduler(&store).select(&request(None), at(0)).await;
        turns += &chosen.expect("an account").account.id;
    }
    assert_eq!(turns, "abcabca");
}

async fn a_pool_without_open_accounts_says_when(store: TestStore) {
    let scheduler = scheduler(&store);
    let unknown = scheduler.select(&request(None), at(0)).await;
    assert!(matches!(unknown, Err(SelectError::UnknownPool(p)) if p == "p"));

    local_pool(&store, Strategy::Priority, &["a", "b"]).await;
    for (id, retry) in [("a", 50), ("b", 30)] {
        let rest = scheduler
            .report_failure(&limited(&store, id, 0, retry).await, at(1))
            .await;
        rest.expect("failure");
    }
    let full = scheduler.select(&request(Some("s")), at(2)).await;
    let full = full.expect_err("every account rests");
    assert_eq!(full.retry_at(), Some(at(30)));
    let SelectError::NoAccount { pool, skipped } = full else {
        panic!("{full:?}");
    };
    assert_eq!((pool.as_str(), skipped.len()), ("p", 2));
    assert_eq!(choose(&scheduler, "s", 30).await.account.id, "b");

    // A request that worked ends the rest early.
    let done = scheduler
        .report_success(&owner(&*store, "a").await, None, at(31))
        .await;
    done.expect("success");
    let mut elsewhere = request(None);
    elsewhere.exclude.insert("b".to_string());
    let chosen = scheduler
        .select(&elsewhere, at(32))
        .await
        .expect("an account");
    assert_eq!(chosen.account.id, "a");
}

async fn a_server_error_does_not_end_the_limit_of_the_provider(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a"]).await;
    let scheduler = scheduler(&store);
    let limit = scheduler
        .report_failure(&limited(&store, "a", 0, 15).await, at(0))
        .await;
    limit.expect("failure");
    // This request was sent before the limit, and it fails for another reason.
    let error = Failure {
        kind: FailureKind::ServerError,
        retry_at: None,
        ..limited(&store, "a", 0, 0).await
    };
    let rest = scheduler.report_failure(&error, at(14)).await;
    let rest = rest.expect("failure").expect("a rest");
    assert_eq!(rest.reason, FailureKind::ServerError);
    let held = scheduler.select(&request(None), at(14)).await;
    let held = held.expect_err("the provider has asked for a rest");
    assert_eq!(held.retry_at(), Some(at(15)));
    // Only the rest after the server error is left. It never closes the pool.
    let chosen = scheduler.select(&request(None), at(15)).await;
    assert_eq!(chosen.expect("an account").account.id, "a");
}

async fn tokens_count_for_the_limit_of_the_operator(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a"]).await;
    let limit = QuotaLimit {
        kind: WindowKind::Daily,
        model: None,
        limit_tokens: Some(100),
    };
    store.set_limit("a", &limit).await.expect("limit");
    let scheduler = scheduler(&store);
    for (tokens, open) in [(99, true), (1, false)] {
        let used = scheduler
            .report_usage(&owner(&*store, "a").await, Some("m"), tokens, &[], at(1))
            .await;
        used.expect("usage");
        let chosen = scheduler.select(&request(None), at(2)).await;
        assert_eq!(chosen.is_ok(), open);
        if let Err(error) = chosen {
            // Midnight in Bangkok, nine hours after the start.
            assert_eq!(error.retry_at(), Some(at(9 * 3600)));
        }
    }
}

async fn a_login_that_has_ended_is_skipped(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    for (id, ends) in [("a", 100), ("b", 200)] {
        let sealed = SealedCredentials {
            kind: CredentialKind::OAuth,
            envelope: vec![1],
            expires_at: Some(at(ends)),
            refresh_fingerprint: None,
        };
        let owner = owner(&*store, id).await;
        let version = store.put_credentials(&owner, &sealed, at(0)).await;
        version.expect("login");
    }
    let scheduler = scheduler(&store);
    let mut request = request(Some("s"));
    request.track = Track::OAuthOfficialSdkCli;
    let mut seen = BTreeMap::new();
    for now in [0, 99, 100, 199] {
        let chosen = scheduler
            .select(&request, at(now))
            .await
            .expect("an account");
        seen.insert(now, chosen.account.id);
    }
    assert_eq!((seen[&100].as_str(), seen[&199].as_str()), ("b", "b"));
    let ended = scheduler.select(&request, at(200)).await;
    let ended = ended.expect_err("both logins have ended");
    assert_eq!(ended.retry_at(), None, "waiting does not help");

    request.track = Track::DirectHttp;
    let direct = scheduler.select(&request, at(0)).await;
    let Err(SelectError::NoAccount { skipped, .. }) = direct else {
        panic!("an OAuth login must not serve direct HTTP");
    };
    assert!(skipped.iter().all(|s| s.reason == SkipReason::WrongTrack));
}

async fn a_late_report_leaves_a_new_account_open(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a"]).await;
    let scheduler = scheduler(&store);
    let chosen = scheduler.select(&request(None), at(0)).await;
    let old = chosen.expect("an account").account;
    let old = old.reference().expect("a stored account has a uid");
    store.delete_account("a").await.expect("delete");
    local_pool(&store, Strategy::Priority, &["a"]).await;

    let limited = Failure {
        account: old.clone(),
        ..limited(&store, "a", 0, 900).await
    };
    let rest = scheduler.report_failure(&limited, at(1)).await;
    assert_eq!(rest.expect("failure"), None);
    let full = [weekly(100.0)];
    let used = scheduler.report_usage(&old, None, 5, &full, at(1)).await;
    used.expect("usage");
    let chosen = scheduler.select(&request(None), at(2)).await;
    assert_ne!(chosen.expect("an account").account.uid, Some(old.uid));
}

async fn a_corrected_report_counts_once(store: TestStore) {
    local_pool(&store, Strategy::Priority, &["a"]).await;
    let limit = QuotaLimit {
        kind: WindowKind::Daily,
        model: None,
        limit_tokens: Some(100),
    };
    store.set_limit("a", &limit).await.expect("limit");
    let a = owner(&*store, "a").await;
    let scheduler = scheduler(&store);
    for (used_pct, valid) in [(f64::NAN, false), (10.0, true)] {
        let readings = [weekly(used_pct)];
        let used = scheduler.report_usage(&a, None, 60, &readings, at(1)).await;
        assert_eq!(used.is_ok(), valid);
    }
    // 120 tokens would be over the limit.
    let chosen = scheduler.select(&request(None), at(2)).await;
    assert_eq!(chosen.expect("an account").account.id, "a");
}

/// Nothing could be recorded about such a request, so no limit and no cooldown would hold it.
async fn a_name_that_no_limit_can_count_gets_no_account(store: TestStore) {
    local_pool(&store, Strategy::RoundRobin, &["a"]).await;
    let scheduler = scheduler(&store);
    let long = "m".repeat(gateway_pools::MAX_MODEL_LEN + 1);
    for model in ["my model", "", "mod\u{e8}le", "a\nb", &long] {
        let mut request = request(Some("s"));
        request.model = Some(model.to_string());
        let refused = scheduler.select(&request, at(0)).await;
        assert!(
            matches!(
                refused,
                Err(SelectError::Store(StoreError::InvalidInput(_)))
            ),
            "{model:?}"
        );
    }
    let key = SessionKey::new("p", "app", "s");
    assert_eq!(store.binding(&key, at(0)).await.expect("binding"), None);

    // Whatever `select` accepts can be reported.
    let a = owner(&*store, "a").await;
    for model in ["claude-opus-5-6", "vendor/Model:v1@x"] {
        let mut request = request(None);
        request.model = Some(model.to_string());
        scheduler.select(&request, at(0)).await.expect("an account");
        let used = scheduler.report_usage(&a, Some(model), 1, &[], at(1)).await;
        used.expect("usage");
        let failure = Failure {
            model: Some(model.to_string()),
            ..limited(&store, "a", 0, 9).await
        };
        let rest = scheduler.report_failure(&failure, at(1)).await;
        assert!(rest.expect("failure").is_some());
    }
}

/// While a database fails over, a connection can stay open and never answer.
#[tokio::test]
async fn a_database_that_hangs_ends_with_an_error() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let (lose, lost) = tokio::sync::watch::channel(false);
    let replica: TestStore = Arc::new(db.store_until(lost).await);
    local_pool(&replica, Strategy::Priority, &["a"]).await;
    choose(&scheduler(&replica), "s", 0).await;
    let a = owner(&*replica, "a").await;
    let failure = limited(&replica, "a", 1, 9).await;
    lose.send_replace(true);

    let config = SchedulerConfig {
        store_timeout: Duration::from_millis(200),
        ..SchedulerConfig::default()
    };
    let scheduler = PoolScheduler::new(replica.clone(), replica, config);
    let calls = async {
        let chosen = match scheduler.select(&request(Some("s")), at(1)).await {
            Err(SelectError::Store(error)) => Err(error),
            other => panic!("expected an error of the store, got {other:?}"),
        };
        [
            chosen,
            scheduler.report_failure(&failure, at(2)).await.map(|_| ()),
            scheduler.report_success(&a, None, at(2)).await,
            scheduler.report_usage(&a, None, 5, &[], at(2)).await,
            scheduler
                .report_usage(&a, None, 0, &[weekly(1.0)], at(2))
                .await,
        ]
    };
    let results = tokio::time::timeout(Duration::from_secs(20), calls).await;
    for result in results.expect("a call hangs") {
        let unavailable = matches!(result, Err(StoreError::Unavailable(_)));
        assert!(unavailable, "{result:?}");
    }
}

/// Another transaction has locked the row of a session, and this replica has few connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_session_does_not_stop_the_other_requests() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let patient: TestStore = Arc::new(db.store());
    local_pool(&patient, Strategy::Priority, &["a"]).await;
    choose(&scheduler(&patient), "s", 0).await;
    let mut other = db.pool.get().await.expect("connection");
    let tx = other.transaction().await.expect("transaction");
    let locked = tx.query("SELECT 1 FROM session_affinity FOR UPDATE", &[]);
    assert_eq!(locked.await.expect("lock").len(), 1);

    // Each of these requests wants to renew the binding, and gives up after 50 milliseconds.
    let store: TestStore = Arc::new(db.small_store(2));
    let scheduler = PoolScheduler::new(store.clone(), store, SchedulerConfig::default());
    let requests = async {
        for _ in 0..3 {
            let chosen = together(20, |i| {
                let scheduler = scheduler.clone();
                let session = (i % 2 == 0).then_some("s");
                async move { scheduler.select(&request(session), at(3 * 3600)).await }
            })
            .await;
            for chosen in chosen {
                assert_eq!(chosen.expect("an account").account.id, "a");
            }
        }
    };
    // Less than the time after which the pool store gives up.
    let requests = tokio::time::timeout(Duration::from_secs(8), requests).await;
    requests.expect("the other requests wait for the locked session");

    // The server ends the statements of the callers that left, although the row is still locked.
    let waiting = "SELECT count(*) FROM pg_stat_activity \
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
    let ended = async {
        while db.value::<i64>(waiting).await > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(8), ended).await;
    ended.expect("a statement goes on without its caller");
    tx.rollback().await.expect("rollback");
}

/// A newer version of the gateway runs beside this one, and has stored something new.
#[tokio::test]
async fn an_account_of_a_newer_version_does_not_close_the_pool() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    local_pool(&store, Strategy::Priority, &["a", "b"]).await;
    db.sql("UPDATE accounts SET provider = 'future' WHERE id = 'a'")
        .await;
    let scheduler = scheduler(&store);
    assert_eq!(choose(&scheduler, "s", 0).await.account.id, "b");
    let mut other = request(None);
    other.exclude.insert("b".to_string());
    let Err(SelectError::NoAccount { skipped, .. }) = scheduler.select(&other, at(0)).await else {
        panic!("no account is left");
    };
    let reasons: Vec<_> = skipped
        .iter()
        .map(|s| (s.account_id.as_str(), s.reason))
        .collect();
    assert_eq!(
        reasons,
        [("a", SkipReason::Unreadable), ("b", SkipReason::Excluded)]
    );
}

/// An affinity store with a problem.
struct Broken {
    hangs: bool,
    binds: AtomicU32,
}

#[async_trait]
impl AffinityStore for Broken {
    async fn binding(
        &self,
        _key: &SessionKey,
        _now: DateTime<Utc>,
    ) -> Result<Option<Binding>, StoreError> {
        if self.hangs {
            std::future::pending::<()>().await;
        }
        Err(StoreError::Unavailable("down".to_string()))
    }

    async fn bind(
        &self,
        _key: &SessionKey,
        _from: Option<&str>,
        to: &Binding,
        _now: DateTime<Utc>,
    ) -> Result<Binding, StoreError> {
        self.binds.fetch_add(1, Ordering::Relaxed);
        Ok(to.clone())
    }

    async fn purge(&self, _now: DateTime<Utc>) -> Result<u64, StoreError> {
        Ok(0)
    }
}

#[tokio::test]
async fn sessions_stay_without_the_affinity_store() {
    let ids = ["a", "b", "c", "d"];
    for hangs in [false, true] {
        for strategy in [
            Strategy::Priority,
            Strategy::LeastUsed,
            Strategy::RoundRobin,
        ] {
            let store: TestStore = Arc::new(InMemoryPoolStore::new());
            local_pool(&store, strategy, &ids).await;
            let broken = Arc::new(Broken {
                hangs,
                binds: AtomicU32::new(0),
            });
            let config = SchedulerConfig {
                affinity_timeout: Duration::from_millis(5),
                ..SchedulerConfig::default()
            };
            let scheduler = PoolScheduler::new(store.clone(), broken.clone(), config);
            for session in ["s1", "s2", "s3", "s4", "s5"] {
                let first = choose(&scheduler, session, 0).await.account.id;
                // Now this account is no longer the one with the most quota left.
                let readings = [weekly(1.0)];
                let used = scheduler
                    .report_usage(&owner(&*store, &first).await, None, 0, &readings, at(0))
                    .await;
                used.expect("usage");
                let again = choose(&scheduler, session, 1).await.account.id;
                assert_eq!(first, again, "{strategy:?}");
            }
            let binds = broken.binds.load(Ordering::Relaxed);
            assert_eq!(binds, 0, "a guess must not replace the real binding");
        }
    }
}
