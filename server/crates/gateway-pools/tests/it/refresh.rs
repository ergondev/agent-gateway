//! The refresh managers of several replicas on one store.
//!
//! The provider lets every refresh token be used once, as many real ones do.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, ProviderKind};
use gateway_pools::{
    Access, Account, BeginRefresh, BlockReason, CredentialStore, Credentials, EnvelopeError,
    EnvelopeKeys, FinishRefresh, OAuthRefreshManager, OAuthTokens, Pool, RefreshConfig,
    RefreshError, RefreshFailure, RefreshResult, RefreshStart, RefreshTicket, SealedCredentials,
    Secret, StoredCredentials, Strategy, TokenFate, TokenRefresher,
};
use gateway_store::StoreError;
use tokio::sync::Notify;

use crate::common::{at, capture_logs, logs, oauth_pool, together, unique, Store};

on_every_store!(
    replicas_refresh_once,
    a_refresh_starts_before_the_token_ends,
    a_token_that_is_about_to_end_is_replaced_first,
    a_short_life_does_not_cause_a_refresh_for_every_request,
    a_caller_that_leaves_does_not_stop_the_refresh,
    a_shutdown_does_not_wait_for_another_replica,
    a_rejected_login_ends,
    a_lost_answer_ends_the_login,
    a_replica_that_dies_does_not_cause_a_second_use,
    a_failure_that_did_not_use_the_token_waits,
    a_refused_token_is_replaced_once,
    a_result_is_stored_through_failures,
    a_lock_with_a_lost_answer_is_given_back,
    a_lock_without_an_answer_is_given_back,
    a_read_that_hangs_ends_with_an_error,
    due_logins_are_refreshed_without_requests,
    a_login_that_cannot_be_opened_does_not_stop_the_others,
    keys_are_never_refreshed,
);

type TestStore = Arc<dyn Store>;

enum Step {
    Fail(TokenFate),
    Hold(Arc<Gate>),
}

/// Holds one request at the provider until the test lets it go.
#[derive(Default)]
struct Gate {
    arrived: Notify,
    open: Notify,
}

#[derive(Default)]
struct Provider {
    reusable: bool,
    state: Mutex<ProviderState>,
}

#[derive(Default)]
struct ProviderState {
    calls: usize,
    /// Used refresh tokens.
    used: Vec<String>,
    sent_twice: bool,
    next: VecDeque<Step>,
}

/// Login number `n` of account `a`.
fn login(n: usize) -> OAuthTokens {
    login_of("a", n)
}

/// Login number `n` of an account. Its access token ends `n` hours after the start.
fn login_of(id: &str, n: usize) -> OAuthTokens {
    OAuthTokens {
        access_token: Secret::new(format!("access-SECRET-{id}-{n}")),
        refresh_token: Some(Secret::new(format!("refresh-SECRET-{id}-{n}"))),
        expires_at: Some(at(n as i64 * 3600)),
    }
}

#[async_trait]
impl TokenRefresher for Provider {
    async fn refresh(
        &self,
        account: &Account,
        refresh_token: &Secret,
    ) -> Result<OAuthTokens, RefreshFailure> {
        let step = {
            let mut state = self.state.lock().expect("state");
            state.calls += 1;
            state.next.pop_front()
        };
        match step {
            Some(Step::Fail(token)) => {
                return Err(RefreshFailure {
                    code: "scripted",
                    token,
                })
            }
            Some(Step::Hold(gate)) => {
                gate.arrived.notify_one();
                gate.open.notified().await;
            }
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
        let token = refresh_token.expose();
        let mut state = self.state.lock().expect("state");
        if state.used.iter().any(|used| used == token) {
            state.sent_twice = true;
        }
        state.used.push(token.to_string());
        let n: usize = token
            .rsplit('-')
            .next()
            .and_then(|n| n.parse().ok())
            .expect("number");
        Ok(login_of(&account.id, n + 1))
    }

    fn reusable_token(&self, _account: &Account) -> bool {
        self.reusable
    }
}

/// Three replicas, one store, one provider, and account `a` with login 1.
struct Cluster {
    provider: Arc<Provider>,
    replicas: Vec<OAuthRefreshManager>,
}

impl Cluster {
    async fn new(store: &TestStore) -> Self {
        oauth_pool(&**store, Strategy::Priority, &["a"]).await;
        let cluster = Self::on(store.clone(), Provider::default(), RefreshConfig::default());
        cluster.sign_in("a", 1, 0).await;
        cluster
    }

    fn on(store: Arc<dyn CredentialStore>, provider: Provider, config: RefreshConfig) -> Self {
        capture_logs();
        let provider = Arc::new(provider);
        let replicas = (0..3)
            .map(|i| {
                let key = Secret::new(STANDARD.encode([7u8; 32]));
                let keys = EnvelopeKeys::new("k1", &key).expect("key");
                let config = RefreshConfig {
                    replica: format!("replica-{i}"),
                    ..config.clone()
                };
                OAuthRefreshManager::new(store.clone(), provider.clone(), keys, config)
            })
            .collect();
        Self { provider, replicas }
    }

    async fn sign_in(&self, id: &str, n: usize, now: i64) -> i64 {
        let credentials = Credentials::OAuth(login_of(id, n));
        let signed_in = self.replicas[0].sign_in(id, &credentials, at(now)).await;
        signed_in.expect("login")
    }

    fn next(&self, step: Step) {
        self.provider
            .state
            .lock()
            .expect("state")
            .next
            .push_back(step);
    }

    /// Holds the next request.
    fn hold(&self) -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        self.next(Step::Hold(gate.clone()));
        gate
    }

    fn calls(&self) -> usize {
        self.provider.state.lock().expect("state").calls
    }

    /// Eight callers on every replica ask at the same time.
    async fn all_ask(&self, now: i64) -> Vec<Result<Access, RefreshError>> {
        together(24, |i| {
            let replica = self.replicas[i % 3].clone();
            async move { replica.access("a", at(now)).await }
        })
        .await
    }

    async fn stop(&self) {
        for replica in &self.replicas {
            replica.drain().await;
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let state = self.provider.state.lock().expect("state");
            assert!(
                self.provider.reusable || !state.sent_twice,
                "a token was sent twice"
            );
            assert!(!logs().contains("SECRET"), "a token was logged");
        }
    }
}

#[track_caller]
fn check(access: Result<Access, RefreshError>, n: usize) {
    let access = access.expect("access");
    assert_eq!(access.secret, login(n).access_token);
    assert_eq!(access.expires_at, login(n).expires_at);
    assert_eq!(access.kind, CredentialKind::OAuth);
}

#[track_caller]
fn check_ended(access: Result<Access, RefreshError>, expected: BlockReason) {
    match access {
        Err(RefreshError::LoginEnded(Some(reason))) => assert_eq!(reason, expected),
        other => panic!("expected an ended login, got {other:?}"),
    }
}

async fn replicas_refresh_once(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    for round in 1..=3 {
        for access in cluster.all_ask(round as i64 * 3600 + 100).await {
            check(access, round + 1);
        }
        assert_eq!(cluster.calls(), round);
    }
    assert!(logs().contains("a login was refreshed"));
}

async fn a_refresh_starts_before_the_token_ends(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    // 45 minutes before the end is the earliest time.
    check(cluster.replicas[0].access("a", at(899)).await, 1);
    assert_eq!(cluster.calls(), 0);

    // Nobody waits for the provider, because the access token still works.
    let gate = cluster.hold();
    for access in cluster.all_ask(1801).await {
        check(access, 1);
    }
    gate.open.notify_one();
    cluster.stop().await;
    assert_eq!(cluster.calls(), 1);
    check(cluster.replicas[0].access("a", at(1802)).await, 2);
}

async fn a_token_that_is_about_to_end_is_replaced_first(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    // 59 seconds are left. The request can take longer than that.
    for access in cluster.all_ask(3541).await {
        check(access, 2);
    }
    assert_eq!(cluster.calls(), 1);
}

async fn a_short_life_does_not_cause_a_refresh_for_every_request(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let config = RefreshConfig {
        // Longer than any token lives, so the end of a token is always near.
        ahead: Duration::from_secs(24 * 3600),
        ..RefreshConfig::default()
    };
    let cluster = Cluster::on(store.clone(), Provider::default(), config);
    cluster.sign_in("a", 1, 0).await;
    // Login 2 is stored at the start and ends after two hours, so its half life is one hour.
    for (now, calls) in [(0, 1), (1, 1), (3590, 1), (3610, 2), (3620, 2)] {
        let refreshed = cluster.replicas[0].refresh_due(at(now)).await;
        refreshed.expect("refresh");
        assert_eq!(cluster.calls(), calls, "at {now}");
        for access in cluster.all_ask(now + 1).await {
            check(access, calls + 1);
        }
        assert_eq!(cluster.calls(), calls, "at {now}");
    }
}

async fn a_caller_that_leaves_does_not_stop_the_refresh(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    let gate = cluster.hold();
    let replica = cluster.replicas[0].clone();
    let caller = tokio::spawn(async move { replica.access("a", at(3700)).await });
    gate.arrived.notified().await;
    caller.abort();
    assert!(caller.await.is_err_and(|e| e.is_cancelled()));
    gate.open.notify_one();
    cluster.replicas[0].drain().await;
    // After a drain, the result is stored, and nothing new starts.
    check(cluster.replicas[1].access("a", at(3701)).await, 2);
    assert_eq!(cluster.calls(), 1);
    let stopped = cluster.replicas[0].access("a", at(7300)).await;
    assert!(matches!(stopped, Err(RefreshError::Stopped)), "{stopped:?}");
}

async fn a_shutdown_does_not_wait_for_another_replica(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let watched = Arc::new(Flaky::never(&store));
    let cluster = Cluster::on(
        watched.clone(),
        Provider::default(),
        RefreshConfig::default(),
    );
    cluster.sign_in("a", 1, 0).await;
    let gate = cluster.hold();
    let ask = |i: usize| {
        let replica = cluster.replicas[i].clone();
        tokio::spawn(async move { replica.access("a", at(3700)).await })
    };
    let first = ask(0);
    gate.arrived.notified().await;
    let second = ask(1);
    // Now replica 1 has asked for the lock too, and waits for replica 0.
    while watched.begun.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let limit = Duration::from_secs(10);
    let drained = tokio::time::timeout(limit, cluster.replicas[1].drain()).await;
    drained.expect("the shutdown waits for another replica");
    let stopped = second.await.expect("task");
    assert!(matches!(stopped, Err(RefreshError::Stopped)), "{stopped:?}");

    gate.open.notify_one();
    check(first.await.expect("task"), 2);
    assert_eq!(cluster.calls(), 1);
}

async fn a_rejected_login_ends(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    cluster.next(Step::Fail(TokenFate::Rejected));
    // One minute is left. The refresh fails, but the access token still works.
    for access in cluster.all_ask(3550).await {
        check(access, 1);
    }
    for access in cluster.all_ask(3600).await {
        check_ended(access, BlockReason::Rejected);
    }
    assert_eq!(cluster.calls(), 1);

    assert_eq!(cluster.sign_in("a", 5, 3700).await, 2);
    check(cluster.replicas[1].access("a", at(3701)).await, 5);
}

async fn a_lost_answer_ends_the_login(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let config = RefreshConfig {
        request_timeout: Duration::from_millis(100),
        ..RefreshConfig::default()
    };
    let cluster = Cluster::on(store.clone(), Provider::default(), config);
    cluster.sign_in("a", 1, 0).await;
    let _never_opened = cluster.hold();
    for _ in 0..2 {
        for access in cluster.all_ask(3700).await {
            check_ended(access, BlockReason::UnknownOutcome);
        }
    }
    assert_eq!(cluster.calls(), 1);
}

async fn a_replica_that_dies_does_not_cause_a_second_use(store: TestStore) {
    for reusable in [false, true] {
        oauth_pool(&*store, Strategy::Priority, &["a"]).await;
        let provider = Provider {
            reusable,
            ..Provider::default()
        };
        let cluster = Cluster::on(store.clone(), provider, RefreshConfig::default());
        let version = cluster
            .sign_in("a", 1 + usize::from(reusable) * 10, 0)
            .await;
        let dead = unique("dead");
        let start = RefreshStart {
            account_id: "a".to_string(),
            attempt_id: dead.clone(),
            holder: dead.clone(),
            replaces: version,
            lease: Duration::from_millis(600),
            reusable_token: reusable,
        };
        let now = 40_000;
        let begun = store.begin_refresh(&start, at(now)).await.expect("begin");
        assert!(matches!(begun, BeginRefresh::Go(_)));
        // The replica stops here. Nobody knows if the token was used.
        for access in cluster.all_ask(now).await {
            if reusable {
                check(access, 12);
            } else {
                check_ended(access, BlockReason::UnknownOutcome);
            }
        }
        assert_eq!(cluster.calls(), usize::from(reusable));
        // The dead replica cannot tell anybody, so exactly one other replica does.
        let refreshed = cluster.replicas[1].refresh_due(at(now + 10)).await;
        refreshed.expect("nothing to do");
        let logs = logs();
        let told = logs.lines().filter(|l| l.contains("was cut off"));
        let told = told.filter(|l| l.contains(&dead)).count();
        assert_eq!(told, usize::from(!reusable));
    }
}

async fn a_failure_that_did_not_use_the_token_waits(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    let retry_after = Some(Duration::from_secs(60));
    cluster.next(Step::Fail(TokenFate::NotUsed { retry_after }));
    for now in [3700, 3750] {
        for access in cluster.all_ask(now).await {
            let Err(RefreshError::Waits { until }) = access else {
                panic!("expected to wait, got {access:?}");
            };
            assert!((at(3760)..at(3800)).contains(&until), "{until}");
        }
    }
    assert_eq!(cluster.calls(), 1);
    for access in cluster.all_ask(3800).await {
        check(access, 2);
    }
    assert_eq!(cluster.calls(), 2);
}

async fn a_refused_token_is_replaced_once(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    let all_refused = |version: i64, now: i64| {
        let replicas = cluster.replicas.clone();
        together(12, move |i| {
            let replica = replicas[i % 3].clone();
            async move { replica.refused("a", version, at(now)).await }
        })
    };
    // The login was stored just now, but its access token can be old.
    for access in all_refused(1, 10).await {
        check(access, 2);
    }
    // The provider refuses the new token as well, so another one does not help.
    for access in all_refused(2, 20).await {
        assert!(matches!(access, Err(RefreshError::Refused)), "{access:?}");
    }
    assert_eq!(cluster.calls(), 1);
    // Much later, it can be a new problem.
    for access in all_refused(2, 400).await {
        check(access, 3);
    }
    assert_eq!(cluster.calls(), 2);
}

/// What goes wrong with a call of the store.
#[derive(Clone, Copy)]
enum Fault {
    /// Nothing was written.
    Refused,
    /// It was written, but the answer was lost.
    LostAnswer,
    /// Nothing comes back, as in a failover of the database.
    Hangs,
}

/// A store that fails for the first calls.
struct Flaky {
    store: TestStore,
    read: Mutex<VecDeque<Fault>>,
    begin: Mutex<VecDeque<Fault>>,
    finish: Mutex<VecDeque<Fault>>,
    /// Calls of `begin_refresh` that have ended.
    begun: AtomicUsize,
}

impl Flaky {
    fn never(store: &TestStore) -> Self {
        Self {
            store: store.clone(),
            read: Mutex::default(),
            begin: Mutex::default(),
            finish: Mutex::default(),
            begun: AtomicUsize::new(0),
        }
    }

    async fn call<T>(
        faults: &Mutex<VecDeque<Fault>>,
        call: impl std::future::Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        let fault = faults.lock().expect("faults").pop_front();
        let down = || Err(StoreError::Unavailable("down".to_string()));
        match fault {
            None => call.await,
            Some(Fault::Refused) => down(),
            Some(Fault::Hangs) => std::future::pending().await,
            Some(Fault::LostAnswer) => {
                call.await?;
                down()
            }
        }
    }
}

#[async_trait]
impl CredentialStore for Flaky {
    async fn put_credentials(
        &self,
        account_id: &str,
        sealed: &SealedCredentials,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        self.store.put_credentials(account_id, sealed, now).await
    }

    async fn credentials(
        &self,
        account_id: &str,
    ) -> Result<Option<(Account, StoredCredentials)>, StoreError> {
        Self::call(&self.read, self.store.credentials(account_id)).await
    }

    async fn expiring(
        &self,
        before: DateTime<Utc>,
    ) -> Result<Vec<(Account, StoredCredentials)>, StoreError> {
        Self::call(&self.read, self.store.expiring(before)).await
    }

    async fn begin_refresh(
        &self,
        start: &RefreshStart,
        now: DateTime<Utc>,
    ) -> Result<BeginRefresh, StoreError> {
        let begun = Self::call(&self.begin, self.store.begin_refresh(start, now)).await;
        self.begun.fetch_add(1, Ordering::SeqCst);
        begun
    }

    async fn finish_refresh(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: DateTime<Utc>,
    ) -> Result<FinishRefresh, StoreError> {
        Self::call(&self.finish, self.store.finish_refresh(ticket, result, now)).await
    }
}

async fn flaky_cluster(
    store: &TestStore,
    read: &[Fault],
    begin: &[Fault],
    finish: &[Fault],
) -> Cluster {
    oauth_pool(&**store, Strategy::Priority, &["a"]).await;
    let queue = |faults: &[Fault]| Mutex::new(faults.iter().copied().collect());
    let flaky = Arc::new(Flaky {
        read: queue(read),
        begin: queue(begin),
        finish: queue(finish),
        ..Flaky::never(store)
    });
    let config = RefreshConfig {
        store_timeout: Duration::from_secs(2),
        ..RefreshConfig::default()
    };
    let cluster = Cluster::on(flaky, Provider::default(), config);
    cluster.sign_in("a", 1, 0).await;
    cluster
}

async fn a_result_is_stored_through_failures(store: TestStore) {
    use Fault::{Hangs, LostAnswer, Refused};
    let faults = [Refused, Hangs, LostAnswer, Refused];
    let cluster = flaky_cluster(&store, &[], &[], &faults).await;
    for access in cluster.all_ask(3700).await {
        let access = access.expect("access");
        assert_eq!(access.version, 2);
        check(Ok(access), 2);
    }
    assert_eq!(cluster.calls(), 1);
    assert!(logs().contains("the result of a token refresh is not stored yet"));
}

async fn a_lock_with_a_lost_answer_is_given_back(store: TestStore) {
    lock_is_given_back(store, Fault::LostAnswer).await;
}

async fn a_lock_without_an_answer_is_given_back(store: TestStore) {
    lock_is_given_back(store, Fault::Hangs).await;
}

async fn lock_is_given_back(store: TestStore, fault: Fault) {
    let cluster = flaky_cluster(&store, &[], &[fault], &[Fault::Refused]).await;
    let first = cluster.replicas[0].access("a", at(3700)).await;
    assert!(matches!(first, Err(RefreshError::Store(_))), "{first:?}");
    // The token was not sent, so the login is not lost.
    check(cluster.replicas[1].access("a", at(3710)).await, 2);
    assert_eq!(cluster.calls(), 1);
}

async fn a_read_that_hangs_ends_with_an_error(store: TestStore) {
    let cluster = flaky_cluster(&store, &[Fault::Hangs, Fault::Hangs], &[], &[]).await;
    let replica = &cluster.replicas[0];
    let access = replica.access("a", at(0)).await;
    assert!(matches!(access, Err(RefreshError::Store(_))), "{access:?}");
    let due = replica.refresh_due(at(3700)).await;
    assert!(matches!(due, Err(RefreshError::Store(_))), "{due:?}");
    // The next call uses another connection.
    check(replica.access("a", at(3700)).await, 2);
}

async fn due_logins_are_refreshed_without_requests(store: TestStore) {
    let ids: Vec<String> = (0..24).map(|i| format!("a{i}")).collect();
    let names: Vec<&str> = ids.iter().map(String::as_str).collect();
    oauth_pool(&*store, Strategy::Priority, &names).await;
    let cluster = Cluster::on(store.clone(), Provider::default(), RefreshConfig::default());
    for id in &ids {
        cluster.sign_in(id, 1, 0).await;
    }
    let refresh_all = |now: i64| {
        let replicas = cluster.replicas.clone();
        together(3, move |i| {
            let replica = replicas[i].clone();
            async move { replica.refresh_due(at(now)).await.expect("refresh") }
        })
    };
    refresh_all(890).await;
    assert_eq!(cluster.calls(), 0);
    // The logins were stored together, but they are not refreshed together.
    refresh_all(1350).await;
    let some = cluster.calls();
    assert!((4..=20).contains(&some), "{some} of 24");
    refresh_all(1801).await;
    assert_eq!(cluster.calls(), 24, "every login is refreshed once");
    let mut versions = BTreeMap::new();
    for id in &ids {
        let (_, stored) = store.credentials(id).await.expect("read").expect("login");
        *versions.entry(stored.version).or_insert(0) += 1;
    }
    assert_eq!(versions, BTreeMap::from([(2, 24)]));
}

async fn a_login_that_cannot_be_opened_does_not_stop_the_others(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b", "c"]).await;
    let cluster = Cluster::on(store.clone(), Provider::default(), RefreshConfig::default());
    for id in ["a", "b", "c"] {
        cluster.sign_in(id, 1, 0).await;
    }
    // Login "b" was sealed with a key that these replicas do not have.
    let other_key = Secret::new(STANDARD.encode([8u8; 32]));
    let sealed = EnvelopeKeys::new("k0", &other_key)
        .and_then(|keys| keys.seal("b", &Credentials::OAuth(login_of("b", 1))))
        .expect("sealed");
    store
        .put_credentials("b", &sealed, at(0))
        .await
        .expect("login");

    let replica = &cluster.replicas[0];
    replica.refresh_due(at(3700)).await.expect("refresh");
    for (id, version) in [("a", 2), ("b", 2), ("c", 2)] {
        let (_, stored) = store.credentials(id).await.expect("read").expect("login");
        assert_eq!(stored.version, version, "{id}");
    }
    assert_eq!(cluster.calls(), 2);
    assert!(logs().contains("a login cannot be opened"));
    let access = replica.access("b", at(3700)).await;
    let unknown = matches!(
        access,
        Err(RefreshError::Envelope(EnvelopeError::UnknownKey))
    );
    assert!(unknown, "{access:?}");
}

async fn keys_are_never_refreshed(store: TestStore) {
    let pool = Pool::new("keys", ProviderKind::OpenAi, Strategy::Priority);
    store.put_pool(&pool, at(0)).await.expect("pool");
    let account = Account::new("k", "keys", ProviderKind::OpenAi, CredentialKind::ApiKey);
    store.put_account(&account, at(0)).await.expect("account");
    let cluster = Cluster::on(store.clone(), Provider::default(), RefreshConfig::default());
    let replica = &cluster.replicas[0];
    let missing = replica.access("k", at(0)).await;
    assert!(
        matches!(missing, Err(RefreshError::NoCredentials)),
        "{missing:?}"
    );

    let key = Secret::new("sk-proj-SECRET");
    let signed_in = replica
        .sign_in("k", &Credentials::ApiKey(key.clone()), at(0))
        .await;
    assert_eq!(signed_in.expect("key"), 1);
    let access = replica.access("k", at(1_000_000)).await.expect("key");
    assert_eq!((access.kind, access.secret), (CredentialKind::ApiKey, key));
    let refused = replica.refused("k", 1, at(1_000_000)).await;
    assert!(matches!(refused, Err(RefreshError::Refused)), "{refused:?}");
    replica
        .refresh_due(at(1_000_000))
        .await
        .expect("nothing to do");
    assert_eq!(cluster.calls(), 0);

    // A login cannot take the place of a key.
    let wrong = replica
        .sign_in("k", &Credentials::OAuth(login(1)), at(2))
        .await;
    assert!(matches!(wrong, Err(RefreshError::Store(_))), "{wrong:?}");
}
