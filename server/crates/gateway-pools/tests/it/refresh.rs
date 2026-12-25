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
    Access, Account, AccountRef, BeginRefresh, BlockReason, CredentialStore, Credentials, Drained,
    EnvelopeError, EnvelopeKeys, FinishRefresh, LoginPage, OAuthRefreshManager, OAuthTokens, Pool,
    RefreshConfig, RefreshError, RefreshFailure, RefreshResult, RefreshStart, RefreshTicket,
    Resealed, SealedCredentials, Secret, StoredCredentials, Strategy, TokenFate, TokenRefresher,
    UnstoredRefresh,
};
use gateway_store::StoreError;
use tokio::sync::Notify;

use crate::common::{
    at, capture_logs, in_a_minute, logs, oauth_pool, owner, stored, together, unique, Database,
    Store,
};

on_every_store!(
    replicas_refresh_once,
    a_refresh_starts_before_the_token_ends,
    a_token_that_is_about_to_end_is_replaced_first,
    a_short_life_does_not_cause_a_refresh_for_every_request,
    a_caller_that_leaves_does_not_stop_the_refresh,
    a_late_answer_still_counts,
    a_shutdown_does_not_wait_for_another_replica,
    a_rejected_login_ends,
    a_lost_answer_ends_the_login,
    a_replica_that_dies_does_not_cause_a_second_use,
    a_failure_that_did_not_use_the_token_waits,
    a_refused_token_is_replaced_once,
    a_used_token_cannot_sign_in_again,
    a_new_account_with_an_old_id_is_another_account,
    a_late_answer_does_not_reach_a_new_account,
    an_ended_token_is_never_handed_out,
    a_lost_confirmation_still_ends_the_login,
    a_result_is_stored_through_failures,
    a_shutdown_keeps_what_the_store_does_not_take,
    a_new_token_of_another_account_ends_the_login,
    a_lock_with_a_lost_answer_is_given_back,
    a_lock_without_an_answer_is_given_back,
    a_read_that_hangs_ends_with_an_error,
    due_logins_are_refreshed_without_requests,
    due_logins_are_read_in_pages,
    a_login_that_cannot_be_opened_does_not_stop_the_others,
    an_old_key_can_be_removed,
    keys_are_never_refreshed,
);

type TestStore = Arc<dyn Store>;
type Asked = tokio::task::JoinHandle<Result<Access, RefreshError>>;

enum Step {
    Fail(RefreshFailure),
    Hold(Arc<Gate>),
    /// Answers with these tokens.
    Give(OAuthTokens),
}

/// Longer than anything takes that does not hang.
const LONG: Duration = Duration::from_secs(30);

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
    /// Requests that run now, and the most that ever ran together.
    running: usize,
    most: usize,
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

fn failure(token: TokenFate) -> RefreshFailure {
    RefreshFailure {
        code: "scripted",
        token,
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
            state.running += 1;
            state.most = state.most.max(state.running);
            state.next.pop_front()
        };
        let answer = self.answer(account, refresh_token, step).await;
        self.state.lock().expect("state").running -= 1;
        answer
    }

    fn reusable_token(&self, _account: &Account) -> bool {
        self.reusable
    }
}

impl Provider {
    async fn answer(
        &self,
        account: &Account,
        refresh_token: &Secret,
        step: Option<Step>,
    ) -> Result<OAuthTokens, RefreshFailure> {
        let mut given = None;
        match step {
            Some(Step::Fail(failure)) => return Err(failure),
            Some(Step::Give(tokens)) => given = Some(tokens),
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
        Ok(given.unwrap_or_else(|| login_of(&account.id, n + 1)))
    }
}

/// Key `sealing` seals, and the `older` ones only open.
fn keys(sealing: u8, older: &[u8]) -> EnvelopeKeys {
    let key = |n: u8| (format!("k{n}"), Secret::new(STANDARD.encode([n; 32])));
    let (id, bytes) = key(sealing);
    let keys = EnvelopeKeys::new(&id, &bytes).expect("key");
    older.iter().fold(keys, |keys, n| {
        let (id, bytes) = key(*n);
        keys.also_open_with(&id, &bytes).expect("key")
    })
}

/// Three replicas, one store, and one provider.
struct Cluster {
    store: TestStore,
    provider: Arc<Provider>,
    replicas: Vec<OAuthRefreshManager>,
}

impl Cluster {
    /// A cluster with account `a` and its login 1.
    async fn new(store: &TestStore) -> Self {
        Self::with(store, RefreshConfig::default()).await
    }

    async fn with(store: &TestStore, config: RefreshConfig) -> Self {
        oauth_pool(&**store, Strategy::Priority, &["a"]).await;
        let cluster = Self::on(store, Provider::default(), config);
        cluster.sign_in("a", 1, 0).await;
        cluster
    }

    fn on(store: &TestStore, provider: Provider, config: RefreshConfig) -> Self {
        Self::through(store.clone(), store, provider, config)
    }

    /// The replicas use `credentials` to reach the store.
    fn through(
        credentials: Arc<dyn CredentialStore>,
        store: &TestStore,
        provider: Provider,
        config: RefreshConfig,
    ) -> Self {
        capture_logs();
        let provider = Arc::new(provider);
        let replicas = (0..3)
            .map(|i| {
                let config = RefreshConfig {
                    replica: format!("replica-{i}"),
                    ..config.clone()
                };
                let keys = keys(1, &[]);
                OAuthRefreshManager::new(credentials.clone(), provider.clone(), keys, config)
            })
            .collect();
        Self {
            store: store.clone(),
            provider,
            replicas,
        }
    }

    async fn sign_in(&self, id: &str, n: usize, now: i64) -> i64 {
        let signed_in = self.import(id, login_of(id, n), now).await;
        signed_in.expect("login")
    }

    async fn import(&self, id: &str, login: OAuthTokens, now: i64) -> Result<i64, RefreshError> {
        let account = stored(&*self.store, id).await;
        let credentials = Credentials::OAuth(login);
        self.replicas[0]
            .sign_in(&account, &credentials, at(now))
            .await
    }

    async fn access(&self, replica: usize, id: &str, now: i64) -> Result<Access, RefreshError> {
        let account = stored(&*self.store, id).await;
        self.replicas[replica].access(&account, at(now)).await
    }

    /// Asks in a task of its own.
    async fn ask(&self, replica: usize, now: i64) -> Asked {
        let account = stored(&*self.store, "a").await;
        let replica = self.replicas[replica].clone();
        tokio::spawn(async move { replica.access(&account, at(now)).await })
    }

    /// Asks again until the refresh that runs in the background has an outcome.
    async fn access_after_the_refresh(
        &self,
        replica: usize,
        now: i64,
    ) -> Result<Access, RefreshError> {
        loop {
            match self.access(replica, "a", now).await {
                Err(RefreshError::TimedOut) => {}
                outcome => return outcome,
            }
        }
    }

    async fn version(&self, id: &str) -> i64 {
        let owner = owner(&*self.store, id).await;
        let found = self.store.credentials(&owner).await.expect("read");
        found.expect("login").version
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
        let account = stored(&*self.store, "a").await;
        together(24, |i| {
            let (replica, account) = (self.replicas[i % 3].clone(), account.clone());
            async move { replica.access(&account, at(now)).await }
        })
        .await
    }

    async fn stop(&self) {
        for replica in &self.replicas {
            assert_eq!(replica.drain(LONG).await, Drained::default());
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
    check(cluster.access(0, "a", 899).await, 1);
    assert_eq!(cluster.calls(), 0);

    // Nobody waits for the provider, because the access token still works.
    let gate = cluster.hold();
    for access in cluster.all_ask(1801).await {
        check(access, 1);
    }
    gate.open.notify_one();
    cluster.stop().await;
    assert_eq!(cluster.calls(), 1);
    check(cluster.access(0, "a", 1802).await, 2);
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
    let config = RefreshConfig {
        // Longer than any token lives, so the end of a token is always near.
        ahead: Duration::from_secs(24 * 3600),
        ..RefreshConfig::default()
    };
    let cluster = Cluster::with(&store, config).await;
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
    let caller = cluster.ask(0, 3700).await;
    gate.arrived.notified().await;
    caller.abort();
    assert!(caller.await.is_err_and(|e| e.is_cancelled()));
    gate.open.notify_one();
    let drained = cluster.replicas[0].drain(LONG).await;
    assert_eq!(drained, Drained::default());
    // After a drain, the result is stored, and nothing new starts.
    check(cluster.access(1, "a", 3701).await, 2);
    assert_eq!(cluster.calls(), 1);
    let stopped = cluster.access(0, "a", 7300).await;
    assert!(matches!(stopped, Err(RefreshError::Stopped)), "{stopped:?}");
}

/// The requests that need the token have left, but the provider may have used it already. Its answer
/// then holds the only one that still works.
async fn a_late_answer_still_counts(store: TestStore) {
    let config = RefreshConfig {
        request_timeout: Duration::from_millis(50),
        ..RefreshConfig::default()
    };
    let cluster = Cluster::with(&store, config).await;
    let gate = cluster.hold();
    for access in cluster.all_ask(3700).await {
        assert!(matches!(access, Err(RefreshError::TimedOut)), "{access:?}");
    }
    // Now the provider has needed more than 80 milliseconds.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let waiting = cluster.access(0, "a", 3701).await;
    assert!(
        matches!(waiting, Err(RefreshError::TimedOut)),
        "{waiting:?}"
    );
    gate.open.notify_one();
    for replica in 0..3 {
        let access = cluster.access_after_the_refresh(replica, 3701).await;
        assert_eq!(access.as_ref().map(|a| a.version).ok(), Some(2));
        check(access, 2);
    }
    assert_eq!(cluster.calls(), 1);
    // The login goes on as if nothing had happened.
    check(cluster.access_after_the_refresh(1, 7300).await, 3);
    assert_eq!(cluster.calls(), 2);
}

async fn a_shutdown_does_not_wait_for_another_replica(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let watched = Arc::new(Flaky::never(&store));
    let cluster = Cluster::through(
        watched.clone(),
        &store,
        Provider::default(),
        RefreshConfig::default(),
    );
    cluster.sign_in("a", 1, 0).await;
    let gate = cluster.hold();
    let first = cluster.ask(0, 3700).await;
    gate.arrived.notified().await;
    let second = cluster.ask(1, 3700).await;
    // Now replica 1 has asked for the lock too, and waits for replica 0.
    while watched.begun.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let limit = Duration::from_secs(10);
    let drained = tokio::time::timeout(limit, cluster.replicas[1].drain(LONG)).await;
    let drained = drained.expect("the shutdown waits for another replica");
    assert_eq!(drained, Drained::default());
    let stopped = second.await.expect("task");
    assert!(matches!(stopped, Err(RefreshError::Stopped)), "{stopped:?}");

    gate.open.notify_one();
    check(first.await.expect("task"), 2);
    assert_eq!(cluster.calls(), 1);
}

async fn a_rejected_login_ends(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    cluster.next(Step::Fail(failure(TokenFate::Rejected)));
    // One minute is left. The refresh fails, but the access token still works.
    for access in cluster.all_ask(3550).await {
        check(access, 1);
    }
    for access in cluster.all_ask(3600).await {
        check_ended(access, BlockReason::Rejected);
    }
    assert_eq!(cluster.calls(), 1);

    assert_eq!(cluster.sign_in("a", 5, 3700).await, 2);
    check(cluster.access(1, "a", 3701).await, 5);
}

async fn a_lost_answer_ends_the_login(store: TestStore) {
    let config = RefreshConfig {
        request_timeout: Duration::from_millis(100),
        response_grace: Duration::from_millis(400),
        ..RefreshConfig::default()
    };
    let cluster = Cluster::with(&store, config).await;
    let _never_opened = cluster.hold();
    for replica in 0..3 {
        let access = cluster.access_after_the_refresh(replica, 3700).await;
        check_ended(access, BlockReason::UnknownOutcome);
    }
    for access in cluster.all_ask(99_999).await {
        check_ended(access, BlockReason::UnknownOutcome);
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
        let cluster = Cluster::on(&store, provider, RefreshConfig::default());
        let version = cluster
            .sign_in("a", 1 + usize::from(reusable) * 10, 0)
            .await;
        let dead = unique("dead");
        let owner = owner(&*store, "a").await;
        let login = store.credentials(&owner).await.expect("read");
        let fingerprint = login.and_then(|login| login.sealed.refresh_fingerprint);
        let start = RefreshStart {
            account: owner,
            attempt_id: dead.clone(),
            holder: dead.clone(),
            replaces: version,
            fingerprint: fingerprint.expect("a refresh token"),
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
    for (round, failure, wait) in [
        (1, failure(TokenFate::NotUsed { retry_after }), 60),
        // The request never left.
        (2, RefreshFailure::not_sent("connection_refused"), 30),
    ] {
        cluster.next(Step::Fail(failure));
        let end = round * 3600;
        for now in [end + 10, end + 10 + wait - 5] {
            for access in cluster.all_ask(now).await {
                let Err(RefreshError::Waits { until }) = access else {
                    panic!("expected to wait, got {access:?}");
                };
                let expected = at(end + 10 + wait)..at(end + 10 + wait + 30);
                assert!(expected.contains(&until), "{until}");
            }
        }
        assert_eq!(cluster.calls() as i64, round * 2 - 1);
        for access in cluster.all_ask(end + 200).await {
            check(access, round as usize + 1);
        }
        assert_eq!(cluster.calls() as i64, round * 2);
    }
}

async fn a_refused_token_is_replaced_once(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    let account = stored(&*store, "a").await;
    let all_refused = |version: i64, now: i64| {
        let (replicas, account) = (cluster.replicas.clone(), account.clone());
        together(12, move |i| {
            let (replica, account) = (replicas[i % 3].clone(), account.clone());
            async move { replica.refused(&account, version, at(now)).await }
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

/// An import or a backup can bring back a login that was refreshed since.
async fn a_used_token_cannot_sign_in_again(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    oauth_pool(&*store, Strategy::Priority, &["b"]).await;
    cluster.sign_in("b", 9, 0).await;
    check(cluster.access(0, "a", 3700).await, 2);
    check(cluster.access(1, "a", 7300).await, 3);
    for n in [1, 2] {
        for id in ["a", "b"] {
            match cluster.import(id, login(n), 7301).await {
                Err(RefreshError::Store(error)) => {
                    assert!(matches!(*error, StoreError::Conflict(_)), "{error:?}");
                }
                other => panic!("login {n} for {id}: {other:?}"),
            }
        }
    }
    // Both logins still work.
    check(cluster.access(2, "a", 7302).await, 3);
    check(cluster.access(2, "a", 10_900).await, 4);
    let b = cluster.access(2, "b", 10_900).await.expect("access");
    assert_eq!(b.secret, login_of("b", 9).access_token);
    assert_eq!(cluster.calls(), 3);
}

/// A request can hold an account that was deleted since. Its id can belong to another one now.
async fn a_new_account_with_an_old_id_is_another_account(store: TestStore) {
    use CredentialKind::{ApiKey, OAuth};
    oauth_pool(&*store, Strategy::Priority, &[]).await;
    let cluster = Cluster::on(&store, Provider::default(), RefreshConfig::default());
    let replica = &cluster.replicas[0];
    let mut numbers = 1..;
    for (old_kind, new_kind) in [(ApiKey, OAuth), (OAuth, ApiKey), (OAuth, OAuth)] {
        let mut accounts = Vec::new();
        for kind in [old_kind, new_kind] {
            store.delete_account("a").await.expect("delete");
            let account = Account::new("a", "p", ProviderKind::Anthropic, kind);
            let account = store.put_account(&account, at(0)).await.expect("account");
            let n = numbers.next().expect("number");
            let credentials = match kind {
                ApiKey => Credentials::ApiKey(Secret::new(format!("sk-ant-api03-SECRET-{n}"))),
                _ => Credentials::OAuth(login(n)),
            };
            let version = replica.sign_in(&account, &credentials, at(0)).await;
            assert_eq!(version.expect("credentials"), 1);
            accounts.push((account, credentials));
        }
        let [(old, old_credentials), (new, new_credentials)] = &accounts[..] else {
            panic!("two accounts");
        };
        // The refresh of a login is due, too.
        for now in [0, 99_999] {
            for answer in [
                replica.access(old, at(now)).await,
                replica.refused(old, 1, at(now)).await,
            ] {
                let gone = matches!(answer, Err(RefreshError::NoCredentials));
                assert!(gone, "{old_kind:?} to {new_kind:?}: {answer:?}");
            }
        }
        let late = replica.sign_in(old, old_credentials, at(1)).await;
        assert!(matches!(late, Err(RefreshError::Store(_))), "{late:?}");
        let access = replica.access(new, at(0)).await.expect("access");
        let secret = match new_credentials {
            Credentials::ApiKey(key) => key,
            Credentials::OAuth(tokens) => &tokens.access_token,
        };
        assert_eq!((access.kind, &access.secret), (new_kind, secret));
    }
    assert_eq!(cluster.calls(), 0);

    let unknown = Account::new("a", "p", ProviderKind::Anthropic, OAuth);
    let refused = replica.access(&unknown, at(0)).await;
    assert!(
        matches!(refused, Err(RefreshError::Store(_))),
        "{refused:?}"
    );
}

async fn a_late_answer_does_not_reach_a_new_account(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    let gate = cluster.hold();
    let caller = cluster.ask(0, 3700).await;
    gate.arrived.notified().await;
    assert!(store.delete_account("a").await.expect("delete"));
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    // The new account cannot have the token that is being sent.
    let refused = cluster.import("a", login(1), 3701).await;
    assert!(
        matches!(refused, Err(RefreshError::Store(_))),
        "{refused:?}"
    );
    assert_eq!(cluster.sign_in("a", 8, 3701).await, 1);

    gate.open.notify_one();
    let access = caller.await.expect("task");
    assert!(
        matches!(access, Err(RefreshError::NoCredentials)),
        "{access:?}"
    );
    cluster.stop().await;
    assert_eq!(cluster.version("a").await, 1);
    check(cluster.access(1, "a", 3702).await, 8);
}

async fn an_ended_token_is_never_handed_out(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    for (version, refused) in [(1, false), (2, true)] {
        let account = stored(&*store, "a").await;
        let gate = cluster.hold();
        let replica = cluster.replicas[0].clone();
        let caller = tokio::spawn(async move {
            match refused {
                true => replica.refused(&account, version, at(3700)).await,
                false => replica.access(&account, at(3700)).await,
            }
        });
        gate.arrived.notified().await;
        // Somebody signs in during the refresh, but with an access token that has ended.
        let old = OAuthTokens {
            expires_at: Some(at(3650)),
            ..login(5 * version as usize)
        };
        let signed_in = cluster.import("a", old, 3701).await;
        assert_eq!(signed_in.expect("login"), version + 1);
        gate.open.notify_one();
        let access = caller.await.expect("task");
        assert!(
            matches!(access, Err(RefreshError::TokenEnded)),
            "refused: {refused}: {access:?}"
        );
    }
    // The next request refreshes the new login.
    check(cluster.access(0, "a", 3702).await, 11);

    // The end that is stored beside the envelope is only a copy, and it can be wrong.
    let owner = owner(&*store, "a").await;
    let old = Credentials::OAuth(OAuthTokens {
        expires_at: Some(at(3750)),
        ..login(20)
    });
    let mut sealed = keys(1, &[]).seal(&owner, &old).expect("sealed");
    sealed.expires_at = Some(at(99_999));
    let version = store.put_credentials(&owner, &sealed, at(3703)).await;
    version.expect("login");
    check(cluster.access(1, "a", 3750).await, 21);
}

/// The provider has ended the login. The store writes that down, but its answer is lost.
async fn a_lost_confirmation_still_ends_the_login(store: TestStore) {
    let cluster = flaky_cluster(&store, &[], &[], &[Fault::LostAnswer; 2]).await;
    let id = unique("ended");
    oauth_pool(&*store, Strategy::Priority, &[&id]).await;
    cluster.sign_in(&id, 1, 0).await;
    cluster.next(Step::Fail(failure(TokenFate::Rejected)));
    for replica in [0, 1] {
        let access = cluster.access(replica, &id, 3700).await;
        check_ended(access, BlockReason::Rejected);
    }
    let logs = logs();
    let told = logs.lines().filter(|l| l.contains("a login has ended"));
    assert_eq!(told.filter(|l| l.contains(&id)).count(), 1);
}

/// What goes wrong with a call of the store.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// Nothing was written, but the store works again soon.
    Refused,
    /// Nothing was written, and somebody must repair the store.
    Broken,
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
            Some(Fault::Broken) => Err(StoreError::Backend("no table".to_string())),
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
        account: &AccountRef,
        sealed: &SealedCredentials,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        self.store.put_credentials(account, sealed, now).await
    }

    async fn credentials(
        &self,
        account: &AccountRef,
    ) -> Result<Option<StoredCredentials>, StoreError> {
        Self::call(&self.read, self.store.credentials(account)).await
    }

    async fn expiring(
        &self,
        before: DateTime<Utc>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        Self::call(&self.read, self.store.expiring(before, after, limit)).await
    }

    async fn all_credentials(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        self.store.all_credentials(after, limit).await
    }

    async fn replace_envelope(
        &self,
        account: &AccountRef,
        version: i64,
        envelope: &[u8],
    ) -> Result<bool, StoreError> {
        let replaced = self.store.replace_envelope(account, version, envelope);
        replaced.await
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
    let cluster = Cluster::through(flaky, store, Provider::default(), config);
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

/// The gateway must stop at some time, but the only refresh token that still works must not be lost.
async fn a_shutdown_keeps_what_the_store_does_not_take(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    Cluster::on(&store, Provider::default(), RefreshConfig::default())
        .sign_in("a", 1, 0)
        .await;
    for (round, fault) in [(1, Fault::Refused), (2, Fault::Hangs), (3, Fault::Broken)] {
        let flaky = Arc::new(Flaky {
            finish: Mutex::new(VecDeque::from(vec![fault; 1000])),
            ..Flaky::never(&store)
        });
        let config = RefreshConfig {
            // Only a store that can work again keeps its callers waiting.
            request_timeout: match fault {
                Fault::Broken => LONG,
                _ => Duration::from_millis(500),
            },
            ..RefreshConfig::default()
        };
        let cluster = Cluster::through(flaky.clone(), &store, Provider::default(), config);
        let now = round * 3600 + 100;
        let access = cluster.access(0, "a", now).await;
        // Nobody waits for a store that does not work again by itself.
        let told = match fault {
            Fault::Broken => matches!(access, Err(RefreshError::Store(_))),
            _ => matches!(access, Err(RefreshError::TimedOut)),
        };
        assert!(told, "{fault:?}: {access:?}");
        // The provider has answered, and the store has refused the result.
        while flaky.finish.lock().expect("faults").len() == 1000 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let limit = match fault {
            Fault::Broken => LONG,
            _ => Duration::from_millis(300),
        };
        let drained = tokio::time::timeout(LONG / 2, cluster.replicas[0].drain(limit)).await;
        let drained = drained.expect("the shutdown hangs");
        assert_eq!((drained.unstored.len(), drained.unfinished.len()), (1, 0));
        let kept = serde_json::to_string(&drained.unstored[0]).expect("JSON");
        assert!(!format!("{kept}{drained:?}").contains("SECRET"));

        // Another process stores it. Until then, nobody sends the old token again.
        let later = Cluster::on(&store, Provider::default(), RefreshConfig::default());
        let kept: UnstoredRefresh = serde_json::from_str(&kept).expect("JSON");
        for _ in 0..2 {
            let resumed = later.replicas[0].resume(&kept, at(now + 1)).await;
            let version = round + 1;
            assert_eq!(resumed.expect("resume"), FinishRefresh::Stored { version });
        }
        check(later.access(1, "a", now + 2).await, round as usize + 1);
        assert_eq!((cluster.calls(), later.calls()), (1, 0));
    }

    // The provider does not answer in time.
    let cluster = Cluster::on(&store, Provider::default(), RefreshConfig::default());
    let gate = cluster.hold();
    let caller = cluster.ask(0, 4 * 3600 + 100).await;
    gate.arrived.notified().await;
    let drained = cluster.replicas[0].drain(Duration::from_millis(50)).await;
    assert_eq!(drained.unstored, []);
    assert_eq!(drained.unfinished, ["a"]);
    gate.open.notify_one();
    check(caller.await.expect("task"), 5);
}

async fn a_new_token_of_another_account_ends_the_login(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    oauth_pool(&*store, Strategy::Priority, &["b"]).await;
    cluster.sign_in("b", 9, 0).await;
    cluster.next(Step::Give(login_of("b", 9)));
    for access in cluster.all_ask(3700).await {
        check_ended(access, BlockReason::RotatedOut);
    }
    let b = cluster.access(0, "b", 3700).await.expect("access");
    assert_eq!((b.secret, b.version), (login_of("b", 9).access_token, 1));
    cluster.sign_in("a", 5, 3701).await;
    check(cluster.access(1, "a", 3702).await, 5);
    cluster.stop().await;
}

async fn a_lock_with_a_lost_answer_is_given_back(store: TestStore) {
    lock_is_given_back(store, Fault::LostAnswer).await;
}

async fn a_lock_without_an_answer_is_given_back(store: TestStore) {
    lock_is_given_back(store, Fault::Hangs).await;
}

async fn lock_is_given_back(store: TestStore, fault: Fault) {
    let cluster = flaky_cluster(&store, &[], &[fault], &[Fault::Refused]).await;
    let first = cluster.access(0, "a", 3700).await;
    assert!(matches!(first, Err(RefreshError::Store(_))), "{first:?}");
    // The token was not sent, so the login is not lost.
    check(cluster.access(1, "a", 3710).await, 2);
    assert_eq!(cluster.calls(), 1);
}

async fn a_read_that_hangs_ends_with_an_error(store: TestStore) {
    let cluster = flaky_cluster(&store, &[Fault::Hangs, Fault::Hangs], &[], &[]).await;
    let access = cluster.access(0, "a", 0).await;
    assert!(matches!(access, Err(RefreshError::Store(_))), "{access:?}");
    let due = cluster.replicas[0].refresh_due(at(3700)).await;
    assert!(matches!(due, Err(RefreshError::Store(_))), "{due:?}");
    // The next call uses another connection.
    check(cluster.access(0, "a", 3700).await, 2);
}

async fn due_logins_are_refreshed_without_requests(store: TestStore) {
    let ids: Vec<String> = (0..24).map(|i| format!("a{i}")).collect();
    let names: Vec<&str> = ids.iter().map(String::as_str).collect();
    oauth_pool(&*store, Strategy::Priority, &names).await;
    let cluster = Cluster::on(&store, Provider::default(), RefreshConfig::default());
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
        *versions.entry(cluster.version(id).await).or_insert(0) += 1;
    }
    assert_eq!(versions, BTreeMap::from([(2, 24)]));
}

/// The logins of a big gateway are read and refreshed only a few at a time.
async fn due_logins_are_read_in_pages(store: TestStore) {
    let ids: Vec<String> = (0..23).map(|i| format!("a{i}")).collect();
    let names: Vec<&str> = ids.iter().map(String::as_str).collect();
    oauth_pool(&*store, Strategy::Priority, &names).await;
    let config = RefreshConfig {
        page: 5,
        parallel: 3,
        ..RefreshConfig::default()
    };
    let cluster = Cluster::on(&store, Provider::default(), config);
    for id in &ids {
        cluster.sign_in(id, 1, 0).await;
    }
    let replica = &cluster.replicas[0];
    replica.refresh_due(at(3700)).await.expect("refresh");
    assert_eq!(cluster.calls(), 23);
    let most = cluster.provider.state.lock().expect("state").most;
    assert_eq!(most, 3);
}

async fn a_login_that_cannot_be_opened_does_not_stop_the_others(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b", "c"]).await;
    let cluster = Cluster::on(&store, Provider::default(), RefreshConfig::default());
    for id in ["a", "b", "c"] {
        cluster.sign_in(id, 1, 0).await;
    }
    // Login "b" was sealed with a key that these replicas do not have.
    let b = owner(&*store, "b").await;
    let sealed = keys(8, &[]).seal(&b, &Credentials::OAuth(login_of("b", 1)));
    let sealed = sealed.expect("sealed");
    let version = store.put_credentials(&b, &sealed, at(0)).await;
    assert_eq!(version.expect("login"), 2);

    let replica = &cluster.replicas[0];
    replica.refresh_due(at(3700)).await.expect("refresh");
    for id in ["a", "b", "c"] {
        assert_eq!(cluster.version(id).await, 2, "{id}");
    }
    assert_eq!(cluster.calls(), 2);
    assert!(logs().contains("a login cannot be opened"));
    let access = cluster.access(0, "b", 3700).await;
    let unknown = matches!(
        access,
        Err(RefreshError::Envelope(EnvelopeError::UnknownKey))
    );
    assert!(unknown, "{access:?}");
}

/// See [`EnvelopeKeys`] for the steps.
async fn an_old_key_can_be_removed(store: TestStore) {
    let cluster = Cluster::new(&store).await;
    oauth_pool(&*store, Strategy::Priority, &["b", "c"]).await;
    let key = Account::new("k", "p", ProviderKind::Anthropic, CredentialKind::ApiKey);
    let key = store.put_account(&key, at(0)).await.expect("account");
    let api_key = Secret::new("sk-ant-api03-SECRET");
    let credentials = Credentials::ApiKey(api_key.clone());
    let version = cluster.replicas[0].sign_in(&key, &credentials, at(0)).await;
    version.expect("key");
    // Nobody has the key of this login any more.
    let b = owner(&*store, "b").await;
    let lost = keys(8, &[]).seal(&b, &Credentials::OAuth(login_of("b", 1)));
    let lost = lost.expect("sealed");
    let version = store.put_credentials(&b, &lost, at(0)).await;
    version.expect("login");

    let replica = |keys: EnvelopeKeys| {
        let config = RefreshConfig {
            page: 1,
            ..RefreshConfig::default()
        };
        OAuthRefreshManager::new(store.clone(), cluster.provider.clone(), keys, config)
    };
    let left = vec!["b".to_string()];
    let both = replica(keys(2, &[1]));
    for resealed in [2, 0] {
        let done = both.reseal().await.expect("reseal");
        let left = left.clone();
        assert_eq!(done, Resealed { resealed, left });
    }
    let new = replica(keys(2, &[]));
    let access = new.access(&key, at(1)).await.expect("access");
    assert_eq!((access.secret, access.version), (api_key, 1));
    // The refresh token is the same, too.
    let a = stored(&*store, "a").await;
    check(new.access(&a, at(1)).await, 1);
    check(new.access(&a, at(3700)).await, 2);
}

async fn keys_are_never_refreshed(store: TestStore) {
    let pool = Pool::new("keys", ProviderKind::OpenAi, Strategy::Priority);
    store.put_pool(&pool, at(0)).await.expect("pool");
    let key = Account::new("k", "keys", ProviderKind::OpenAi, CredentialKind::ApiKey);
    let key = store.put_account(&key, at(0)).await.expect("account");
    let cluster = Cluster::on(&store, Provider::default(), RefreshConfig::default());
    let replica = &cluster.replicas[0];
    let missing = replica.access(&key, at(0)).await;
    assert!(
        matches!(missing, Err(RefreshError::NoCredentials)),
        "{missing:?}"
    );

    let secret = Secret::new("sk-proj-SECRET");
    let credentials = Credentials::ApiKey(secret.clone());
    let signed_in = replica.sign_in(&key, &credentials, at(0)).await;
    assert_eq!(signed_in.expect("key"), 1);
    let access = replica.access(&key, at(1_000_000)).await.expect("key");
    assert_eq!(
        (access.kind, access.secret),
        (CredentialKind::ApiKey, secret)
    );
    let refused = replica.refused(&key, 1, at(1_000_000)).await;
    assert!(matches!(refused, Err(RefreshError::Refused)), "{refused:?}");
    replica
        .refresh_due(at(1_000_000))
        .await
        .expect("nothing to do");
    assert_eq!(cluster.calls(), 0);

    // A login cannot take the place of a key.
    let login = Credentials::OAuth(login(1));
    let wrong = replica.sign_in(&key, &login, at(2)).await;
    assert!(matches!(wrong, Err(RefreshError::Envelope(_))), "{wrong:?}");
}

/// Somebody has renamed a table. The new refresh token must survive until it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_table_does_not_stop_the_shutdown() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    in_a_minute(async {
        let cluster = Cluster::new(&store).await;
        let gate = cluster.hold();
        let caller = cluster.ask(0, 3700).await;
        gate.arrived.notified().await;
        db.sql("ALTER TABLE refresh_token_uses RENAME TO elsewhere")
            .await;
        gate.open.notify_one();
        let access = caller.await.expect("task");
        let Err(RefreshError::Store(error)) = access else {
            panic!("expected an error of the store, got {access:?}");
        };
        assert!(matches!(*error, StoreError::Backend(_)), "{error:?}");
        let drained = cluster.replicas[0].drain(LONG).await;
        assert_eq!((drained.unstored.len(), drained.unfinished.len()), (1, 0));

        db.sql("ALTER TABLE elsewhere RENAME TO refresh_token_uses")
            .await;
        let resumed = cluster.replicas[1].resume(&drained.unstored[0], at(3800));
        let resumed = resumed.await.expect("resume");
        assert_eq!(resumed, FinishRefresh::Stored { version: 2 });
        check(cluster.access(1, "a", 3801).await, 2);
    })
    .await;
}

/// A newer version of the gateway runs beside this one, and has stored something new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_of_a_newer_version_does_not_stop_the_others() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    in_a_minute(async {
        let id = unique("newer");
        oauth_pool(&*store, Strategy::Priority, &["a", &id, "z"]).await;
        let config = RefreshConfig {
            page: 1,
            ..RefreshConfig::default()
        };
        let cluster = Cluster::on(&store, Provider::default(), config);
        for id in ["a", &id, "z"] {
            cluster.sign_in(id, 1, 0).await;
        }
        db.sql(&format!(
            "UPDATE accounts SET provider = 'future' WHERE id = '{id}'"
        ))
        .await;
        let replica = &cluster.replicas[0];
        replica.refresh_due(at(3700)).await.expect("refresh");
        for id in ["a", "z"] {
            assert_eq!(cluster.version(id).await, 2, "{id}");
        }
        assert_eq!(cluster.calls(), 2);
        let logs = logs();
        assert!(logs
            .lines()
            .any(|l| l.contains("a login is skipped") && l.contains(&id)));
        let resealed = replica.reseal().await.expect("reseal");
        assert_eq!((resealed.resealed, resealed.left), (0, vec![id]));
    })
    .await;
}
