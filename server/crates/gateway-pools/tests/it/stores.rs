//! Rules that every store must follow.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, ProviderKind};
use gateway_pools::{
    Account, AccountRef, AccountState, BeginRefresh, Binding, BlockReason, Cooldown,
    CooldownPolicy, Failure, FailureKind, FinishRefresh, InMemoryPoolStore, Pool, PostgresLimits,
    PostgresPoolStore, QuotaLimit, QuotaReading, QuotaUse, QuotaWindow, RefreshResult,
    RefreshStart, RefreshTicket, SealedCredentials, SessionKey, StoredCredentials, Strategy,
    WindowKind,
};
use gateway_store::{PostgresOptions, StoreError};

use crate::common::{
    at, connect, in_a_minute, oauth_account, oauth_pool, owner, stored, together, Database, Store,
};

on_every_store!(
    pools_and_accounts_are_kept,
    wrong_input_changes_nothing,
    every_name_can_be_stored,
    failures_rest_an_account_or_one_model,
    every_reason_has_a_rest_of_its_own,
    a_state_has_only_what_counts_for_the_model,
    parallel_failures_are_one_incident,
    cooldowns_without_effect_are_deleted,
    a_success_forgets_only_older_failures,
    new_credentials_end_the_rest_of_the_old_ones,
    the_latest_reading_counts,
    limits_count_tokens,
    parallel_counts_add_up,
    a_session_has_one_account,
    parallel_binds_agree,
    a_deleted_account_leaves_nothing,
    reports_for_a_deleted_account_do_nothing,
    a_late_report_does_not_reach_a_new_account,
    a_usage_report_counts_whole_or_not_at_all,
    parallel_usage_reports_do_not_block_each_other,
    a_late_renewal_does_not_shorten_a_session,
    turns_go_around,
    credentials_have_versions,
    only_one_replica_refreshes,
    refresh_failures_are_kept,
    a_new_login_beats_a_running_refresh,
    a_used_token_never_comes_back,
    a_token_in_flight_comes_back_only_to_its_login,
    a_token_outlives_its_account,
    an_import_never_overtakes_a_refresh,
    an_old_refresh_cannot_report_again,
    no_history_sends_a_token_twice,
    a_new_account_with_an_old_id_is_another_account,
    a_new_envelope_changes_nothing_else,
    a_refresh_token_belongs_to_one_account,
    expiring_lists_logins_that_can_be_refreshed,
    logins_come_in_pages,
);

type TestStore = Arc<dyn Store>;

/// All models that these tests use.
const MODELS: [&str; 6] = ["haiku", "m1", "m2", "newer", "old", "opus"];

/// The state of an account for a request without a model.
async fn account(store: &TestStore, id: &str) -> AccountState {
    account_for(store, id, None).await
}

async fn account_for(store: &TestStore, id: &str, model: Option<&str>) -> AccountState {
    let state = store.pool_state("p", model, at(0)).await.expect("state");
    let accounts = state.expect("pool").accounts;
    let found = accounts.into_iter().find(|a| a.account.id == id);
    found.expect("account")
}

/// A failure of a request that the account with this id has served.
async fn failure(
    store: &TestStore,
    id: &str,
    model: Option<&str>,
    kind: FailureKind,
    sent: i64,
) -> Failure {
    Failure {
        account: owner(&**store, id).await,
        model: model.map(str::to_string),
        kind,
        retry_at: None,
        sent_at: at(sent),
    }
}

/// Records a failure of a request that was sent one second before.
async fn fail(store: &TestStore, id: &str, model: Option<&str>, kind: FailureKind, now: i64) {
    let recorded = store
        .record_failure(
            &failure(store, id, model, kind, now - 1).await,
            &CooldownPolicy::default(),
            at(now),
        )
        .await
        .expect("failure");
    assert!(recorded.is_some());
}

async fn add_tokens(
    store: &TestStore,
    id: &str,
    model: Option<&str>,
    tokens: i64,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let account = owner(&**store, id).await;
    store.record_usage(&account, model, tokens, &[], now).await
}

async fn record_readings(
    store: &TestStore,
    id: &str,
    readings: &[QuotaReading],
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let account = owner(&**store, id).await;
    store.record_usage(&account, None, 0, readings, now).await
}

/// Models that rest, in order. The whole account is `*`.
async fn resting(store: &TestStore, id: &str) -> Vec<String> {
    let mut resting = BTreeSet::new();
    for model in MODELS {
        let cooldowns = account_for(store, id, Some(model)).await.cooldowns;
        resting.extend(cooldowns.into_iter().map(|c| c.model.unwrap_or("*".into())));
    }
    resting.into_iter().collect()
}

fn window<'a>(
    state: &'a AccountState,
    kind: WindowKind,
    model: Option<&str>,
    counted: bool,
) -> Option<&'a QuotaWindow> {
    state.windows.iter().find(|w| {
        w.kind == kind
            && w.model.as_deref() == model
            && matches!(w.usage, QuotaUse::Counted { .. }) == counted
    })
}

fn sealed(token: &str) -> SealedCredentials {
    SealedCredentials {
        kind: CredentialKind::OAuth,
        envelope: token.as_bytes().to_vec(),
        expires_at: Some(at(3600)),
        refresh_fingerprint: Some(token.to_string()),
    }
}

fn renewed(token: &str) -> RefreshResult {
    RefreshResult::Renewed(sealed(token))
}

fn not_used(retry: i64) -> RefreshResult {
    RefreshResult::NotUsed {
        code: "http_429".to_string(),
        retry_at: at(retry),
    }
}

fn lost(reason: BlockReason) -> RefreshResult {
    RefreshResult::Lost {
        code: "invalid_grant".to_string(),
        reason,
    }
}

/// The credentials of one account, as the replicas use them. A token is its own fingerprint.
#[derive(Clone)]
struct Login {
    store: TestStore,
    owner: AccountRef,
}

impl Login {
    async fn of(store: &TestStore, id: &str) -> Self {
        Self {
            store: store.clone(),
            owner: owner(&**store, id).await,
        }
    }

    async fn put(&self, token: &str, now: i64) -> Result<i64, StoreError> {
        let sealed = sealed(token);
        self.store
            .put_credentials(&self.owner, &sealed, at(now))
            .await
    }

    async fn read(&self) -> StoredCredentials {
        let found = self.store.credentials(&self.owner).await.expect("read");
        found.expect("credentials")
    }

    fn start(&self, attempt: &str, replaces: i64, token: &str) -> RefreshStart {
        RefreshStart {
            account: self.owner.clone(),
            attempt_id: attempt.to_string(),
            holder: "replica".to_string(),
            replaces,
            fingerprint: token.to_string(),
            lease: Duration::from_secs(60),
            reusable_token: false,
        }
    }

    async fn begin(&self, attempt: &str, replaces: i64, token: &str, now: i64) -> BeginRefresh {
        let start = self.start(attempt, replaces, token);
        let begun = self.store.begin_refresh(&start, at(now)).await;
        begun.expect("begin")
    }

    /// Takes the lock for the login that is stored now.
    async fn go(&self, attempt: &str, now: i64) -> RefreshTicket {
        let login = self.read().await;
        let token = login.sealed.refresh_fingerprint.expect("a refresh token");
        match self.begin(attempt, login.version, &token, now).await {
            BeginRefresh::Go(ticket) => ticket,
            other => panic!("expected Go, got {other:?}"),
        }
    }

    async fn finish(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: i64,
    ) -> FinishRefresh {
        let finished = self.store.finish_refresh(ticket, result, at(now)).await;
        finished.expect("finish")
    }
}

fn is_invalid<T>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::InvalidInput(_)))
}

#[track_caller]
fn check_conflict<T: std::fmt::Debug>(result: Result<T, StoreError>) {
    assert!(matches!(result, Err(StoreError::Conflict(_))), "{result:?}");
}

async fn pools_and_accounts_are_kept(store: TestStore) {
    assert_eq!(
        store.pool_state("p", None, at(0)).await.expect("state"),
        None
    );
    let mut pool = Pool::new("p", ProviderKind::OpenAi, Strategy::LeastUsed);
    pool.reserve_threshold_pct = Some(90);
    store.put_pool(&pool, at(0)).await.expect("pool");
    let state = store
        .pool_state("p", None, at(0))
        .await
        .expect("state")
        .expect("pool");
    assert_eq!((state.pool, state.accounts.len()), (pool.clone(), 0));

    let mut b = Account::new("b", "p", ProviderKind::OpenAi, CredentialKind::ApiKey);
    b.engine = Some("sdk".to_string());
    b.priority = -3;
    b.weight = u16::MAX;
    b.min_remaining_pct = Some(99);
    b.enabled = false;
    b.tags = BTreeSet::from(["eu".to_string(), "team/x".to_string()]);
    let mut a = Account::new("a", "p", ProviderKind::OpenAi, CredentialKind::ApiKey);
    assert_eq!(store.account("a").await.expect("read"), None);
    for account in [&mut b, &mut a] {
        let new = store.put_account(account, at(0)).await.expect("account");
        account.uid = new.uid.clone();
        assert!(new.uid.is_some());
        assert_eq!(new, *account);
        assert_eq!(stored(&*store, &new.id).await, new);
    }
    assert_ne!(a.uid, b.uid);
    b.weight = 2;
    b.min_remaining_pct = None;
    store.put_account(&b, at(1)).await.expect("change");
    pool.strategy = Strategy::RoundRobin;
    pool.reserve_threshold_pct = None;
    store.put_pool(&pool, at(1)).await.expect("change");

    let state = store
        .pool_state("p", None, at(0))
        .await
        .expect("state")
        .expect("pool");
    let accounts: Vec<Account> = state.accounts.into_iter().map(|a| a.account).collect();
    assert_eq!((state.pool, accounts), (pool, vec![a, b.clone()]));

    let other = Pool::new("q", ProviderKind::OpenAi, Strategy::Priority);
    store.put_pool(&other, at(2)).await.expect("pool");
    b.pool = "q".to_string();
    store.put_account(&b, at(2)).await.expect("move");
    for (pool, id) in [("p", "a"), ("q", "b")] {
        let state = store
            .pool_state(pool, None, at(0))
            .await
            .expect("state")
            .expect("pool");
        let ids: Vec<&str> = state
            .accounts
            .iter()
            .map(|a| a.account.id.as_str())
            .collect();
        assert_eq!(ids, [id]);
    }
}

async fn wrong_input_changes_nothing(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let before = account(&store, "a").await;

    let mut elsewhere = oauth_account("b");
    elsewhere.pool = "nowhere".to_string();
    assert!(is_invalid(store.put_account(&elsewhere, at(1)).await));
    let mut light = oauth_account("a");
    light.weight = 0;
    assert!(is_invalid(store.put_account(&light, at(1)).await));
    let nameless = Pool::new("", ProviderKind::OpenAi, Strategy::Priority);
    assert!(is_invalid(store.put_pool(&nameless, at(1)).await));

    // Provider and auth class are fixed, because the stored credentials depend on them.
    let mut key = oauth_account("a");
    key.auth_class = CredentialKind::ApiKey;
    let mut openai = oauth_account("a");
    openai.provider = ProviderKind::OpenAi;
    // An account that was read before it was deleted has a uid.
    let mut deleted = oauth_account("b");
    deleted.uid = Some("deleted".to_string());
    for changed in [key, openai, deleted] {
        check_conflict(store.put_account(&changed, at(1)).await);
    }

    let bad_model = failure(&store, "a", Some("two words"), FailureKind::RateLimited, 0).await;
    let policy = CooldownPolicy::default();
    assert!(is_invalid(
        store.record_failure(&bad_model, &policy, at(1)).await
    ));
    assert!(is_invalid(
        store
            .record_success(&owner(&*store, "a").await, Some(""), at(1))
            .await
    ));
    assert!(is_invalid(add_tokens(&store, "a", None, -1, at(1)).await));
    let reading = QuotaReading {
        kind: WindowKind::Daily,
        model: None,
        used_pct: f64::NAN,
        resets_at: None,
    };
    assert!(is_invalid(
        record_readings(&store, "a", &[reading], at(1)).await
    ));
    let mut limit = QuotaLimit {
        kind: WindowKind::Daily,
        model: None,
        limit_tokens: Some(0),
    };
    assert!(is_invalid(store.set_limit("a", &limit).await));
    limit.limit_tokens = Some(1);
    assert!(is_invalid(store.set_limit("nobody", &limit).await));

    let mut key = sealed("t1");
    key.kind = CredentialKind::ApiKey;
    let mut a = Login::of(&store, "a").await;
    let wrong_kind = store.put_credentials(&a.owner, &key, at(1)).await;
    assert!(is_invalid(wrong_kind));
    a.owner.id = "nobody".to_string();
    check_conflict(a.put("t1", 1).await);

    assert_eq!(account(&store, "a").await, before);
}

/// The names in Rust and the checks in SQL must match.
async fn every_name_can_be_stored(store: TestStore) {
    use CredentialKind::{AiCloudSso, ApiKey, Local, None as NoCredential, OAuth};
    let providers = [
        ProviderKind::OpenAi,
        ProviderKind::Anthropic,
        ProviderKind::Gemini,
        ProviderKind::Bedrock,
        ProviderKind::VertexAi,
        ProviderKind::CloudflareAiGateway,
        ProviderKind::Xai,
        ProviderKind::Zai,
        ProviderKind::OpenCode,
        ProviderKind::SubQ,
        ProviderKind::LocalLlm,
        ProviderKind::Basalt,
        ProviderKind::Deepgram,
        ProviderKind::ElevenLabs,
    ];
    for provider in providers {
        let pool = Pool::new(provider.as_str(), provider, Strategy::Priority);
        store.put_pool(&pool, at(0)).await.expect("pool");
        for auth_class in [ApiKey, AiCloudSso, Local, NoCredential, OAuth] {
            let id = format!("{}-{}", provider.as_str(), auth_class.as_str());
            let account = Account::new(id, provider.as_str(), provider, auth_class);
            store.put_account(&account, at(0)).await.expect("account");
        }
        let state = store
            .pool_state(provider.as_str(), None, at(0))
            .await
            .expect("state");
        let state = state.expect("pool");
        assert_eq!((state.pool, state.accounts.len()), (pool, 5));
        assert!(state
            .accounts
            .iter()
            .all(|a| a.account.provider == provider));
    }

    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    use FailureKind::{QuotaExhausted, RateLimited, ServerError, Unauthorized};
    for kind in [RateLimited, QuotaExhausted, ServerError, Unauthorized] {
        fail(&store, "a", None, kind, 1).await;
    }
    assert_eq!(account(&store, "a").await.cooldowns.len(), 4);

    use WindowKind::{Daily, FiveHour, Monthly, Weekly};
    for kind in [FiveHour, Daily, Weekly, Monthly] {
        let limit = QuotaLimit {
            kind,
            model: None,
            limit_tokens: Some(10),
        };
        store.set_limit("a", &limit).await.expect("limit");
        let reading = QuotaReading {
            kind,
            model: None,
            used_pct: 1.5,
            resets_at: None,
        };
        record_readings(&store, "a", &[reading], at(0))
            .await
            .expect("reading");
    }
    let state = account(&store, "a").await;
    for kind in [FiveHour, Daily, Weekly, Monthly] {
        assert!(window(&state, kind, None, true).is_some());
        assert!(window(&state, kind, None, false).is_some());
    }
}

async fn failures_rest_an_account_or_one_model(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let policy = CooldownPolicy::default();
    let mut first = failure(&store, "a", Some("Opus"), FailureKind::RateLimited, 0).await;
    first.retry_at = Some(at(30));
    let recorded = store
        .record_failure(&first, &policy, at(1))
        .await
        .expect("failure");
    let opus = Cooldown {
        model: Some("opus".to_string()),
        reason: FailureKind::RateLimited,
        until: at(30),
        failures: 1,
        last_failure_at: at(1),
    };
    assert_eq!(recorded, Some(opus.clone()));
    fail(&store, "a", None, FailureKind::ServerError, 2).await;

    let again = failure(&store, "a", Some("OPUS"), FailureKind::RateLimited, 31).await;
    let recorded = store
        .record_failure(&again, &policy, at(32))
        .await
        .expect("failure");
    let twice = Cooldown {
        until: at(32 + 30),
        failures: 2,
        last_failure_at: at(32),
        ..opus
    };
    assert_eq!(recorded, Some(twice.clone()));

    let state = account_for(&store, "a", Some("Opus")).await;
    assert_eq!(state.cooldowns.len(), 2);
    assert!(state.cooldowns.contains(&twice));
    assert_eq!(resting(&store, "a").await, ["*", "opus"]);
    assert!(resting(&store, "b").await.is_empty());
}

/// A server error says nothing about a rest that the provider asked for.
async fn every_reason_has_a_rest_of_its_own(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let policy = CooldownPolicy::default();
    let mut limited = failure(&store, "a", None, FailureKind::RateLimited, 0).await;
    limited.retry_at = Some(at(15));
    let recorded = store.record_failure(&limited, &policy, at(0)).await;
    assert_eq!(recorded.expect("failure").expect("a rest").until, at(15));

    let error = failure(&store, "a", None, FailureKind::ServerError, 13).await;
    let recorded = store.record_failure(&error, &policy, at(14)).await;
    let recorded = recorded.expect("failure").expect("a rest");
    assert_eq!(
        (recorded.reason, recorded.until, recorded.failures),
        (FailureKind::ServerError, at(14 + 2), 1)
    );
    let mut rests: Vec<_> = account(&store, "a")
        .await
        .cooldowns
        .into_iter()
        .map(|c| (c.reason.as_str(), c.until))
        .collect();
    rests.sort();
    assert_eq!(rests, [("rate_limited", at(15)), ("server_error", at(16))]);
}

async fn a_state_has_only_what_counts_for_the_model(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    for model in [None, Some("opus"), Some("haiku")] {
        fail(&store, "a", model, FailureKind::RateLimited, 1).await;
        let limit = QuotaLimit {
            kind: WindowKind::Daily,
            model: model.map(str::to_string),
            limit_tokens: Some(5),
        };
        store.set_limit("a", &limit).await.expect("limit");
    }
    let all = "*".to_string();
    for (asked, models) in [
        (None, vec![&*all]),
        (Some("Opus"), vec!["*", "opus"]),
        (Some("other"), vec!["*"]),
        (Some("no model has this name"), vec!["*"]),
    ] {
        let state = account_for(&store, "a", asked).await;
        let names = |models: Vec<Option<String>>| {
            let mut names: Vec<String> = models
                .into_iter()
                .map(|model| model.unwrap_or(all.clone()))
                .collect();
            names.sort();
            names
        };
        let cooldowns = state.cooldowns.into_iter().map(|c| c.model).collect();
        assert_eq!(names(cooldowns), models, "{asked:?}");
        let windows = state.windows.into_iter().map(|w| w.model).collect();
        assert_eq!(names(windows), models, "{asked:?}");
    }
}

async fn parallel_failures_are_one_incident(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let policy = CooldownPolicy::default();
    for (now, expected) in [(5, 1), (9001, 2)] {
        let limited = failure(&store, "a", None, FailureKind::RateLimited, now - 1).await;
        let results = together(30, |i| {
            let (store, policy) = (store.clone(), policy.clone());
            let mut failure = limited.clone();
            // One of them knows how long the limit lasts. The others must not cut that short.
            failure.retry_at = (i == 7).then(|| at(now + 8995));
            async move { store.record_failure(&failure, &policy, at(now)).await }
        })
        .await;
        for cooldown in results {
            let cooldown = cooldown.expect("failure").expect("cooldown");
            assert_eq!(cooldown.failures, expected);
        }
        assert_eq!(
            account(&store, "a").await.cooldowns[0].until,
            at(now + 8995)
        );
    }
}

async fn cooldowns_without_effect_are_deleted(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    fail(&store, "a", Some("old"), FailureKind::RateLimited, 0).await;
    fail(&store, "a", Some("newer"), FailureKind::RateLimited, 200).await;
    // "old" rested until 15, and its failure is forgiven five minutes later.
    fail(&store, "a", Some("m1"), FailureKind::RateLimited, 314).await;
    assert_eq!(resting(&store, "a").await, ["m1", "newer", "old"]);
    fail(&store, "a", Some("m2"), FailureKind::RateLimited, 315).await;
    assert_eq!(resting(&store, "a").await, ["m1", "m2", "newer"]);
}

async fn a_success_forgets_only_older_failures(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    for model in [None, Some("opus"), Some("haiku")] {
        fail(&store, "a", model, FailureKind::RateLimited, 10).await;
    }
    // This request was sent before the failures.
    store
        .record_success(&owner(&*store, "a").await, Some("opus"), at(10))
        .await
        .expect("success");
    assert_eq!(resting(&store, "a").await, ["*", "haiku", "opus"]);
    // This one was sent after them. It says nothing about the other model.
    store
        .record_success(&owner(&*store, "a").await, Some("Opus"), at(11))
        .await
        .expect("success");
    assert_eq!(resting(&store, "a").await, ["haiku"]);
    store
        .record_success(&owner(&*store, "a").await, None, at(11))
        .await
        .expect("success");
    assert_eq!(resting(&store, "a").await, ["haiku"]);
}

async fn new_credentials_end_the_rest_of_the_old_ones(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    fail(&store, "a", None, FailureKind::Unauthorized, 5).await;
    fail(&store, "a", Some("opus"), FailureKind::Unauthorized, 5).await;
    fail(&store, "a", Some("haiku"), FailureKind::RateLimited, 5).await;

    let ticket = a.go("x", 6).await;
    a.finish(&ticket, &renewed("t2"), 10).await;
    assert_eq!(resting(&store, "a").await, ["haiku"]);

    // This request still used the old access token.
    let late = failure(&store, "a", None, FailureKind::Unauthorized, 9).await;
    let policy = CooldownPolicy::default();
    let recorded = store
        .record_failure(&late, &policy, at(11))
        .await
        .expect("failure");
    assert_eq!(recorded, None);
    // Other failures say something about the account, whatever the credentials are.
    let limited = failure(&store, "a", None, FailureKind::RateLimited, 9).await;
    let recorded = store
        .record_failure(&limited, &policy, at(11))
        .await
        .expect("failure");
    assert!(recorded.is_some());

    fail(&store, "a", Some("opus"), FailureKind::Unauthorized, 12).await;
    a.put("t3", 20).await.expect("login");
    assert_eq!(resting(&store, "a").await, ["*", "haiku"]);
}

async fn the_latest_reading_counts(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let reading = |model: Option<&str>, used_pct, resets: Option<i64>| QuotaReading {
        kind: WindowKind::Weekly,
        model: model.map(str::to_string),
        used_pct,
        resets_at: resets.map(at),
    };
    let both = [
        reading(None, 40.0, Some(900)),
        reading(Some("Opus"), 101.5, None),
    ];
    record_readings(&store, "a", &both, at(10))
        .await
        .expect("readings");
    // It arrives late.
    let old = [reading(None, 39.0, Some(900))];
    record_readings(&store, "a", &old, at(9))
        .await
        .expect("readings");
    record_readings(&store, "a", &[], at(11))
        .await
        .expect("no readings");

    let state = account_for(&store, "a", Some("opus")).await;
    let all = window(&state, WindowKind::Weekly, None, false).expect("window");
    let usage = QuotaUse::Reported {
        used_pct: 40.0,
        read_at: at(10),
    };
    assert_eq!((all.usage, all.resets_at), (usage, Some(at(900))));
    let opus = window(&state, WindowKind::Weekly, Some("opus"), false).expect("window");
    assert_eq!((opus.used_pct(at(11)), opus.resets_at), (101.5, None));

    let new = [reading(None, 1.0, None)];
    record_readings(&store, "a", &new, at(12))
        .await
        .expect("readings");
    let state = account_for(&store, "a", Some("opus")).await;
    let all = window(&state, WindowKind::Weekly, None, false).expect("window");
    assert_eq!((all.used_pct(at(12)), all.resets_at), (1.0, None));
    assert_eq!(state.windows.len(), 2);
}

async fn limits_count_tokens(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let limit = |kind, model: Option<&str>, limit_tokens| QuotaLimit {
        kind,
        model: model.map(str::to_string),
        limit_tokens,
    };
    let daily = limit(WindowKind::Daily, None, Some(100));
    store.set_limit("a", &daily).await.expect("limit");
    let opus = limit(WindowKind::FiveHour, Some("Opus"), Some(50));
    store.set_limit("a", &opus).await.expect("limit");

    let used = |now: i64| {
        let store = store.clone();
        async move {
            let state = account_for(&store, "a", Some("opus")).await;
            let pct = |kind, model| window(&state, kind, model, true).map(|w| w.used_pct(at(now)));
            (
                pct(WindowKind::Daily, None),
                pct(WindowKind::FiveHour, Some("opus")),
            )
        }
    };
    assert_eq!(used(0).await, (Some(0.0), Some(0.0)));
    add_tokens(&store, "a", Some("opus"), 10, at(0))
        .await
        .expect("tokens");
    add_tokens(&store, "a", Some("haiku"), 5, at(1))
        .await
        .expect("tokens");
    add_tokens(&store, "a", None, 5, at(2))
        .await
        .expect("tokens");
    assert_eq!(used(3).await, (Some(20.0), Some(20.0)));

    // A new limit keeps the count, and a reading of the provider is kept beside it.
    let half = limit(WindowKind::Daily, None, Some(50));
    store.set_limit("a", &half).await.expect("limit");
    let reading = QuotaReading {
        kind: WindowKind::Daily,
        model: None,
        used_pct: 7.0,
        resets_at: None,
    };
    record_readings(&store, "a", &[reading], at(3))
        .await
        .expect("reading");
    assert_eq!(used(4).await, (Some(40.0), Some(20.0)));

    // Five hours after the first use, and midnight in Bangkok (nine hours after the start).
    let (five_hours, midnight) = (5 * 3600, 9 * 3600);
    assert_eq!(used(five_hours - 1).await, (Some(40.0), Some(20.0)));
    assert_eq!(used(five_hours).await, (Some(40.0), Some(0.0)));
    add_tokens(&store, "a", Some("opus"), 1, at(five_hours))
        .await
        .expect("tokens");
    assert_eq!(used(five_hours).await, (Some(42.0), Some(2.0)));
    assert_eq!(used(midnight).await, (Some(0.0), Some(2.0)));
    add_tokens(&store, "a", None, i64::MAX, at(midnight))
        .await
        .expect("tokens");
    add_tokens(&store, "a", None, i64::MAX, at(midnight))
        .await
        .expect("no overflow");
    assert!(used(midnight).await.0.expect("window") > 100.0);

    let none = limit(WindowKind::Daily, None, None);
    store.set_limit("a", &none).await.expect("no limit");
    assert_eq!(used(midnight).await, (None, Some(2.0)));
    let state = account_for(&store, "a", Some("opus")).await;
    assert_eq!(state.windows.len(), 2);
}

async fn parallel_counts_add_up(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    for (kind, model) in [
        (WindowKind::Weekly, None),
        (WindowKind::Daily, Some("opus".to_string())),
        (WindowKind::FiveHour, None),
    ] {
        let limit = QuotaLimit {
            kind,
            model,
            limit_tokens: Some(1000),
        };
        store.set_limit("a", &limit).await.expect("limit");
    }
    together(40, |i| {
        let store = store.clone();
        async move {
            let model = (i % 2 == 0).then_some("opus");
            add_tokens(&store, "a", model, 5, at(1))
                .await
                .expect("tokens");
        }
    })
    .await;
    let state = account_for(&store, "a", Some("opus")).await;
    let used = |kind, model| window(&state, kind, model, true).map(|w| w.used_pct(at(1)));
    assert_eq!(used(WindowKind::Weekly, None), Some(20.0));
    assert_eq!(used(WindowKind::FiveHour, None), Some(20.0));
    assert_eq!(used(WindowKind::Daily, Some("opus")), Some(10.0));
}

fn to(id: &str, expires: i64) -> Binding {
    Binding {
        account_id: id.to_string(),
        expires_at: at(expires),
    }
}

async fn a_session_has_one_account(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let key = SessionKey::new("p", "app", "s");
    let bind = |from: Option<&'static str>, to: Binding, now: i64| {
        let (store, key) = (store.clone(), key.clone());
        async move { store.bind(&key, from, &to, at(now)).await.expect("bind") }
    };
    assert_eq!(store.binding(&key, at(0)).await.expect("binding"), None);
    assert_eq!(bind(None, to("a", 100), 0).await, to("a", 100));
    assert_eq!(
        store.binding(&key, at(99)).await.expect("binding"),
        Some(to("a", 100))
    );
    assert_eq!(store.binding(&key, at(100)).await.expect("binding"), None);

    assert_eq!(
        bind(None, to("b", 200), 1).await,
        to("a", 100),
        "it is taken"
    );
    assert_eq!(
        bind(None, to("a", 150), 2).await,
        to("a", 150),
        "it is renewed"
    );
    assert_eq!(
        bind(Some("a"), to("b", 200), 3).await,
        to("b", 200),
        "it moves"
    );
    assert_eq!(
        bind(Some("a"), to("a", 300), 4).await,
        to("b", 200),
        "it has moved"
    );
    assert_eq!(
        bind(None, to("a", 300), 200).await,
        to("a", 300),
        "it had ended"
    );
    let nobody = store
        .bind(&key, Some("a"), &to("nobody", 400), at(201))
        .await;
    assert!(is_invalid(nobody));
    // The session has an account, so the unknown one does not matter.
    let kept = bind(None, to("nobody", 400), 201).await;
    assert_eq!(kept, to("a", 300));

    let other = SessionKey::new("p", "other-app", "s");
    assert_eq!(store.binding(&other, at(0)).await.expect("binding"), None);
    store
        .bind(&other, None, &to("b", 250), at(0))
        .await
        .expect("bind");
    assert_eq!(store.purge(at(250)).await.expect("purge"), 1);
    assert_eq!(store.binding(&other, at(0)).await.expect("binding"), None);
    assert_eq!(
        store.binding(&key, at(0)).await.expect("binding"),
        Some(to("a", 300))
    );
}

async fn parallel_binds_agree(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b", "c", "d"]).await;
    let key = SessionKey::new("p", "app", "s");
    // Every replica wants another account. All must end on the same one.
    let bind_all = |from: Option<String>, targets: [&'static str; 3], now: i64| {
        let (store, key) = (store.clone(), key.clone());
        together(24, move |i| {
            let (store, key, from) = (store.clone(), key.clone(), from.clone());
            let to = to(targets[i % 3], now + 100);
            async move {
                let bound = store.bind(&key, from.as_deref(), &to, at(now)).await;
                bound.expect("bind").account_id
            }
        })
    };
    for (from, targets, now) in [
        (None, ["a", "a", "a"], 0),
        (Some("a".to_string()), ["b", "c", "d"], 1),
        (None, ["b", "c", "d"], 101),
    ] {
        let bound = bind_all(from, targets, now).await;
        let last = store.binding(&key, at(now)).await.expect("binding");
        let last = last.expect("bound").account_id;
        assert!(bound.iter().all(|id| *id == last), "{bound:?} but {last}");
    }
}

async fn a_deleted_account_leaves_nothing(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let new = account(&store, "a").await;
    let key = SessionKey::new("p", "app", "s");
    store
        .bind(&key, None, &to("a", 100), at(0))
        .await
        .expect("bind");
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    a.go("x", 0).await;
    fail(&store, "a", None, FailureKind::RateLimited, 1).await;
    let limit = QuotaLimit {
        kind: WindowKind::Daily,
        model: None,
        limit_tokens: Some(5),
    };
    store.set_limit("a", &limit).await.expect("limit");

    assert!(store.delete_account("a").await.expect("delete"));
    assert!(!store.delete_account("a").await.expect("delete"));
    assert_eq!(store.binding(&key, at(1)).await.expect("binding"), None);
    assert_eq!(store.credentials(&a.owner).await.expect("read"), None);
    assert_eq!(store.account("a").await.expect("read"), None);
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let mut again = account(&store, "a").await;
    assert_ne!(again.account.uid, new.account.uid);
    again.account.uid = new.account.uid.clone();
    assert_eq!(again, new);
}

async fn reports_for_a_deleted_account_do_nothing(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    let ticket = a.go("x", 0).await;
    let failure = failure(&store, "a", None, FailureKind::RateLimited, 0).await;
    store.delete_account("a").await.expect("delete");

    let policy = CooldownPolicy::default();
    let recorded = store.record_failure(&failure, &policy, at(1)).await;
    assert_eq!(recorded.expect("failure"), None);
    store
        .record_success(&a.owner, None, at(1))
        .await
        .expect("success");
    let reading = QuotaReading {
        kind: WindowKind::Daily,
        model: None,
        used_pct: 1.0,
        resets_at: None,
    };
    store
        .record_usage(&a.owner, None, 5, &[reading], at(1))
        .await
        .expect("usage");
    assert_eq!(a.begin("y", 1, "t1", 1).await, BeginRefresh::Gone);
    let finished = a.finish(&ticket, &renewed("t2"), 1).await;
    assert_eq!(finished, FinishRefresh::Superseded);
}

/// The account of a request is deleted while the request runs, and another one gets its id.
async fn a_late_report_does_not_reach_a_new_account(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let old = owner(&*store, "a").await;
    let limited = failure(&store, "a", None, FailureKind::RateLimited, 0).await;
    let refused = failure(&store, "a", None, FailureKind::Unauthorized, 0).await;
    store.delete_account("a").await.expect("delete");
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let new = owner(&*store, "a").await;
    assert_ne!(new.uid, old.uid);
    let limit = QuotaLimit {
        kind: WindowKind::Daily,
        model: None,
        limit_tokens: Some(10),
    };
    store.set_limit("a", &limit).await.expect("limit");
    fail(&store, "a", Some("opus"), FailureKind::RateLimited, 1).await;
    let before = account_for(&store, "a", Some("opus")).await;

    let full = [QuotaReading {
        kind: WindowKind::Weekly,
        model: None,
        used_pct: 100.0,
        resets_at: None,
    }];
    let policy = CooldownPolicy::default();
    for late in [&limited, &refused] {
        let recorded = store.record_failure(late, &policy, at(2)).await;
        assert_eq!(recorded.expect("failure"), None);
    }
    let used = store.record_usage(&old, None, 10, &full, at(2)).await;
    used.expect("usage");
    let done = store.record_success(&old, Some("opus"), at(9)).await;
    done.expect("success");
    assert_eq!(account_for(&store, "a", Some("opus")).await, before);

    // The same reports count when they are about the new account.
    let limited = Failure {
        account: new.clone(),
        ..limited
    };
    let recorded = store.record_failure(&limited, &policy, at(2)).await;
    assert!(recorded.expect("failure").is_some());
    let used = store.record_usage(&new, None, 10, &full, at(2)).await;
    used.expect("usage");
    let state = account(&store, "a").await;
    for counted in [true, false] {
        let kind = [WindowKind::Weekly, WindowKind::Daily][usize::from(counted)];
        let window = window(&state, kind, None, counted).expect("window");
        assert_eq!(window.used_pct(at(3)), 100.0);
    }
    let done = store.record_success(&new, Some("opus"), at(9)).await;
    done.expect("success");
    assert!(resting(&store, "a").await.is_empty());
}

/// Whoever gets an error reports again. Nothing may count twice then.
async fn a_usage_report_counts_whole_or_not_at_all(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = owner(&*store, "a").await;
    let limit = QuotaLimit {
        kind: WindowKind::Daily,
        model: None,
        limit_tokens: Some(100),
    };
    store.set_limit("a", &limit).await.expect("limit");
    let before = account(&store, "a").await;
    let reading = |used_pct, model: Option<&str>| QuotaReading {
        kind: WindowKind::Weekly,
        model: model.map(str::to_string),
        used_pct,
        resets_at: None,
    };
    let good = reading(30.0, None);
    for bad in [
        reading(f64::NAN, None),
        reading(-1.0, None),
        reading(30.0, Some("two words")),
    ] {
        let readings = [good.clone(), bad];
        let refused = store.record_usage(&a, None, 10, &readings, at(1)).await;
        assert!(is_invalid(refused));
        assert_eq!(account(&store, "a").await, before);
    }
    let refused = store
        .record_usage(
            &a,
            Some("two words"),
            10,
            std::slice::from_ref(&good),
            at(1),
        )
        .await;
    assert!(is_invalid(refused));
    assert_eq!(account(&store, "a").await, before);

    let used = store.record_usage(&a, None, 10, &[good], at(1)).await;
    used.expect("usage");
    let state = account(&store, "a").await;
    let used = |kind, counted| window(&state, kind, None, counted).map(|w| w.used_pct(at(2)));
    assert_eq!(used(WindowKind::Daily, true), Some(10.0));
    assert_eq!(used(WindowKind::Weekly, false), Some(30.0));
}

/// Every report changes many rows in one transaction, and names them in another order.
async fn parallel_usage_reports_do_not_block_each_other(store: TestStore) {
    use WindowKind::{Daily, FiveHour, Monthly, Weekly};
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = owner(&*store, "a").await;
    let kinds = [FiveHour, Daily, Weekly, Monthly];
    for kind in kinds {
        let limit = QuotaLimit {
            kind,
            model: None,
            limit_tokens: Some(1000),
        };
        store.set_limit("a", &limit).await.expect("limit");
    }
    let results = together(40, |i| {
        let (store, a) = (store.clone(), a.clone());
        let mut readings: Vec<_> = kinds
            .into_iter()
            .flat_map(|kind| [None, Some("opus")].map(|model| (kind, model)))
            .map(|(kind, model)| QuotaReading {
                kind,
                model: model.map(str::to_string),
                used_pct: 50.0,
                resets_at: None,
            })
            .collect();
        readings.rotate_left(i % 8);
        if i % 2 == 0 {
            readings.reverse();
        }
        // Reports with tokens wait for each other at the first counted window. The others do not.
        let tokens = if i % 4 == 0 { 20 } else { 0 };
        async move {
            store
                .record_usage(&a, Some("opus"), tokens, &readings, at(1))
                .await
        }
    })
    .await;
    for result in results {
        result.expect("usage");
    }
    let state = account_for(&store, "a", Some("opus")).await;
    assert_eq!(state.windows.len(), 12);
    for kind in kinds {
        let counted = window(&state, kind, None, true).expect("window");
        assert_eq!(counted.used_pct(at(1)), 20.0);
    }
}

/// Two requests of one session renew its binding, and the older one arrives last.
async fn a_late_renewal_does_not_shorten_a_session(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let key = SessionKey::new("p", "app", "s");
    for (from, new, held) in [
        (None, to("a", 100), to("a", 100)),
        (None, to("a", 200), to("a", 200)),
        (None, to("a", 150), to("a", 200)),
        (Some("a"), to("a", 150), to("a", 200)),
        // Another account starts with a time of its own.
        (Some("a"), to("b", 120), to("b", 120)),
    ] {
        let bound = store.bind(&key, from, &new, at(1)).await.expect("bind");
        assert_eq!(bound, held);
        let read = store.binding(&key, at(1)).await.expect("binding");
        assert_eq!(read, Some(held));
    }
}

async fn turns_go_around(store: TestStore) {
    oauth_pool(&*store, Strategy::RoundRobin, &["a", "b", "c", "d"]).await;
    let mut turns = String::new();
    for _ in 0..7 {
        turns += &store
            .take_turn(&["c", "a", "b"])
            .await
            .expect("turn")
            .expect("account");
    }
    assert_eq!(turns, "abcabca");
    let next = store.take_turn(&["a", "d"]).await.expect("turn");
    assert_eq!(next.as_deref(), Some("d"), "it never had a turn");
    assert_eq!(store.take_turn(&[]).await.expect("turn"), None);
    assert_eq!(store.take_turn(&["nobody"]).await.expect("turn"), None);

    let turns = together(60, |_| {
        let store = store.clone();
        async move { store.take_turn(&["a", "b", "c"]).await.expect("turn") }
    })
    .await;
    for id in ["a", "b", "c"] {
        let own = turns.iter().filter(|t| t.as_deref() == Some(id)).count();
        assert!(own >= 5, "{id} had {own} of 60 turns");
    }
}

async fn credentials_have_versions(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    assert_eq!(store.credentials(&a.owner).await.expect("read"), None);
    assert!(!account(&store, "a").await.login.stored);

    assert_eq!(a.put("t1", 5).await.expect("login"), 1);
    let login = a.read().await;
    assert_eq!((login.version, login.stored_at), (1, at(5)));
    assert_eq!((login.sealed, login.token), (sealed("t1"), None));
    let login = account(&store, "a").await.login;
    assert!(login.stored && login.renewable);
    assert_eq!(login.expires_at, Some(at(3600)));

    let mut endless = sealed("t2");
    endless.expires_at = None;
    endless.refresh_fingerprint = None;
    let version = store.put_credentials(&a.owner, &endless, at(6)).await;
    assert_eq!(version.expect("login"), 2);
    let login = a.read().await;
    assert_eq!((login.sealed, login.stored_at), (endless, at(6)));
    assert_eq!(
        a.begin("x", 2, "t2", 7).await,
        BeginRefresh::NotRenewable,
        "there is nothing to send"
    );
    let login = account(&store, "a").await.login;
    assert!(login.stored && !login.renewable);
    assert_eq!(login.expires_at, None);
}

async fn only_one_replica_refreshes(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    let begin_all = |now: i64| {
        let a = a.clone();
        together(30, move |i| {
            let a = a.clone();
            async move { a.begin(&format!("attempt-{i}"), 1, "t1", now).await }
        })
    };
    let mut ticket = None;
    for answer in begin_all(1).await {
        match answer {
            BeginRefresh::Go(new) => assert_eq!(ticket.replace(new), None, "two replicas go"),
            other => assert_eq!(other, BeginRefresh::Busy),
        }
    }
    let ticket = ticket.expect("one replica goes");
    assert_eq!(ticket.fingerprint, "t1");

    // The lease ends, and the replica has not reported. One caller finds that out, and nobody
    // sends the token.
    let mut answers = begin_all(61).await;
    let holder = "replica".to_string();
    let cut_off = BeginRefresh::CutOff { holder };
    let found = answers.iter().position(|answer| *answer == cut_off);
    answers.remove(found.expect("one caller finds it out"));
    let blocked = BeginRefresh::Blocked(BlockReason::UnknownOutcome);
    assert!(answers.iter().all(|a| *a == blocked), "{answers:?}");

    // It was only slow. It also stores its result again when the answer is lost.
    let results = together(10, |_| {
        let (a, ticket) = (a.clone(), ticket.clone());
        async move { a.finish(&ticket, &renewed("t2"), 62).await }
    })
    .await;
    let stored_once = FinishRefresh::Stored { version: 2 };
    assert!(results.iter().all(|r| *r == stored_once), "{results:?}");
    for answer in begin_all(63).await {
        let BeginRefresh::Newer(newer) = answer else {
            panic!("expected Newer, got {answer:?}");
        };
        assert_eq!((newer.version, newer.sealed), (2, sealed("t2")));
        assert_eq!(newer.refresh.refreshed_at, Some(at(62)));
    }
    a.go("next", 64).await;
}

async fn refresh_failures_are_kept(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    let ticket = a.go("x", 0).await;
    let finished = a.finish(&ticket, &not_used(30), 1).await;
    assert_eq!(finished, FinishRefresh::Recorded);
    let answer = a.begin("y", 1, "t1", 29).await;
    assert_eq!(answer, BeginRefresh::Wait { until: at(30) });
    let login = account(&store, "a").await.login;
    assert_eq!(
        (login.renewable, login.refresh_retry_at),
        (true, Some(at(30)))
    );

    let ticket = a.go("y", 30).await;
    assert_eq!(ticket.failures, 1);
    for _ in 0..2 {
        // The second call comes after a lost answer.
        let finished = a.finish(&ticket, &lost(BlockReason::Rejected), 31).await;
        assert_eq!(finished, FinishRefresh::Recorded);
    }
    let answer = a.begin("z", 1, "t1", 9999).await;
    assert_eq!(answer, BeginRefresh::Blocked(BlockReason::Rejected));
    assert!(!account(&store, "a").await.login.renewable);
    let login = a.read().await;
    assert_eq!((login.refresh.failures, login.refresh.retry_at), (2, None));
    assert_eq!(login.refresh.last_error.as_deref(), Some("invalid_grant"));
    assert_eq!(login.version, 1, "the access token can still be used");

    a.put("t2", 40).await.expect("login");
    assert_eq!(a.go("z", 40).await.failures, 0);
}

async fn a_new_login_beats_a_running_refresh(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    let ticket = a.go("x", 0).await;
    a.put("n1", 1).await.expect("login");
    let finished = a.finish(&ticket, &renewed("t2"), 2).await;
    assert_eq!(finished, FinishRefresh::Superseded);
    let login = a.read().await;
    assert_eq!((login.version, login.sealed), (2, sealed("n1")));
    a.go("y", 3).await;
}

/// An import can bring back a token that was used long ago, also for another account.
async fn a_used_token_never_comes_back(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let (a, b) = (Login::of(&store, "a").await, Login::of(&store, "b").await);
    a.put("t1", 0).await.expect("login");
    b.put("n1", 0).await.expect("login");
    for (now, next) in [(1, "t2"), (2, "t3"), (3, "t4")] {
        let ticket = a.go(next, now).await;
        let finished = a.finish(&ticket, &renewed(next), now).await;
        assert_eq!(finished, FinishRefresh::Stored { version: now + 1 });
    }
    let before = (a.read().await, b.read().await);
    for used in ["t1", "t2", "t3"] {
        check_conflict(a.put(used, 4).await);
        check_conflict(b.put(used, 4).await);
    }
    let after = (a.read().await, b.read().await);
    assert_eq!(after, before, "the logins that work stay");
    a.go("next", 5).await;
}

async fn a_token_in_flight_comes_back_only_to_its_login(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let (a, b) = (Login::of(&store, "a").await, Login::of(&store, "b").await);
    a.put("t1", 0).await.expect("login");
    // One replica has sent the token, and waits for the answer.
    let first = a.go("x", 0).await;
    // The same login is stored again. Nobody else can send its token, and it gets the new one.
    assert_eq!(a.put("t1", 1).await.expect("the same login"), 2);
    assert_eq!(a.begin("y", 2, "t1", 2).await, BeginRefresh::Busy);
    let finished = a.finish(&first, &renewed("t2"), 3).await;
    assert_eq!(finished, FinishRefresh::Stored { version: 3 });

    // This time, another login comes first. Then an import brings the token back.
    let second = a.go("z", 4).await;
    a.put("n1", 5).await.expect("a new login");
    let before = a.read().await;
    check_conflict(a.put("t2", 6).await);
    check_conflict(b.put("t2", 6).await);
    let answer = a.begin("other", 3, "t2", 7).await;
    assert_eq!(answer, BeginRefresh::Newer(before.clone()));
    let finished = a.finish(&second, &renewed("t3"), 8).await;
    assert_eq!(finished, FinishRefresh::Superseded);
    check_conflict(a.put("t2", 9).await);
    assert_eq!(a.read().await, before);
}

async fn a_token_outlives_its_account(store: TestStore) {
    let mut tokens = (1..).map(|n| format!("t{n}"));
    for (result, usable) in [
        (None, false),
        (Some(lost(BlockReason::UnknownOutcome)), false),
        (Some(renewed("next")), false),
        (Some(not_used(5)), true),
    ] {
        for reports_before_the_end in [true, false] {
            oauth_pool(&*store, Strategy::Priority, &["a"]).await;
            let old = Login::of(&store, "a").await;
            let token = tokens.next().expect("token");
            old.put(&token, 0).await.expect("login");
            let ticket = old.go(&token, 0).await;
            if let (true, Some(result)) = (reports_before_the_end, &result) {
                old.finish(&ticket, result, 1).await;
            }
            assert!(store.delete_account("a").await.expect("delete"));
            if let (false, Some(result)) = (reports_before_the_end, &result) {
                let finished = old.finish(&ticket, result, 1).await;
                assert_eq!(finished, FinishRefresh::Superseded);
            }

            oauth_pool(&*store, Strategy::Priority, &["a"]).await;
            let new = Login::of(&store, "a").await;
            let signed_in = new.put(&token, 2).await;
            assert_eq!(signed_in.is_ok(), usable, "{result:?}: {signed_in:?}");
            store.delete_account("a").await.expect("delete");
        }
    }
}

/// The refresh frees the old token for a moment. No import may get it then.
async fn an_import_never_overtakes_a_refresh(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let (a, b) = (Login::of(&store, "a").await, Login::of(&store, "b").await);
    a.put("t0", 0).await.expect("login");
    for round in 0..20 {
        let old = format!("t{round}");
        let new = format!("t{}", round + 1);
        let ticket = a.go(&new, round).await;
        let imports = together(8, |i| {
            let (a, b, ticket) = (a.clone(), b.clone(), ticket.clone());
            let (old, new) = (old.clone(), new.clone());
            async move {
                if i == 0 {
                    a.finish(&ticket, &renewed(&new), round).await;
                    return None;
                }
                Some(b.put(&old, round).await)
            }
        })
        .await;
        for import in imports.into_iter().flatten() {
            check_conflict(import);
        }
    }
    assert_eq!(store.credentials(&b.owner).await.expect("read"), None);
    assert_eq!(a.read().await.version, 21);
}

/// Some providers keep their refresh tokens. Every refresh then has the same one.
async fn an_old_refresh_cannot_report_again(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    let first = a.go("x", 0).await;
    let stored_once = FinishRefresh::Stored { version: 2 };
    for now in [1, 2] {
        // The second call comes after a lost answer.
        assert_eq!(a.finish(&first, &renewed("t1"), now).await, stored_once);
    }

    let second = a.go("y", 3).await;
    let before = a.read().await;
    for result in [renewed("t1"), not_used(9), lost(BlockReason::Rejected)] {
        let finished = a.finish(&first, &result, 4).await;
        assert_eq!(finished, FinishRefresh::Superseded, "{result:?}");
        assert_eq!(a.read().await, before, "{result:?}");
    }
    assert_eq!(a.begin("z", 2, "t1", 5).await, BeginRefresh::Busy);
    let finished = a.finish(&second, &renewed("t1"), 6).await;
    assert_eq!(finished, FinishRefresh::Stored { version: 3 });
    let finished = a.finish(&first, &renewed("t1"), 7).await;
    assert_eq!(finished, FinishRefresh::Superseded);
    assert_eq!(a.read().await.version, 3);
}

/// Logins, imports, refreshes, late reports, and deleted accounts in a random order.
async fn no_history_sends_a_token_twice(store: TestStore) {
    let histories = together(4, |seed| history(store.clone(), seed)).await;
    for (seed, (answers, sent)) in histories.into_iter().enumerate() {
        assert!(sent >= 25, "history {seed} sent only {sent} tokens");
        let refused = answers.iter().filter(|a| a.contains("refused")).count();
        assert!(refused >= 10, "history {seed} had only {refused} refusals");
        // Every store gives the same answers.
        let other: TestStore = Arc::new(InMemoryPoolStore::new());
        let (expected, _) = history(other, seed).await;
        for (step, (answer, expected)) in answers.iter().zip(&expected).enumerate() {
            assert_eq!(answer, expected, "history {seed}, step {step}");
        }
    }
}

/// What the test itself knows about a token that was sent.
struct Sent {
    attempt: String,
    reported: bool,
    /// The provider did not use the token, or it keeps its tokens.
    free: bool,
}

/// Runs one random history. Returns every answer of the store, and how often a token was sent.
async fn history(store: TestStore, seed: usize) -> (Vec<String>, usize) {
    // SplitMix64: every run has the same histories.
    let mut state = seed as u64;
    let mut below = move |n: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    };
    let ids = [format!("{seed}-a"), format!("{seed}-b")];
    oauth_pool(&*store, Strategy::Priority, &[&ids[0], &ids[1]]).await;
    let mut logins = [
        Login::of(&store, &ids[0]).await,
        Login::of(&store, &ids[1]).await,
    ];
    let mut tokens = vec![format!("{seed}-t0")];
    let mut sent: HashMap<String, Sent> = HashMap::new();
    let mut tickets: Vec<(Login, RefreshTicket)> = Vec::new();
    let (mut answers, mut now) = (Vec::new(), 0);
    for step in 0..250 {
        now += below(15) as i64;
        let which = below(2);
        let login = logins[which].clone();
        let stored = store.credentials(&login.owner).await.expect("read");
        let new = format!("{seed}-t{step}");
        answers.push(match below(12) {
            0 => {
                let deleted = store.delete_account(&ids[which]).await;
                assert!(deleted.expect("delete"));
                oauth_pool(&*store, Strategy::Priority, &[&ids[which]]).await;
                logins[which] = Login::of(&store, &ids[which]).await;
                "deleted".to_string()
            }
            1..=3 => {
                let known = tokens[below(tokens.len())].clone();
                let token = if below(2) == 0 { new } else { known };
                tokens.push(token.clone());
                match login.put(&token, now).await {
                    Ok(version) => {
                        let held = stored.as_ref().is_some_and(|stored| {
                            stored.sealed.refresh_fingerprint.as_ref() == Some(&token)
                        });
                        let usable = sent
                            .get(&token)
                            .is_none_or(|sent| sent.free || (held && !sent.reported));
                        assert!(usable, "step {step}: {token} is used up");
                        format!("login {version}")
                    }
                    Err(StoreError::Conflict(_)) => {
                        let after = store.credentials(&login.owner).await.expect("read");
                        assert_eq!(after, stored, "step {step}: a refusal changes nothing");
                        "refused".to_string()
                    }
                    Err(other) => panic!("step {step}: {other:?}"),
                }
            }
            4..=7 => {
                let Some(stored) = stored else { continue };
                let token = stored.sealed.refresh_fingerprint.expect("a token");
                let attempt = format!("{seed}-x{step}");
                match login.begin(&attempt, stored.version, &token, now).await {
                    BeginRefresh::Go(ticket) => {
                        let free = sent.get(&token).is_none_or(|sent| sent.free);
                        assert!(free, "step {step}: {token} is sent twice");
                        let failures = ticket.failures;
                        tickets.push((login, ticket));
                        let (reported, free) = (false, false);
                        sent.insert(
                            token,
                            Sent {
                                attempt,
                                reported,
                                free,
                            },
                        );
                        format!("sent after {failures} failures")
                    }
                    other => format!("refused: {other:?}"),
                }
            }
            _ => {
                if tickets.is_empty() {
                    continue;
                }
                // Most reports are about one of the latest refreshes.
                let any = below(4) == 0;
                let back = below(if any { tickets.len() } else { 2 }).min(tickets.len() - 1);
                let (login, ticket) = tickets[tickets.len() - 1 - back].clone();
                let result = match below(5) {
                    0 | 1 => {
                        tokens.push(new.clone());
                        renewed(&new)
                    }
                    2 => renewed(&ticket.fingerprint),
                    3 => not_used(now + below(30) as i64),
                    _ => lost(BlockReason::UnknownOutcome),
                };
                let last = sent.get_mut(&ticket.fingerprint).expect("it was sent");
                if last.attempt == ticket.attempt_id && !last.reported {
                    last.reported = true;
                    last.free = match &result {
                        RefreshResult::Renewed(sealed) => {
                            sealed.refresh_fingerprint.as_ref() == Some(&ticket.fingerprint)
                        }
                        RefreshResult::NotUsed { .. } => true,
                        RefreshResult::Lost { .. } => false,
                    };
                }
                format!("{:?}", login.finish(&ticket, &result, now).await)
            }
        });
        for login in &logins {
            let stored = store.credentials(&login.owner).await.expect("read");
            answers.push(format!("{stored:?}"));
        }
    }
    (answers, tickets.len())
}

async fn a_new_account_with_an_old_id_is_another_account(store: TestStore) {
    use CredentialKind::{ApiKey, OAuth};
    oauth_pool(&*store, Strategy::Priority, &[]).await;
    let put = |kind: CredentialKind, token: &'static str| {
        let store = store.clone();
        async move {
            let account = Account::new("a", "p", ProviderKind::Anthropic, kind);
            let account = store.put_account(&account, at(0)).await.expect("account");
            let login = Login::of(&store, "a").await;
            let credentials = SealedCredentials {
                kind,
                refresh_fingerprint: (kind == OAuth).then(|| token.to_string()),
                ..sealed(token)
            };
            let version = store.put_credentials(&login.owner, &credentials, at(0));
            assert_eq!(version.await.expect("credentials"), 1);
            (account, login)
        }
    };
    for (old_kind, new_kind, old_token, new_token) in [
        (ApiKey, OAuth, "k1", "t1"),
        (OAuth, ApiKey, "t2", "k2"),
        (OAuth, OAuth, "t3", "t4"),
    ] {
        let (old_account, old) = put(old_kind, old_token).await;
        let ticket = match old_kind {
            OAuth => Some(old.go(old_token, 1).await),
            _ => None,
        };
        assert!(store.delete_account("a").await.expect("delete"));
        let (_, new) = put(new_kind, new_token).await;
        assert_ne!(new.owner.uid, old.owner.uid);
        let before = new.read().await;

        // Whoever still has the old account gets nothing, and changes nothing.
        assert_eq!(store.credentials(&old.owner).await.expect("read"), None);
        for token in [old_token, new_token] {
            let answer = old.begin("late", 1, token, 2).await;
            assert_eq!(answer, BeginRefresh::Gone);
        }
        if let Some(ticket) = ticket {
            let finished = old.finish(&ticket, &renewed("late"), 2).await;
            assert_eq!(finished, FinishRefresh::Superseded);
        }
        let replaced = store.replace_envelope(&old.owner, 1, b"late").await;
        assert!(!replaced.expect("replace"));
        let late = SealedCredentials {
            kind: old_kind,
            refresh_fingerprint: None,
            ..sealed("late")
        };
        check_conflict(store.put_credentials(&old.owner, &late, at(2)).await);
        check_conflict(store.put_account(&old_account, at(2)).await);
        assert_eq!(new.read().await, before);

        // Every part of the name counts, and not only the uid.
        let others: [fn(&mut AccountRef); 3] = [
            |a| a.uid = "other".to_string(),
            |a| a.provider = ProviderKind::OpenAi,
            |a| a.auth_class = CredentialKind::Local,
        ];
        for change in others {
            let mut other = new.owner.clone();
            change(&mut other);
            assert_eq!(store.credentials(&other).await.expect("read"), None);
        }
        store.delete_account("a").await.expect("delete");
    }
}

async fn a_new_envelope_changes_nothing_else(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    let ticket = a.go("x", 1).await;
    let mut expected = a.read().await;
    for (version, replaced) in [(0, false), (1, true), (2, false)] {
        let answer = store.replace_envelope(&a.owner, version, b"new").await;
        assert_eq!(answer.expect("replace"), replaced);
    }
    expected.sealed.envelope = b"new".to_vec();
    assert_eq!(a.read().await, expected);
    // The refresh that runs does not notice.
    let finished = a.finish(&ticket, &renewed("t2"), 2).await;
    assert_eq!(finished, FinishRefresh::Stored { version: 2 });
}

async fn a_refresh_token_belongs_to_one_account(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let (a, b) = (Login::of(&store, "a").await, Login::of(&store, "b").await);
    a.put("t1", 0).await.expect("login");
    b.put("t2", 0).await.expect("login");
    check_conflict(b.put("t1", 1).await);
    let ticket = a.go("x", 1).await;
    let before = (a.read().await, b.read().await);
    let shared = store.finish_refresh(&ticket, &renewed("t2"), at(2)).await;
    check_conflict(shared);
    assert_eq!((a.read().await, b.read().await), before);
    // The same login can be stored again for its own account.
    b.put("t2", 3).await.expect("login");
}

async fn expiring_lists_logins_that_can_be_refreshed(store: TestStore) {
    let ids = [
        "disabled", "ended", "endless", "final", "late", "no-login", "soon", "sooner",
    ];
    oauth_pool(&*store, Strategy::Priority, &ids).await;
    let login = |id: &'static str, expires: Option<i64>, token: Option<&str>| {
        let store = store.clone();
        let credentials = SealedCredentials {
            expires_at: expires.map(at),
            refresh_fingerprint: token.map(str::to_string),
            ..sealed(id)
        };
        async move {
            let owner = owner(&*store, id).await;
            let version = store.put_credentials(&owner, &credentials, at(0)).await;
            version.expect("login")
        }
    };
    login("sooner", Some(10), Some("sooner")).await;
    login("soon", Some(99), Some("soon")).await;
    login("late", Some(100), Some("late")).await;
    login("endless", None, Some("endless")).await;
    login("final", Some(10), None).await;
    login("disabled", Some(10), Some("disabled")).await;
    login("ended", Some(10), Some("ended")).await;
    let ended = Login::of(&store, "ended").await;
    let ticket = ended.go("x", 1).await;
    ended.finish(&ticket, &lost(BlockReason::Rejected), 2).await;
    // Another replica refreshes this one now. It may need help later.
    Login::of(&store, "soon").await.go("y", 1).await;
    let mut disabled = oauth_account("disabled");
    disabled.enabled = false;
    store.put_account(&disabled, at(1)).await.expect("change");

    let page = store.expiring(at(100), None, 9).await.expect("logins");
    let ids: Vec<&str> = page.logins.iter().map(|(a, _)| a.id.as_str()).collect();
    assert_eq!(ids, ["soon", "sooner"]);
    assert_eq!((page.next, page.unreadable.len()), (None, 0));
    let soon = Login::of(&store, "soon").await;
    assert_eq!(page.logins[0].0, stored(&*store, "soon").await);
    assert_eq!(page.logins[0].1, soon.read().await);
}

/// The logins of a big gateway do not fit into the memory at once.
async fn logins_come_in_pages(store: TestStore) {
    let ids = ["B", "a", "a-1", "a1", "b"];
    oauth_pool(&*store, Strategy::Priority, &ids).await;
    oauth_pool(&*store, Strategy::Priority, &["empty"]).await;
    for id in ids {
        Login::of(&store, id).await.put(id, 0).await.expect("login");
    }
    for size in [1, 2, 5, 6] {
        for expiring in [true, false] {
            let (mut found, mut after) = (Vec::new(), None);
            loop {
                let after_id = after.as_deref();
                let page = match expiring {
                    true => store.expiring(at(9999), after_id, size).await,
                    false => store.all_credentials(after_id, size).await,
                };
                let page = page.expect("page");
                assert!(page.logins.len() <= size);
                found.extend(page.logins.into_iter().map(|(account, _)| account.id));
                after = page.next;
                if after.is_none() {
                    break;
                }
            }
            assert_eq!(found, ids, "pages of {size}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicas_can_migrate_together() {
    let Some(db) = Database::empty().await else {
        return;
    };
    assert!(
        matches!(
            db.store().run_migrations().await,
            Err(StoreError::Backend(_))
        ),
        "the first migration is missing"
    );
    db.create_first_tables().await;
    let results = together(8, |_| {
        let store = db.store();
        async move { store.run_migrations().await }
    })
    .await;
    for result in results {
        result.expect("migration");
    }

    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    db.store().run_migrations().await.expect("migration");
    let kept = account(&store, "a").await.account;
    let uid = kept.uid.clone();
    assert_eq!(
        kept,
        Account {
            uid,
            ..oauth_account("a")
        }
    );
}

#[tokio::test]
async fn a_lost_database_is_unavailable() {
    let free = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let port = free.local_addr().expect("address").port();
    drop(free);
    let pool = connect(&format!(
        "postgres://u:secret@127.0.0.1:{port}/d?sslmode=disable"
    ));
    let store = gateway_pools::PostgresPoolStore::from_pool(pool);
    let error = gateway_pools::PoolStore::pool_state(&store, "p", None, at(0))
        .await
        .expect_err("no database");
    assert!(matches!(error, StoreError::Unavailable(_)), "{error:?}");
    assert!(!error.to_string().contains("secret"));
}

/// Two calls that wait for each other's rows can block each other. These two never wait.
#[tokio::test]
async fn a_success_and_a_purge_do_not_wait_for_other_replicas() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    fail(&store, "a", None, FailureKind::RateLimited, 1).await;
    fail(&store, "a", Some("opus"), FailureKind::RateLimited, 1).await;
    for session in ["s1", "s2"] {
        let key = SessionKey::new("p", "app", session);
        let bound = store.bind(&key, None, &to("a", 10), at(0)).await;
        bound.expect("bind");
    }

    // Another replica changes one cooldown and one binding.
    let mut other = db.pool.get().await.expect("connection");
    let tx = other.transaction().await.expect("transaction");
    let locked = tx
        .query(
            "SELECT session_key FROM session_affinity LIMIT 1 FOR UPDATE",
            &[],
        )
        .await
        .expect("lock");
    assert_eq!(locked.len(), 1);
    tx.execute(
        "UPDATE account_cooldowns SET failures = 2 WHERE model = ''",
        &[],
    )
    .await
    .expect("lock");

    let limit = Duration::from_secs(10);
    let a = owner(&*store, "a").await;
    let success = store.record_success(&a, Some("opus"), at(5));
    let success = tokio::time::timeout(limit, success).await;
    success.expect("no wait").expect("success");
    assert_eq!(resting(&store, "a").await, ["*"]);
    let purge = tokio::time::timeout(limit, store.purge(at(20))).await;
    assert_eq!(purge.expect("no wait").expect("purge"), 1);

    tx.commit().await.expect("commit");
    assert_eq!(store.purge(at(20)).await.expect("purge"), 1);
}

/// A replica can lose its network in the middle of a transaction. The server does not see that, and
/// keeps the locks of the transaction.
#[tokio::test]
async fn a_lost_replica_does_not_keep_an_account_locked() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    fail(&store, "a", None, FailureKind::RateLimited, 1).await;

    // The replica locks the account, and then waits for this row.
    let mut other = db.pool.get().await.expect("connection");
    let tx = other.transaction().await.expect("transaction");
    tx.execute("UPDATE account_cooldowns SET failures = 1", &[])
        .await
        .expect("lock");
    let (lose, lost) = tokio::sync::watch::channel(false);
    let replica = db.store_until(lost).await;
    let failure = failure(&store, "a", None, FailureKind::RateLimited, 1).await;
    let call = tokio::spawn(async move {
        let policy = CooldownPolicy::default();
        gateway_pools::PoolStore::record_failure(&replica, &failure, &policy, at(2)).await
    });
    // The activity does not change inside a transaction, so another connection must look.
    let watcher = db.pool.get().await.expect("connection");
    let waits = "SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'";
    let waiting = async {
        while watcher
            .query(waits, &[])
            .await
            .expect("activity")
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let limit = Duration::from_secs(20);
    let waiting = tokio::time::timeout(limit, waiting).await;
    waiting.expect("the replica waits for the row");
    lose.send_replace(true);
    tx.commit().await.expect("commit");

    let next = fail(&store, "a", None, FailureKind::RateLimited, 100);
    let next = tokio::time::timeout(limit, next).await;
    next.expect("the account is still locked");
    call.abort();
}

/// A replica that starts runs the migrations again, while the others serve requests.
#[tokio::test]
async fn a_second_migration_waits_for_no_request() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    // A request has changed every table with an index, and has not ended yet.
    let mut other = db.pool.get().await.expect("connection");
    let tx = other.transaction().await.expect("transaction");
    tx.batch_execute(
        "UPDATE accounts SET weight = 2; \
         INSERT INTO session_affinity VALUES ('s', 'a', now()); \
         INSERT INTO refresh_token_uses VALUES ('t', 'x', 'r', now(), false, 'sending', false, now())",
    )
    .await
    .expect("changes");
    let limit = Duration::from_secs(10);
    let migrated = tokio::time::timeout(limit, db.store().run_migrations()).await;
    migrated.expect("the migration waits").expect("migration");
    tx.commit().await.expect("commit");
    let indexes = "SELECT count(*) FROM pg_indexes WHERE indexname IN ( \
                   'idx_accounts_pool', 'idx_accounts_refresh_fingerprint', \
                   'idx_accounts_credentials_expiry', 'idx_session_affinity_account', \
                   'idx_session_affinity_expires')";
    assert_eq!(db.value::<i64>(indexes).await, 5);
}

/// The server of these tests has `synchronous_commit = off`, as some production servers do.
#[tokio::test]
async fn credentials_are_written_to_stay() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    db.sql(
        "CREATE TABLE writes (what TEXT, setting TEXT); \
         CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             INSERT INTO writes VALUES (TG_TABLE_NAME, current_setting('synchronous_commit')); \
             RETURN NULL; \
         END $$; \
         CREATE TRIGGER note AFTER INSERT OR UPDATE ON accounts \
             FOR EACH STATEMENT EXECUTE FUNCTION note(); \
         CREATE TRIGGER note AFTER INSERT OR UPDATE ON refresh_token_uses \
             FOR EACH STATEMENT EXECUTE FUNCTION note(); \
         CREATE TRIGGER note AFTER INSERT OR UPDATE ON session_affinity \
             FOR EACH STATEMENT EXECUTE FUNCTION note()",
    )
    .await;
    let a = Login::of(&store, "a").await;
    let steps = [
        "a new login",
        "the lock",
        "a failure",
        "the lock",
        "a new token",
        "a new envelope",
    ];
    let mut tickets = Vec::new();
    for (n, step) in steps.into_iter().enumerate() {
        let now = n as i64;
        match n {
            0 => drop(a.put("t1", now).await.expect("login")),
            1 | 3 => tickets.push(a.go(&format!("x{n}"), now).await),
            2 => drop(a.finish(&tickets[0], &not_used(now), now).await),
            4 => drop(a.finish(&tickets[1], &renewed("t2"), now).await),
            _ => {
                let replaced = store.replace_envelope(&a.owner, 2, b"new").await;
                assert!(replaced.expect("replace"));
            }
        }
        let written = "SELECT string_agg(DISTINCT setting, ',') FROM writes \
                       WHERE what IN ('accounts', 'refresh_token_uses')";
        let written: Option<String> = db.value(written).await;
        assert_eq!(written.as_deref(), Some("on"), "{step}");
        db.sql("DELETE FROM writes").await;
    }
    let key = SessionKey::new("p", "app", "s");
    let bound = store.bind(&key, None, &to("a", 10), at(0)).await;
    bound.expect("bind");
    let written = "SELECT string_agg(DISTINCT setting, ',') FROM writes";
    let written: Option<String> = db.value(written).await;
    assert_eq!(written.as_deref(), Some("off"), "a session can be lost");
}

/// A whole refresh can run while an import is about to write the same token for another account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_sees_the_refresh_that_ran_meanwhile() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    let (a, b) = (Login::of(&store, "a").await, Login::of(&store, "b").await);
    a.put("t1", 0).await.expect("login");
    // The import stops right before its write, until the test frees this lock.
    db.sql(
        "CREATE FUNCTION pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             PERFORM pg_advisory_xact_lock(7); RETURN NEW; \
         END $$; \
         CREATE TRIGGER pause BEFORE UPDATE ON accounts \
             FOR EACH ROW WHEN (NEW.id = 'b') EXECUTE FUNCTION pause()",
    )
    .await;
    let mut other = db.pool.get().await.expect("connection");
    let tx = other.transaction().await.expect("transaction");
    let locked = tx.query("SELECT pg_advisory_xact_lock(7)", &[]).await;
    locked.expect("lock");

    let importer = b.clone();
    let import = tokio::spawn(async move { importer.put("t1", 1).await });
    let paused = "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database \
                  WHERE d.datname = current_database() AND l.locktype = 'advisory' \
                    AND NOT l.granted";
    in_a_minute(async {
        while db.value::<i64>(paused).await == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let ticket = a.go("x", 1).await;
    let finished = a.finish(&ticket, &renewed("t2"), 1).await;
    assert_eq!(finished, FinishRefresh::Stored { version: 2 });
    tx.commit().await.expect("commit");
    check_conflict(import.await.expect("task"));
    assert_eq!(store.credentials(&b.owner).await.expect("read"), None);
}

/// A backup of the accounts can be restored on its own. It must not bring a token back to life.
#[tokio::test]
async fn a_restored_table_does_not_free_a_token() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let a = Login::of(&store, "a").await;
    a.put("t1", 0).await.expect("login");
    db.sql("CREATE TABLE backup AS SELECT * FROM accounts")
        .await;
    let restore = "UPDATE accounts a SET credentials = b.credentials, \
                       credentials_version = a.credentials_version + 1, \
                       refresh_fingerprint = b.refresh_fingerprint, refreshed_by = NULL \
                   FROM backup b WHERE a.id = b.id";

    // One replica has sent the token, and waits. Then come a new login and the old backup.
    let ticket = a.go("x", 0).await;
    a.put("n1", 1).await.expect("login");
    db.sql(restore).await;
    assert_eq!(a.begin("y", 3, "t1", 2).await, BeginRefresh::Busy);
    let holder = "replica".to_string();
    let answer = a.begin("y", 3, "t1", 60).await;
    assert_eq!(answer, BeginRefresh::CutOff { holder });
    let blocked = |reason| BeginRefresh::Blocked(reason);
    let answer = a.begin("y", 3, "t1", 61).await;
    assert_eq!(answer, blocked(BlockReason::UnknownOutcome));
    assert!(!account(&store, "a").await.login.renewable);

    // The answer repairs the login that was restored.
    let finished = a.finish(&ticket, &renewed("t2"), 90).await;
    assert_eq!(finished, FinishRefresh::Stored { version: 4 });
    db.sql(restore).await;
    let answer = a.begin("y", 5, "t1", 91).await;
    assert_eq!(answer, blocked(BlockReason::RotatedOut));
}

/// Another version of the gateway can store names that this one does not know.
#[tokio::test]
async fn an_account_that_cannot_be_read_is_named() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a", "b", "c"]).await;
    for id in ["a", "b", "c"] {
        Login::of(&store, id).await.put(id, 0).await.expect("login");
    }
    db.sql("UPDATE accounts SET provider = 'future' WHERE id = 'b'")
        .await;
    let state = store.pool_state("p", None, at(0)).await.expect("state");
    let state = state.expect("pool");
    let ids: Vec<&str> = state.accounts.iter().map(|a| &*a.account.id).collect();
    assert_eq!((ids, state.unreadable), (vec!["a", "c"], vec!["b".into()]));
    for expiring in [true, false] {
        let (mut readable, mut unreadable, mut after) = (Vec::new(), Vec::new(), None);
        loop {
            let after_id = after.as_deref();
            let page = match expiring {
                true => store.expiring(at(9999), after_id, 1).await,
                false => store.all_credentials(after_id, 1).await,
            };
            let page = page.expect("page");
            readable.extend(page.logins.into_iter().map(|(account, _)| account.id));
            unreadable.extend(page.unreadable);
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(
            (readable, unreadable),
            (vec!["a".into(), "c".into()], vec!["b".to_string()])
        );
    }
}

/// One statement that deletes everything would hold its locks for a long time.
#[tokio::test]
async fn bindings_are_deleted_in_small_steps() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let store: TestStore = Arc::new(db.store());
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    db.sql(
        "CREATE TABLE steps (size BIGINT); \
         CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             INSERT INTO steps SELECT count(*) FROM gone; RETURN NULL; \
         END $$; \
         CREATE TRIGGER note AFTER DELETE ON session_affinity REFERENCING OLD TABLE AS gone \
             FOR EACH STATEMENT EXECUTE FUNCTION note(); \
         INSERT INTO session_affinity \
             SELECT 'a' || n, 'a', to_timestamp(0) FROM generate_series(1, 2500) n; \
         INSERT INTO session_affinity \
             SELECT 'b' || n, 'b', 'infinity' FROM generate_series(1, 2500) n",
    )
    .await;
    let steps = "SELECT string_agg(size::text, ' ' ORDER BY size) FROM steps WHERE size > 0";
    assert_eq!(store.purge(at(0)).await.expect("purge"), 2500);
    assert_eq!(db.value::<String>(steps).await, "500 1000 1000");
    db.sql("DELETE FROM steps").await;
    assert!(store.delete_account("b").await.expect("delete"));
    assert_eq!(db.value::<String>(steps).await, "500 1000 1000");
    let left = "SELECT count(*) FROM session_affinity";
    assert_eq!(db.value::<i64>(left).await, 0);
}

/// The server does not see that a caller has left. The next one must not wait behind its statement.
#[tokio::test]
async fn a_caller_that_leaves_frees_its_connection() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let limits = PostgresLimits {
        lock: Duration::from_millis(300),
        ..PostgresLimits::default()
    };
    let store: TestStore = Arc::new(db.small_store(1).with_limits(limits));
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let mut other = db.pool.get().await.expect("connection");
    let tx = other.transaction().await.expect("transaction");
    tx.execute("UPDATE accounts SET weight = 2", &[])
        .await
        .expect("lock");

    let policy = CooldownPolicy::default();
    let limited = failure(&store, "a", None, FailureKind::RateLimited, 0).await;
    let call = || store.record_failure(&limited, &policy, at(1));
    let short = Duration::from_millis(50);
    let left = tokio::time::timeout(short, call()).await;
    assert!(left.is_err(), "the row is locked");
    // This one needs the only connection.
    let long = Duration::from_secs(5);
    let state = tokio::time::timeout(long, store.pool_state("p", None, at(0))).await;
    let state = state.expect("the connection is not free").expect("state");
    assert_eq!(state.expect("pool").accounts.len(), 1);
    // Whoever stays gets an error, and can try again.
    let refused = tokio::time::timeout(long, call()).await;
    let refused = refused.expect("no time limit");
    assert!(
        matches!(refused, Err(StoreError::Unavailable(_))),
        "{refused:?}"
    );
    tx.rollback().await.expect("rollback");
    assert!(call().await.expect("failure").is_some());
    let open = "SELECT count(*) FROM pg_stat_activity \
                WHERE datname = current_database() AND state LIKE 'idle in transaction%'";
    assert_eq!(db.value::<i64>(open).await, 0);
}

/// Many calls can wait for one account. The other requests must still find theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_account_does_not_stop_the_other_calls() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let patient: TestStore = Arc::new(db.store());
    oauth_pool(&*patient, Strategy::Priority, &["a"]).await;
    let a = Login::of(&patient, "a").await;
    a.put("t1", 0).await.expect("login");
    let mut other = db.pool.get().await.expect("connection");
    let tx = other.transaction().await.expect("transaction");
    tx.execute("UPDATE accounts SET weight = 2", &[])
        .await
        .expect("lock");

    let long = Duration::from_secs(20);
    let limits = PostgresLimits {
        affinity: long,
        // Nobody gives up before the end of this test.
        lock: 2 * long,
        statement: 3 * long,
        ..PostgresLimits::default()
    };
    let store: TestStore = Arc::new(db.small_store(2).with_limits(limits));
    let waiting: Vec<_> = (0..10)
        .map(|i| {
            let (store, owner) = (store.clone(), a.owner.clone());
            tokio::spawn(async move {
                if i % 2 == 0 {
                    let login = Login { store, owner };
                    return login.put("t2", 1).await.map(|_| ());
                }
                let limited = failure(&store, "a", None, FailureKind::RateLimited, 0).await;
                let policy = CooldownPolicy::default();
                let recorded = store.record_failure(&limited, &policy, at(1)).await;
                recorded.map(|_| ())
            })
        })
        .collect();
    let blocked = "SELECT count(*) FROM pg_stat_activity \
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
    let others = async {
        while db.value::<i64>(blocked).await == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for n in 0..20 {
            assert_eq!(account(&store, "a").await.account.weight, 1);
            assert!(store.credentials(&a.owner).await.expect("read").is_some());
            let key = SessionKey::new("p", "app", &n.to_string());
            let bound = store.bind(&key, None, &to("a", 10), at(0)).await;
            assert_eq!(bound.expect("bind"), to("a", 10));
            let turn = store.take_turn(&["a"]).await.expect("turn");
            assert_eq!(turn, None, "the account is locked");
        }
        assert_eq!(db.value::<i64>(blocked).await, 1, "the others wait here");
    };
    let others = tokio::time::timeout(long, others).await;
    others.expect("the other calls wait for the locked account");
    tx.rollback().await.expect("rollback");
    for call in waiting {
        call.await.expect("task").expect("the account is free");
    }
}

#[tokio::test]
async fn a_store_from_a_url_follows_the_policy_of_the_gateway() {
    let remote = "postgres://u:secret@db.example.com/d?sslmode=disable";
    let refused = PostgresPoolStore::from_url(remote).err();
    let refused = refused.expect("the password would cross the network in plaintext");
    assert!(!refused.to_string().contains("secret"));
    let Some(db) = Database::with_tables().await else {
        return;
    };
    let options = PostgresOptions::default();
    for store in [
        PostgresPoolStore::from_url(&db.url),
        PostgresPoolStore::from_url_with_options(&db.url, &options),
    ] {
        let store: TestStore = Arc::new(store.expect("store"));
        oauth_pool(&*store, Strategy::Priority, &["a"]).await;
        assert!(store.account("a").await.expect("read").is_some());
    }
}
