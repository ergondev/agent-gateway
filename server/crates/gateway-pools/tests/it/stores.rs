//! Rules that every store must follow.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use gateway_core::{CredentialKind, ProviderKind};
use gateway_pools::{
    Account, AccountState, BeginRefresh, Binding, BlockReason, Cooldown, CooldownPolicy, Failure,
    FailureKind, FinishRefresh, Pool, QuotaLimit, QuotaReading, QuotaUse, QuotaWindow,
    RefreshResult, RefreshStart, RefreshTicket, SealedCredentials, SessionKey, Strategy,
    WindowKind,
};
use gateway_store::StoreError;

use crate::common::{at, connect, oauth_account, oauth_pool, together, Database, Store};

on_every_store!(
    pools_and_accounts_are_kept,
    wrong_input_changes_nothing,
    every_name_can_be_stored,
    failures_rest_an_account_or_one_model,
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
    turns_go_around,
    credentials_have_versions,
    only_one_replica_refreshes,
    refresh_failures_are_kept,
    a_new_login_beats_a_running_refresh,
    a_refresh_token_belongs_to_one_account,
    expiring_lists_logins_that_can_be_refreshed,
);

type TestStore = Arc<dyn Store>;

async fn account(store: &TestStore, id: &str) -> AccountState {
    let state = store.pool_state("p", at(0)).await.expect("state");
    let accounts = state.expect("pool").accounts;
    let found = accounts.into_iter().find(|a| a.account.id == id);
    found.expect("account")
}

fn failure(id: &str, model: Option<&str>, kind: FailureKind, sent: i64) -> Failure {
    Failure {
        account_id: id.to_string(),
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
            &failure(id, model, kind, now - 1),
            &CooldownPolicy::default(),
            at(now),
        )
        .await
        .expect("failure");
    assert!(recorded.is_some());
}

/// Models that rest, in order. The whole account is `*`.
async fn resting(store: &TestStore, id: &str) -> Vec<String> {
    let cooldowns = account(store, id).await.cooldowns;
    let mut models: Vec<String> = cooldowns
        .into_iter()
        .map(|c| c.model.unwrap_or("*".into()))
        .collect();
    models.sort();
    models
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

fn start(attempt: &str, replaces: i64) -> RefreshStart {
    RefreshStart {
        account_id: "a".to_string(),
        attempt_id: attempt.to_string(),
        holder: "replica".to_string(),
        replaces,
        lease: Duration::from_secs(60),
        reusable_token: false,
    }
}

async fn go(store: &TestStore, attempt: &str, replaces: i64, now: i64) -> RefreshTicket {
    match store
        .begin_refresh(&start(attempt, replaces), at(now))
        .await
    {
        Ok(BeginRefresh::Go(ticket)) => ticket,
        other => panic!("expected Go, got {other:?}"),
    }
}

fn is_invalid<T>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::InvalidInput(_)))
}

async fn pools_and_accounts_are_kept(store: TestStore) {
    assert_eq!(store.pool_state("p", at(0)).await.expect("state"), None);
    let mut pool = Pool::new("p", ProviderKind::OpenAi, Strategy::LeastUsed);
    pool.reserve_threshold_pct = Some(90);
    store.put_pool(&pool, at(0)).await.expect("pool");
    let state = store
        .pool_state("p", at(0))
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
    let a = Account::new("a", "p", ProviderKind::OpenAi, CredentialKind::ApiKey);
    for account in [&b, &a] {
        store.put_account(account, at(0)).await.expect("account");
    }
    b.weight = 2;
    b.min_remaining_pct = None;
    store.put_account(&b, at(1)).await.expect("change");
    pool.strategy = Strategy::RoundRobin;
    pool.reserve_threshold_pct = None;
    store.put_pool(&pool, at(1)).await.expect("change");

    let state = store
        .pool_state("p", at(0))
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
            .pool_state(pool, at(0))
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
    for changed in [key, openai] {
        let refused = store.put_account(&changed, at(1)).await;
        assert!(
            matches!(refused, Err(StoreError::Conflict(_))),
            "{refused:?}"
        );
    }

    let bad_model = failure("a", Some("two words"), FailureKind::RateLimited, 0);
    let policy = CooldownPolicy::default();
    assert!(is_invalid(
        store.record_failure(&bad_model, &policy, at(1)).await
    ));
    assert!(is_invalid(store.record_success("a", Some(""), at(1)).await));
    assert!(is_invalid(store.add_tokens("a", None, -1, at(1)).await));
    let reading = QuotaReading {
        kind: WindowKind::Daily,
        model: None,
        used_pct: f64::NAN,
        resets_at: None,
    };
    assert!(is_invalid(
        store.record_readings("a", &[reading], at(1)).await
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
    assert!(is_invalid(store.put_credentials("a", &key, at(1)).await));
    assert!(is_invalid(
        store.put_credentials("nobody", &sealed("t1"), at(1)).await
    ));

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
            .pool_state(provider.as_str(), at(0))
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
        fail(&store, "a", Some(kind.as_str()), kind, 1).await;
    }
    for c in account(&store, "a").await.cooldowns {
        assert_eq!(c.model.as_deref(), Some(c.reason.as_str()));
    }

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
        store
            .record_readings("a", &[reading], at(0))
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
    let mut first = failure("a", Some("Opus"), FailureKind::RateLimited, 0);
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

    let again = failure("a", Some("OPUS"), FailureKind::RateLimited, 31);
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

    let state = account(&store, "a").await;
    assert_eq!(state.cooldowns.len(), 2);
    assert!(state.cooldowns.contains(&twice));
    assert_eq!(resting(&store, "a").await, ["*", "opus"]);
    assert!(resting(&store, "b").await.is_empty());
}

async fn parallel_failures_are_one_incident(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    let policy = CooldownPolicy::default();
    for (now, expected) in [(5, 1), (9001, 2)] {
        let results = together(30, |i| {
            let (store, policy) = (store.clone(), policy.clone());
            let mut failure = failure("a", None, FailureKind::RateLimited, now - 1);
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
        .record_success("a", Some("opus"), at(10))
        .await
        .expect("success");
    assert_eq!(resting(&store, "a").await, ["*", "haiku", "opus"]);
    // This one was sent after them. It says nothing about the other model.
    store
        .record_success("a", Some("Opus"), at(11))
        .await
        .expect("success");
    assert_eq!(resting(&store, "a").await, ["haiku"]);
    store
        .record_success("a", None, at(11))
        .await
        .expect("success");
    assert_eq!(resting(&store, "a").await, ["haiku"]);
}

async fn new_credentials_end_the_rest_of_the_old_ones(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    store
        .put_credentials("a", &sealed("t1"), at(0))
        .await
        .expect("login");
    fail(&store, "a", None, FailureKind::Unauthorized, 5).await;
    fail(&store, "a", Some("opus"), FailureKind::Unauthorized, 5).await;
    fail(&store, "a", Some("haiku"), FailureKind::RateLimited, 5).await;

    let ticket = go(&store, "x", 1, 6).await;
    let renewed = RefreshResult::Renewed(sealed("t2"));
    store
        .finish_refresh(&ticket, &renewed, at(10))
        .await
        .expect("finish");
    assert_eq!(resting(&store, "a").await, ["haiku"]);

    // This request still used the old access token.
    let late = failure("a", None, FailureKind::Unauthorized, 9);
    let policy = CooldownPolicy::default();
    let recorded = store
        .record_failure(&late, &policy, at(11))
        .await
        .expect("failure");
    assert_eq!(recorded, None);
    // Other failures say something about the account, whatever the credentials are.
    let limited = failure("a", None, FailureKind::RateLimited, 9);
    let recorded = store
        .record_failure(&limited, &policy, at(11))
        .await
        .expect("failure");
    assert!(recorded.is_some());

    fail(&store, "a", Some("opus"), FailureKind::Unauthorized, 12).await;
    store
        .put_credentials("a", &sealed("t3"), at(20))
        .await
        .expect("login");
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
    store
        .record_readings("a", &both, at(10))
        .await
        .expect("readings");
    // It arrives late.
    let old = [reading(None, 39.0, Some(900))];
    store
        .record_readings("a", &old, at(9))
        .await
        .expect("readings");
    store
        .record_readings("a", &[], at(11))
        .await
        .expect("no readings");

    let state = account(&store, "a").await;
    let all = window(&state, WindowKind::Weekly, None, false).expect("window");
    let usage = QuotaUse::Reported {
        used_pct: 40.0,
        read_at: at(10),
    };
    assert_eq!((all.usage, all.resets_at), (usage, Some(at(900))));
    let opus = window(&state, WindowKind::Weekly, Some("opus"), false).expect("window");
    assert_eq!((opus.used_pct(at(11)), opus.resets_at), (101.5, None));

    let new = [reading(None, 1.0, None)];
    store
        .record_readings("a", &new, at(12))
        .await
        .expect("readings");
    let state = account(&store, "a").await;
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
            let state = account(&store, "a").await;
            let pct = |kind, model| window(&state, kind, model, true).map(|w| w.used_pct(at(now)));
            (
                pct(WindowKind::Daily, None),
                pct(WindowKind::FiveHour, Some("opus")),
            )
        }
    };
    assert_eq!(used(0).await, (Some(0.0), Some(0.0)));
    store
        .add_tokens("a", Some("opus"), 10, at(0))
        .await
        .expect("tokens");
    store
        .add_tokens("a", Some("haiku"), 5, at(1))
        .await
        .expect("tokens");
    store.add_tokens("a", None, 5, at(2)).await.expect("tokens");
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
    store
        .record_readings("a", &[reading], at(3))
        .await
        .expect("reading");
    assert_eq!(used(4).await, (Some(40.0), Some(20.0)));

    // Five hours after the first use, and midnight in Bangkok (nine hours after the start).
    let (five_hours, midnight) = (5 * 3600, 9 * 3600);
    assert_eq!(used(five_hours - 1).await, (Some(40.0), Some(20.0)));
    assert_eq!(used(five_hours).await, (Some(40.0), Some(0.0)));
    store
        .add_tokens("a", Some("opus"), 1, at(five_hours))
        .await
        .expect("tokens");
    assert_eq!(used(five_hours).await, (Some(42.0), Some(2.0)));
    assert_eq!(used(midnight).await, (Some(0.0), Some(2.0)));
    store
        .add_tokens("a", None, i64::MAX, at(midnight))
        .await
        .expect("tokens");
    store
        .add_tokens("a", None, i64::MAX, at(midnight))
        .await
        .expect("no overflow");
    assert!(used(midnight).await.0.expect("window") > 100.0);

    let none = limit(WindowKind::Daily, None, None);
    store.set_limit("a", &none).await.expect("no limit");
    assert_eq!(used(midnight).await, (None, Some(2.0)));
    assert_eq!(account(&store, "a").await.windows.len(), 2);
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
            store
                .add_tokens("a", model, 5, at(1))
                .await
                .expect("tokens");
        }
    })
    .await;
    let state = account(&store, "a").await;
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
    store
        .put_credentials("a", &sealed("t1"), at(0))
        .await
        .expect("login");
    go(&store, "x", 1, 0).await;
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
    assert_eq!(store.credentials("a").await.expect("credentials"), None);
    store
        .put_account(&oauth_account("a"), at(2))
        .await
        .expect("account");
    assert_eq!(account(&store, "a").await, new);
}

async fn reports_for_a_deleted_account_do_nothing(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    store
        .put_credentials("a", &sealed("t1"), at(0))
        .await
        .expect("login");
    let ticket = go(&store, "x", 1, 0).await;
    store.delete_account("a").await.expect("delete");

    let failure = failure("a", None, FailureKind::RateLimited, 0);
    let policy = CooldownPolicy::default();
    let recorded = store.record_failure(&failure, &policy, at(1)).await;
    assert_eq!(recorded.expect("failure"), None);
    store
        .record_success("a", None, at(1))
        .await
        .expect("success");
    store.add_tokens("a", None, 5, at(1)).await.expect("tokens");
    let reading = QuotaReading {
        kind: WindowKind::Daily,
        model: None,
        used_pct: 1.0,
        resets_at: None,
    };
    store
        .record_readings("a", &[reading], at(1))
        .await
        .expect("reading");
    let begun = store
        .begin_refresh(&start("y", 1), at(1))
        .await
        .expect("begin");
    assert_eq!(begun, BeginRefresh::NotRenewable);
    let renewed = RefreshResult::Renewed(sealed("t2"));
    let finished = store
        .finish_refresh(&ticket, &renewed, at(1))
        .await
        .expect("finish");
    assert_eq!(finished, FinishRefresh::Superseded);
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
    assert_eq!(store.credentials("a").await.expect("credentials"), None);
    assert!(!account(&store, "a").await.login.stored);

    let version = store
        .put_credentials("a", &sealed("t1"), at(5))
        .await
        .expect("login");
    assert_eq!(version, 1);
    let mut endless = sealed("t2");
    endless.expires_at = None;
    endless.refresh_fingerprint = None;
    let (owner, stored) = store
        .credentials("a")
        .await
        .expect("read")
        .expect("credentials");
    assert_eq!((owner, &stored.sealed), (oauth_account("a"), &sealed("t1")));
    assert_eq!((stored.version, stored.stored_at), (1, at(5)));
    let login = account(&store, "a").await.login;
    assert!(login.stored && login.renewable);
    assert_eq!(login.expires_at, Some(at(3600)));

    let version = store
        .put_credentials("a", &endless, at(6))
        .await
        .expect("login");
    assert_eq!(version, 2);
    let (_, stored) = store
        .credentials("a")
        .await
        .expect("read")
        .expect("credentials");
    assert_eq!((stored.sealed, stored.stored_at), (endless, at(6)));
    let login = account(&store, "a").await.login;
    assert!(login.stored && !login.renewable);
    assert_eq!(login.expires_at, None);
}

async fn only_one_replica_refreshes(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    store
        .put_credentials("a", &sealed("t1"), at(0))
        .await
        .expect("login");
    let begin_all = |replaces: i64, now: i64| {
        let store = store.clone();
        together(30, move |i| {
            let store = store.clone();
            let start = start(&format!("attempt-{i}"), replaces);
            async move { store.begin_refresh(&start, at(now)).await.expect("begin") }
        })
    };
    let mut ticket = None;
    for answer in begin_all(1, 1).await {
        match answer {
            BeginRefresh::Go(new) => assert_eq!(ticket.replace(new), None, "two replicas go"),
            other => assert_eq!(other, BeginRefresh::Busy),
        }
    }
    let ticket = ticket.expect("one replica goes");
    assert_eq!(ticket.fingerprint, "t1");

    // The lease ends, and the replica has not reported. One caller finds that out, and nobody
    // sends the token.
    let mut answers = begin_all(1, 61).await;
    let holder = "replica".to_string();
    let cut_off = BeginRefresh::CutOff { holder };
    let found = answers.iter().position(|answer| *answer == cut_off);
    answers.remove(found.expect("one caller finds it out"));
    let lost = BeginRefresh::Blocked(BlockReason::UnknownOutcome);
    assert!(answers.iter().all(|a| *a == lost), "{answers:?}");

    // It was only slow. It also stores its result again when the answer is lost.
    let results = together(10, |_| {
        let (store, ticket) = (store.clone(), ticket.clone());
        let renewed = RefreshResult::Renewed(sealed("t2"));
        async move {
            store
                .finish_refresh(&ticket, &renewed, at(62))
                .await
                .expect("finish")
        }
    })
    .await;
    let stored_once = FinishRefresh::Stored { version: 2 };
    assert!(results.iter().all(|r| *r == stored_once), "{results:?}");
    for answer in begin_all(1, 63).await {
        let BeginRefresh::Newer(stored) = answer else {
            panic!("expected Newer, got {answer:?}");
        };
        assert_eq!((stored.version, stored.sealed), (2, sealed("t2")));
        assert_eq!(stored.refresh.refreshed_at, Some(at(62)));
    }
    go(&store, "next", 2, 64).await;
}

async fn refresh_failures_are_kept(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    store
        .put_credentials("a", &sealed("t1"), at(0))
        .await
        .expect("login");
    let ticket = go(&store, "x", 1, 0).await;
    let limited = RefreshResult::NotUsed {
        code: "http_429",
        retry_at: at(30),
    };
    let finished = store
        .finish_refresh(&ticket, &limited, at(1))
        .await
        .expect("finish");
    assert_eq!(finished, FinishRefresh::Recorded);
    let answer = store
        .begin_refresh(&start("y", 1), at(29))
        .await
        .expect("begin");
    assert_eq!(answer, BeginRefresh::Wait { until: at(30) });
    let login = account(&store, "a").await.login;
    assert_eq!(
        (login.renewable, login.refresh_retry_at),
        (true, Some(at(30)))
    );

    let ticket = go(&store, "y", 1, 30).await;
    assert_eq!(ticket.failures, 1);
    let rejected = RefreshResult::Lost {
        code: "invalid_grant",
        reason: BlockReason::Rejected,
    };
    store
        .finish_refresh(&ticket, &rejected, at(31))
        .await
        .expect("finish");
    let answer = store
        .begin_refresh(&start("z", 1), at(9999))
        .await
        .expect("begin");
    assert_eq!(answer, BeginRefresh::Blocked(BlockReason::Rejected));
    assert!(!account(&store, "a").await.login.renewable);
    let (_, stored) = store
        .credentials("a")
        .await
        .expect("read")
        .expect("credentials");
    let refresh = stored.refresh;
    assert_eq!(
        (refresh.failures, refresh.attempt, refresh.retry_at),
        (2, None, None)
    );
    assert_eq!(refresh.last_error.as_deref(), Some("invalid_grant"));
    assert_eq!(stored.version, 1, "the access token can still be used");

    store
        .put_credentials("a", &sealed("t2"), at(40))
        .await
        .expect("login");
    assert_eq!(go(&store, "z", 2, 40).await.failures, 0);
}

async fn a_new_login_beats_a_running_refresh(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a"]).await;
    store
        .put_credentials("a", &sealed("t1"), at(0))
        .await
        .expect("login");
    let ticket = go(&store, "x", 1, 0).await;
    store
        .put_credentials("a", &sealed("n1"), at(1))
        .await
        .expect("login");
    let renewed = RefreshResult::Renewed(sealed("t2"));
    let finished = store
        .finish_refresh(&ticket, &renewed, at(2))
        .await
        .expect("finish");
    assert_eq!(finished, FinishRefresh::Superseded);
    let (_, stored) = store
        .credentials("a")
        .await
        .expect("read")
        .expect("credentials");
    assert_eq!((stored.version, stored.sealed), (2, sealed("n1")));
    go(&store, "y", 2, 3).await;
}

async fn a_refresh_token_belongs_to_one_account(store: TestStore) {
    oauth_pool(&*store, Strategy::Priority, &["a", "b"]).await;
    store
        .put_credentials("a", &sealed("t1"), at(0))
        .await
        .expect("login");
    store
        .put_credentials("b", &sealed("t2"), at(0))
        .await
        .expect("login");
    let shared = store.put_credentials("b", &sealed("t1"), at(1)).await;
    assert!(matches!(shared, Err(StoreError::Conflict(_))), "{shared:?}");
    let ticket = go(&store, "x", 1, 1).await;
    let renewed = RefreshResult::Renewed(sealed("t2"));
    let shared = store.finish_refresh(&ticket, &renewed, at(2)).await;
    assert!(matches!(shared, Err(StoreError::Conflict(_))), "{shared:?}");
    for (id, token) in [("a", "t1"), ("b", "t2")] {
        let (_, stored) = store
            .credentials(id)
            .await
            .expect("read")
            .expect("credentials");
        assert_eq!((stored.version, stored.sealed), (1, sealed(token)));
    }
    // The same login can be stored again for its own account.
    store
        .put_credentials("b", &sealed("t2"), at(3))
        .await
        .expect("login");
}

async fn expiring_lists_logins_that_can_be_refreshed(store: TestStore) {
    let ids = [
        "disabled", "endless", "final", "late", "no-login", "soon", "sooner",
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
            store
                .put_credentials(id, &credentials, at(0))
                .await
                .expect("login")
        }
    };
    login("sooner", Some(10), Some("sooner")).await;
    login("soon", Some(99), Some("soon")).await;
    login("late", Some(100), Some("late")).await;
    login("endless", None, Some("endless")).await;
    login("final", Some(10), None).await;
    login("disabled", Some(10), Some("disabled")).await;
    let mut disabled = oauth_account("disabled");
    disabled.enabled = false;
    store.put_account(&disabled, at(1)).await.expect("change");

    let found = store.expiring(at(100)).await.expect("logins");
    let ids: Vec<&str> = found.iter().map(|(a, _)| a.id.as_str()).collect();
    assert_eq!(ids, ["soon", "sooner"]);
    assert_eq!(
        found[0].1.version, 1,
        "a change of the account keeps its login"
    );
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
    assert_eq!(account(&store, "a").await.account, oauth_account("a"));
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
    let error = gateway_pools::PoolStore::pool_state(&store, "p", at(0))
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
    let success = store.record_success("a", Some("opus"), at(5));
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
    let call = tokio::spawn(async move {
        let failure = failure("a", None, FailureKind::RateLimited, 1);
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
