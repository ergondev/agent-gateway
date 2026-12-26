//! Integration tests for PR #20 wiring operations and Round 2 atomicity, dry-run, track
//! preservation, migration upgrade, and unreadable-row recovery across Memory and Postgres.

use std::sync::Arc;
use std::time::Duration;

use chrono::TimeDelta;
use gateway_core::{CredentialKind, ProviderKind, Track};
use gateway_pools::{
    Account, Binding, CooldownPolicy, Credentials, DryRunRequest, EnvelopeKeys, Failure,
    FailureKind, OAuthTokens, Pool, PoolScheduler, PoolStore, SchedulerConfig, Secret,
    SelectRequest, SessionKey, Strategy,
};
use gateway_store::StoreError;

use crate::common::{at, capture_logs, logs, together, unique, Database, Store};

on_every_store!(
    concurrent_create_pool_returns_exactly_one_ok_and_rest_conflict,
    concurrent_create_account_with_credential_returns_one_ok_and_rest_conflict,
    update_pool_and_account_return_not_found_after_delete,
    failed_credential_write_rolls_back_account_create_and_update_atomically,
    dry_run_round_robin_matches_live_select_without_mutating_turns,
    dry_run_sticky_affinity_uses_real_app_name_matching_live_select,
    credential_free_account_preserves_configured_track,
    list_pools_delete_pool_list_accounts_and_clear_cooldown,
);

async fn concurrent_create_pool_returns_exactly_one_ok_and_rest_conflict(store: Arc<dyn Store>) {
    let pool = Pool::new("race-pool", ProviderKind::Anthropic, Strategy::Priority);
    let results = together(8, |_| {
        let store = store.clone();
        let pool = pool.clone();
        async move { store.create_pool(&pool, at(0)).await }
    })
    .await;

    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let conflict_count = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Conflict(_))))
        .count();
    assert_eq!(ok_count, 1, "expected exactly one winner, got {results:?}");
    assert_eq!(conflict_count, 7, "expected 7 conflicts, got {results:?}");
}

async fn concurrent_create_account_with_credential_returns_one_ok_and_rest_conflict(
    store: Arc<dyn Store>,
) {
    let pool = Pool::new("race-acc-pool", ProviderKind::Anthropic, Strategy::Priority);
    store.create_pool(&pool, at(0)).await.unwrap();
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());

    let results = together(8, |i| {
        let store = store.clone();
        let keys = keys.clone();
        async move {
            let acc = Account::new(
                "race-acc",
                "race-acc-pool",
                ProviderKind::Anthropic,
                CredentialKind::ApiKey,
            );
            let cred = Credentials::ApiKey(Secret::new(format!("sk-winner-{i}")));
            store
                .create_account_with_credential(&acc, Some((&keys, &cred)), at(0))
                .await
        }
    })
    .await;

    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let conflict_count = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Conflict(_))))
        .count();
    assert_eq!(ok_count, 1, "expected exactly one winner, got {results:?}");
    assert_eq!(conflict_count, 7, "expected 7 conflicts, got {results:?}");
}

async fn update_pool_and_account_return_not_found_after_delete(store: Arc<dyn Store>) {
    let mut pool = Pool::new("ephemeral-pool", ProviderKind::OpenAi, Strategy::Priority);
    store.create_pool(&pool, at(0)).await.unwrap();
    assert!(store.delete_pool("ephemeral-pool").await.unwrap());

    pool.enabled = false;
    assert!(!store.update_pool(&pool, at(1)).await.unwrap());
    assert!(store
        .list_pools()
        .await
        .unwrap()
        .iter()
        .all(|p| p.pool.name != "ephemeral-pool"));

    // Recreate pool, create account, delete account, then update_account_with_credential must return None.
    pool.enabled = true;
    store.create_pool(&pool, at(2)).await.unwrap();
    let acc = Account::new(
        "ephemeral-acc",
        "ephemeral-pool",
        ProviderKind::OpenAi,
        CredentialKind::None,
    );
    store
        .create_account_with_credential(&acc, None, at(2))
        .await
        .unwrap();
    assert!(store.delete_account("ephemeral-acc").await.unwrap());

    let updated = store
        .update_account_with_credential(&acc, None, at(3))
        .await
        .unwrap();
    assert!(updated.is_none());
    assert!(store.account("ephemeral-acc").await.unwrap().is_none());
}

async fn failed_credential_write_rolls_back_account_create_and_update_atomically(
    store: Arc<dyn Store>,
) {
    let pool = Pool::new("tx-pool", ProviderKind::Anthropic, Strategy::Priority);
    store.create_pool(&pool, at(0)).await.unwrap();
    let keys = EnvelopeKeys::ephemeral().unwrap();

    // 1) Failed credential write during create (mismatched credential kind: OAuth for ApiKey account)
    // must NOT leave an orphan account row behind.
    let bad_acc = Account::new(
        "bad-create",
        "tx-pool",
        ProviderKind::Anthropic,
        CredentialKind::ApiKey,
    );
    let wrong_cred = Credentials::OAuth(OAuthTokens {
        access_token: Secret::new("at-wrong"),
        refresh_token: Some(Secret::new("rt-wrong")),
        expires_at: Some(at(3600)),
    });
    let err = store
        .create_account_with_credential(&bad_acc, Some((&keys, &wrong_cred)), at(0))
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");
    assert!(
        store.account("bad-create").await.unwrap().is_none(),
        "failed create must not leave orphan account"
    );

    // 2) Create a disabled ApiKey account with old key, then try to enable it while rotating with
    // an invalid credential (mismatched kind). Metadata change (enabled=true) must roll back so the
    // account stays disabled and keeps its old credential untouched.
    let mut acc = Account::new(
        "tx-acc",
        "tx-pool",
        ProviderKind::Anthropic,
        CredentialKind::ApiKey,
    );
    acc.enabled = false;
    let old_cred = Credentials::ApiKey(Secret::new("sk-old-key"));
    let created = store
        .create_account_with_credential(&acc, Some((&keys, &old_cred)), at(0))
        .await
        .unwrap();
    let acc_ref = created.reference().unwrap();
    let before_cred = store.credentials(&acc_ref).await.unwrap().unwrap();
    assert_eq!(before_cred.version, 1);

    let mut wrong_owner = acc_ref.clone();
    wrong_owner.auth_class = CredentialKind::OAuth;
    let wrong_sealed = keys.seal(&wrong_owner, &wrong_cred).unwrap();

    let mut enable_attempt = created.clone();
    enable_attempt.enabled = true;
    let err = store
        .update_account_with_credential(&enable_attempt, Some(&wrong_sealed), at(10))
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");

    let after = store.account("tx-acc").await.unwrap().unwrap();
    assert!(
        !after.enabled,
        "failed credential rotation must roll back enabled=true"
    );
    let after_cred = store.credentials(&acc_ref).await.unwrap().unwrap();
    assert_eq!(after_cred.version, 1);
    let opened = keys.open(&acc_ref, &after_cred.sealed).unwrap();
    match opened {
        Credentials::ApiKey(secret) => assert_eq!(secret.expose(), "sk-old-key"),
        other => panic!("expected ApiKey, got {other:?}"),
    }
}

async fn dry_run_round_robin_matches_live_select_without_mutating_turns(store: Arc<dyn Store>) {
    let pool = Pool::new("rr-pool", ProviderKind::OpenAi, Strategy::RoundRobin);
    store.create_pool(&pool, at(0)).await.unwrap();
    let keys = EnvelopeKeys::ephemeral().unwrap();

    for id in ["rr-1", "rr-2", "rr-3"] {
        let acc = Account::new(id, "rr-pool", ProviderKind::OpenAi, CredentialKind::ApiKey);
        let cred = Credentials::ApiKey(Secret::new(format!("sk-{id}")));
        store
            .create_account_with_credential(&acc, Some((&keys, &cred)), at(0))
            .await
            .unwrap();
    }

    let scheduler = PoolScheduler::new(store.clone(), store.clone(), SchedulerConfig::default());
    for step in 0..4 {
        let now = at(step * 10);
        let dry_req = DryRunRequest {
            pool: "rr-pool".to_string(),
            app: "app-rr".to_string(),
            track: Some(Track::DirectHttp),
            model: Some("gpt-5".to_string()),
            session: None,
            request_id: format!("dry-{step}"),
        };
        // Calling dry_run twice in a row must predict the exact same account without advancing turns.
        let pred1 = scheduler.dry_run(&dry_req, now).await.unwrap();
        let pred2 = scheduler.dry_run(&dry_req, now).await.unwrap();
        let predicted_id = pred1.selected.as_ref().unwrap().account.id.clone();
        assert_eq!(
            predicted_id,
            pred2.selected.as_ref().unwrap().account.id,
            "repeated dry_run must not mutate round-robin state"
        );

        let live_req = SelectRequest::new(
            "rr-pool",
            "app-rr",
            Track::DirectHttp,
            format!("live-{step}"),
        );
        let live = scheduler.select(&live_req, now).await.unwrap();
        assert_eq!(
            live.account.id, predicted_id,
            "live select at step {step} must match dry_run prediction"
        );
    }
}

async fn dry_run_sticky_affinity_uses_real_app_name_matching_live_select(store: Arc<dyn Store>) {
    let pool = Pool::new("sticky-pool", ProviderKind::Anthropic, Strategy::Priority);
    store.create_pool(&pool, at(0)).await.unwrap();
    let keys = EnvelopeKeys::ephemeral().unwrap();

    for (id, prio) in [("s-1", 1), ("s-2", 2)] {
        let mut acc = Account::new(
            id,
            "sticky-pool",
            ProviderKind::Anthropic,
            CredentialKind::ApiKey,
        );
        acc.priority = prio;
        let cred = Credentials::ApiKey(Secret::new(format!("sk-{id}")));
        store
            .create_account_with_credential(&acc, Some((&keys, &cred)), at(0))
            .await
            .unwrap();
    }

    // Bind session for app "real-app" to lower-priority account "s-2".
    let session_key = SessionKey::new("sticky-pool", "real-app", "sess-99");
    let binding = Binding {
        account_id: "s-2".to_string(),
        expires_at: at(0) + TimeDelta::from_std(Duration::from_secs(600)).unwrap(),
    };
    store
        .bind(&session_key, None, &binding, at(0))
        .await
        .unwrap();

    let scheduler = PoolScheduler::new(store.clone(), store.clone(), SchedulerConfig::default());
    let dry_real = scheduler
        .dry_run(
            &DryRunRequest {
                pool: "sticky-pool".to_string(),
                app: "real-app".to_string(),
                track: Some(Track::DirectHttp),
                model: Some("claude-sonnet-4-6".to_string()),
                session: Some("sess-99".to_string()),
                request_id: "dry-real".to_string(),
            },
            at(10),
        )
        .await
        .unwrap();
    assert_eq!(dry_real.selected.as_ref().unwrap().account.id, "s-2");
    assert!(dry_real.selected.as_ref().unwrap().sticky);

    // A different app name does not see "real-app"'s sticky binding.
    let dry_other = scheduler
        .dry_run(
            &DryRunRequest {
                pool: "sticky-pool".to_string(),
                app: "other-app".to_string(),
                track: Some(Track::DirectHttp),
                model: Some("claude-sonnet-4-6".to_string()),
                session: Some("sess-99".to_string()),
                request_id: "dry-other".to_string(),
            },
            at(10),
        )
        .await
        .unwrap();
    assert_eq!(dry_other.selected.as_ref().unwrap().account.id, "s-1");
    assert!(!dry_other.selected.as_ref().unwrap().sticky);

    let mut live_req = SelectRequest::new("sticky-pool", "real-app", Track::DirectHttp, "live-1");
    live_req.session = Some("sess-99".to_string());
    let live = scheduler.select(&live_req, at(10)).await.unwrap();
    assert_eq!(live.account.id, "s-2");
    assert!(live.sticky);
}

async fn credential_free_account_preserves_configured_track(store: Arc<dyn Store>) {
    let pool = Pool::new("track-pool", ProviderKind::Anthropic, Strategy::Priority);
    store.create_pool(&pool, at(0)).await.unwrap();

    let mut acc = Account::new(
        "oauth-none",
        "track-pool",
        ProviderKind::Anthropic,
        CredentialKind::None,
    );
    acc.track = Some(Track::OAuthOfficialSdkCli);
    let created = store
        .create_account_with_credential(&acc, None, at(0))
        .await
        .unwrap();
    assert_eq!(created.track, Some(Track::OAuthOfficialSdkCli));
    assert_eq!(created.effective_track(), Track::OAuthOfficialSdkCli);

    let loaded = store.account("oauth-none").await.unwrap().unwrap();
    assert_eq!(loaded.track, Some(Track::OAuthOfficialSdkCli));
    assert_eq!(loaded.effective_track(), Track::OAuthOfficialSdkCli);

    let listed = store.list_accounts(at(0)).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].state.account.track,
        Some(Track::OAuthOfficialSdkCli)
    );

    // Selection on DirectHttp skips it as WrongTrack; selection on OAuthOfficialSdkCli picks it.
    let scheduler = PoolScheduler::new(store.clone(), store.clone(), SchedulerConfig::default());
    let wrong_track = scheduler
        .dry_run(
            &DryRunRequest {
                pool: "track-pool".to_string(),
                app: "app-1".to_string(),
                track: Some(Track::DirectHttp),
                model: None,
                session: None,
                request_id: "t-1".to_string(),
            },
            at(1),
        )
        .await
        .unwrap();
    assert!(wrong_track.selected.is_none());

    let right_track = scheduler
        .dry_run(
            &DryRunRequest {
                pool: "track-pool".to_string(),
                app: "app-1".to_string(),
                track: Some(Track::OAuthOfficialSdkCli),
                model: None,
                session: None,
                request_id: "t-2".to_string(),
            },
            at(1),
        )
        .await
        .unwrap();
    assert_eq!(
        right_track.selected.as_ref().unwrap().account.id,
        "oauth-none"
    );
}

async fn list_pools_delete_pool_list_accounts_and_clear_cooldown(store: Arc<dyn Store>) {
    let pool = Pool::new("ops-pool", ProviderKind::Anthropic, Strategy::Priority);
    store.create_pool(&pool, at(0)).await.unwrap();

    let pools = store.list_pools().await.unwrap();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].pool.name, "ops-pool");
    assert!(pools[0].pool.enabled);

    let acc = Account::new(
        "ops-acc",
        "ops-pool",
        ProviderKind::Anthropic,
        CredentialKind::ApiKey,
    );
    let stored_acc = store
        .create_account_with_credential(&acc, None, at(0))
        .await
        .unwrap();
    let acc_ref = stored_acc.reference().unwrap();

    // Non-empty pool cannot be deleted.
    assert!(matches!(
        store.delete_pool("ops-pool").await,
        Err(StoreError::Conflict(_))
    ));

    // Cooldown recorded -> listed -> cleared -> second clear returns false.
    let failure = Failure {
        account: acc_ref,
        model: None,
        kind: FailureKind::RateLimited,
        retry_at: None,
        sent_at: at(0),
    };
    store
        .record_failure(&failure, &CooldownPolicy::default(), at(0))
        .await
        .unwrap();
    let accounts = store.list_accounts(at(0)).await.unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].state.cooldowns.len(), 1);

    assert!(store.clear_cooldown("ops-acc", at(0)).await.unwrap());
    assert!(!store.clear_cooldown("ops-acc", at(0)).await.unwrap());
    assert!(store.list_accounts(at(0)).await.unwrap()[0]
        .state
        .cooldowns
        .is_empty());

    assert!(store.delete_account("ops-acc").await.unwrap());
    assert!(store.delete_pool("ops-pool").await.unwrap());
    assert!(!store.delete_pool("ops-pool").await.unwrap());
}

#[tokio::test]
async fn postgres_migration_upgrades_pools_enabled_and_accounts_track() {
    let Some(db) = Database::empty().await else {
        return;
    };
    db.create_first_tables().await;
    // Simulate a pre-upgrade schema without `pools.enabled` and `accounts.track`.
    db.sql(
        "CREATE TABLE pools (
            name TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            strategy TEXT NOT NULL,
            reserve_threshold_pct SMALLINT NOT NULL DEFAULT 80,
            sticky_ttl_secs INTEGER NOT NULL DEFAULT 1800,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE accounts (
            id TEXT PRIMARY KEY,
            uid TEXT NOT NULL UNIQUE,
            pool_name TEXT NOT NULL REFERENCES pools(name) ON DELETE RESTRICT,
            provider TEXT NOT NULL,
            auth_class TEXT NOT NULL,
            priority INTEGER NOT NULL DEFAULT 100,
            weight INTEGER NOT NULL DEFAULT 1,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            max_concurrency INTEGER NOT NULL DEFAULT 0,
            models TEXT[] NOT NULL DEFAULT '{}',
            last_turn BIGINT NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        INSERT INTO pools (name, provider, strategy) VALUES ('legacy-pool', 'anthropic', 'priority');",
    )
    .await;

    let store = db.store();
    store.run_migrations().await.expect("additive upgrade");

    let pools = store.list_pools().await.unwrap();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].pool.name, "legacy-pool");
    assert!(pools[0].pool.enabled);

    let mut acc = Account::new(
        "legacy-acc",
        "legacy-pool",
        ProviderKind::Anthropic,
        CredentialKind::None,
    );
    acc.track = Some(Track::OAuthOfficialSdkCli);
    let created = store
        .create_account_with_credential(&acc, None, at(0))
        .await
        .unwrap();
    assert_eq!(created.track, Some(Track::OAuthOfficialSdkCli));
}

#[tokio::test]
async fn postgres_unreadable_provider_account_warns_and_deletes_by_id() {
    let Some(db) = Database::with_tables().await else {
        return;
    };
    capture_logs();
    let store = db.store();
    let pool_name = unique("unreadable-pool");
    let bad_acc_id = unique("unreadable-acc");

    let pool = Pool::new(&pool_name, ProviderKind::Anthropic, Strategy::Priority);
    store.create_pool(&pool, at(0)).await.unwrap();

    // Insert an account row with an unknown provider value directly via SQL.
    db.sql(&format!(
        "INSERT INTO accounts (id, uid, pool_name, provider, auth_class) \
         VALUES ('{bad_acc_id}', 'uid-{bad_acc_id}', '{pool_name}', 'future_provider_v99', 'api_key')"
    ))
    .await;

    // list_accounts skips it and emits a warning naming the account ID.
    let listed = store.list_accounts(at(0)).await.unwrap();
    assert!(listed.iter().all(|a| a.state.account.id != bad_acc_id));
    assert!(
        logs().contains(&bad_acc_id),
        "expected tracing::warn! containing unreadable account id {bad_acc_id}"
    );

    // Deleting the pool fails with Conflict while the unreadable row exists.
    assert!(matches!(
        store.delete_pool(&pool_name).await,
        Err(StoreError::Conflict(_))
    ));

    // delete_account deletes by ID regardless of provider parseability, unblocking delete_pool.
    assert!(store.delete_account(&bad_acc_id).await.unwrap());
    assert!(store.delete_pool(&pool_name).await.unwrap());
}
