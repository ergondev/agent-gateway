use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use gateway_core::{CredentialKind, ProviderKind, Track};
use gateway_pools::{
    Account, AffinityStore, Binding, CooldownPolicy, CredentialStore, Credentials, DryRunRequest,
    EnvelopeKeys, Failure, FailureKind, InMemoryPoolStore, Pool, PoolScheduler, PoolStore,
    SchedulerConfig, Secret, SelectError, SelectRequest, SessionKey, SkipReason, Strategy,
};

#[tokio::test]
async fn pool_enabled_list_delete_and_clear_cooldown_round_trip() {
    let store = Arc::new(InMemoryPoolStore::new());
    let now = Utc::now();

    let mut pool = Pool::new("claude-main", ProviderKind::Anthropic, Strategy::Priority);
    assert!(pool.enabled);
    store.put_pool(&pool, now).await.unwrap();

    let pools = store.list_pools().await.unwrap();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].pool.name, "claude-main");
    assert!(pools[0].pool.enabled);

    let acc = Account::new(
        "acc-1",
        "claude-main",
        ProviderKind::Anthropic,
        CredentialKind::ApiKey,
    );
    let stored_acc = store.put_account(&acc, now).await.unwrap();
    let acc_ref = stored_acc.reference().unwrap();

    // Deleting a non-empty pool fails with Conflict.
    let err = store.delete_pool("claude-main").await.unwrap_err();
    assert!(
        matches!(err, gateway_store::StoreError::Conflict(_)),
        "expected Conflict, got {err:?}"
    );

    // Record a cooldown and verify list_accounts + clear_cooldown.
    let failure = Failure {
        account: acc_ref.clone(),
        model: None,
        kind: FailureKind::RateLimited,
        retry_at: None,
        sent_at: now,
    };
    store
        .record_failure(&failure, &CooldownPolicy::default(), now)
        .await
        .unwrap();

    let accounts = store.list_accounts(now).await.unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].state.cooldowns.len(), 1);

    assert!(store.clear_cooldown("acc-1", now).await.unwrap());
    assert!(!store.clear_cooldown("acc-1", now).await.unwrap());
    assert!(store.list_accounts(now).await.unwrap()[0]
        .state
        .cooldowns
        .is_empty());

    // Disabling the pool persists and blocks live selection with PoolDisabled.
    pool.enabled = false;
    store
        .put_pool(&pool, now + TimeDelta::seconds(1))
        .await
        .unwrap();
    assert!(!store.list_pools().await.unwrap()[0].pool.enabled);

    let keys = EnvelopeKeys::ephemeral().unwrap();
    let sealed = keys
        .seal(&acc_ref, &Credentials::ApiKey(Secret::new("sk-test-123")))
        .unwrap();
    store.put_credentials(&acc_ref, &sealed, now).await.unwrap();

    let scheduler = PoolScheduler::new(store.clone(), store.clone(), SchedulerConfig::default());
    let req = SelectRequest::new("claude-main", "app-1", Track::DirectHttp, "req-1");
    let err = scheduler.select(&req, now).await.unwrap_err();
    match err {
        SelectError::NoAccount { skipped, .. } => {
            assert_eq!(skipped.len(), 1);
            assert_eq!(skipped[0].reason, SkipReason::PoolDisabled);
        }
        other => panic!("expected NoAccount with PoolDisabled, got {other:?}"),
    }

    // Delete account, then delete pool succeeds; second delete returns false.
    assert!(store.delete_account("acc-1").await.unwrap());
    assert!(store.delete_pool("claude-main").await.unwrap());
    assert!(!store.delete_pool("claude-main").await.unwrap());
}

#[tokio::test]
async fn dry_run_is_side_effect_free_and_respects_sticky_and_optional_track() {
    let store = Arc::new(InMemoryPoolStore::new());
    let now = Utc::now();
    let keys = EnvelopeKeys::ephemeral().unwrap();

    let pool = Pool::new("rr-pool", ProviderKind::OpenAi, Strategy::RoundRobin);
    store.put_pool(&pool, now).await.unwrap();

    for (id, priority) in [("acc-a", 1), ("acc-b", 2)] {
        let mut acc = Account::new(id, "rr-pool", ProviderKind::OpenAi, CredentialKind::ApiKey);
        acc.priority = priority;
        let stored = store.put_account(&acc, now).await.unwrap();
        let acc_ref = stored.reference().unwrap();
        let sealed = keys
            .seal(
                &acc_ref,
                &Credentials::ApiKey(Secret::new(format!("key-{id}"))),
            )
            .unwrap();
        store.put_credentials(&acc_ref, &sealed, now).await.unwrap();
    }

    let scheduler = PoolScheduler::new(store.clone(), store.clone(), SchedulerConfig::default());
    let dry_req = DryRunRequest {
        pool: "rr-pool".to_string(),
        app: "app-1".to_string(),
        track: None,
        model: Some("gpt-5".to_string()),
        session: Some("sess-42".to_string()),
        request_id: "dry-1".to_string(),
    };

    let first = scheduler.dry_run(&dry_req, now).await.unwrap();
    assert_eq!(first.candidates.len(), 2);
    assert!(first.selected.is_some());
    assert!(!first.selected.as_ref().unwrap().sticky);

    // Dry run must not bind affinity.
    let session_key = SessionKey::new("rr-pool", "app-1", "sess-42");
    assert!(store.binding(&session_key, now).await.unwrap().is_none());

    // When a sticky binding exists, dry run reports it without mutating it.
    let binding = Binding {
        account_id: "acc-b".to_string(),
        expires_at: now + TimeDelta::from_std(Duration::from_secs(600)).unwrap(),
    };
    store.bind(&session_key, None, &binding, now).await.unwrap();

    let second = scheduler.dry_run(&dry_req, now).await.unwrap();
    let selected = second.selected.expect("sticky account should be selected");
    assert_eq!(selected.account.id, "acc-b");
    assert!(selected.sticky);
}

#[test]
fn envelope_keys_parse_and_round_trip() {
    let raw_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let parsed = EnvelopeKeys::parse(&format!("k1:{raw_key}")).unwrap();
    let acc_ref = gateway_pools::AccountRef {
        id: "acc-1".to_string(),
        uid: "uid-1".to_string(),
        provider: ProviderKind::Anthropic,
        auth_class: CredentialKind::ApiKey,
    };
    let sealed = parsed
        .seal(
            &acc_ref,
            &Credentials::ApiKey(Secret::new("sk-live-secret")),
        )
        .unwrap();
    let opened = parsed.open(&acc_ref, &sealed).unwrap();
    match opened {
        Credentials::ApiKey(secret) => assert_eq!(secret.expose(), "sk-live-secret"),
        other => panic!("expected ApiKey, got {other:?}"),
    }
}
