use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use chrono::{TimeDelta, Utc};
use gateway_admin::grpc::proto::{self, admin_service_client::AdminServiceClient};
use gateway_core::{
    AdminToken, CredentialKind, GatewayConfig, ProviderKind, Track, UpstreamConfig,
};
use gateway_pools::{
    Account, AffinityStore, Binding, CooldownPolicy, CredentialStore, Credentials, EnvelopeKeys,
    Failure, FailureKind, LoginPage, OAuthRefreshManager, OAuthTokens, Pool, PostgresPoolStore,
    RefreshConfig, RefreshFailure, RefreshResult, RefreshStart, RefreshTicket, Secret, SelectError,
    SelectRequest, SessionKey, Strategy, TokenRefresher, UnstoredRefresh, WindowKind,
};
use gateway_server::serve::serve;
use gateway_server::{
    build_router, compute_shutdown_budgets, persist_unstored_refreshes, recover_unstored_refreshes,
    report_quota_headers, run_maintenance_cycle, spawn_pool_maintenance, AppState,
    DelegatedTokenRefresher, HeaderQuotaReader, PoolRuntime, QuotaReader,
    DEFAULT_REFRESH_DRAIN_TIMEOUT,
};
use gateway_store::{PostgresStore, StoreError};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

fn sign_grpc<T>(msg: T) -> tonic::Request<T> {
    let mut req = tonic::Request::new(msg);
    req.metadata_mut()
        .insert("authorization", "Bearer grpc-pool-token".parse().unwrap());
    req
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer test-admin-token");
    let req_body = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, parsed)
}

#[tokio::test]
async fn admin_rest_and_ui_pool_lifecycle_end_to_end() {
    let config = GatewayConfig {
        admin_ui_enabled: true,
        ..GatewayConfig::default()
    };
    let state = AppState::new(config).with_admin_token(AdminToken::new("test-admin-token"));
    let pool_store = state.pool_runtime.pool_store();
    let app = build_router(state);

    // Web console serves /ui/ when enabled.
    let ui_resp = app
        .clone()
        .oneshot(Request::builder().uri("/ui/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);

    // Create pool.
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/admin/pools",
        Some(json!({
            "name": "anthropic-main",
            "provider": "anthropic",
            "strategy": "priority",
            "reserve_threshold_pct": 85,
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // List pools reflects persisted state.
    let (status, pools) = send_json(&app, Method::GET, "/v1/admin/pools", None).await;
    assert_eq!(status, StatusCode::OK);
    let items = pools["pools"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "anthropic-main");
    assert_eq!(items[0]["enabled"], true);
    assert_eq!(items[0]["reserve_threshold_pct"], 85);

    // Create account with API key (must be sealed, never echoed).
    let secret_key = "sk-ant-api03-never-leak-this-value";
    let (status, created_acc) = send_json(
        &app,
        Method::POST,
        "/v1/admin/accounts",
        Some(json!({
            "id": "anth-1",
            "provider": "anthropic",
            "track": "direct_http",
            "credential_kind": "api_key",
            "pool_name": "anthropic-main",
            "priority": 1,
            "enabled": true,
            "api_key": secret_key
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created_acc["has_credentials"], true);
    assert!(!created_acc.to_string().contains(secret_key));

    // Dry-run selects anth-1.
    let (status, dry_run) = send_json(
        &app,
        Method::POST,
        "/v1/admin/dry-run/route",
        Some(json!({
            "provider": "anthropic",
            "pool_name": "anthropic-main",
            "model": "claude-sonnet-4-6"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dry_run["outcome"], "routable");
    assert_eq!(dry_run["selected"]["account_id"], "anth-1");

    // Disable pool via PUT -> dry-run reports pool_disabled.
    let (status, updated_pool) = send_json(
        &app,
        Method::PUT,
        "/v1/admin/pools/anthropic-main",
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated_pool["enabled"], false);

    let (status, dry_disabled) = send_json(
        &app,
        Method::POST,
        "/v1/admin/dry-run/route",
        Some(json!({
            "provider": "anthropic",
            "pool_name": "anthropic-main",
            "model": "claude-sonnet-4-6"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dry_disabled["outcome"], "rejected");
    assert!(dry_disabled["selected"].is_null());
    assert_eq!(
        dry_disabled["candidates"][0]["skip_reasons"][0],
        "pool_disabled"
    );

    // Re-enable pool.
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/v1/admin/pools/anthropic-main",
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Put account on cooldown, then clear it via Admin REST API.
    let acc = pool_store.account("anth-1").await.unwrap().unwrap();
    let now = Utc::now();
    let failure = Failure {
        account: acc.reference().unwrap(),
        model: None,
        kind: FailureKind::RateLimited,
        retry_at: None,
        sent_at: now,
    };
    pool_store
        .record_failure(&failure, &CooldownPolicy::default(), now)
        .await
        .unwrap();

    let (status, cleared) = send_json(
        &app,
        Method::POST,
        "/v1/admin/accounts/anth-1/cooldown-reset",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cleared["reset_accounts"], json!(["anth-1"]));

    // Deleting pool while account still exists returns 409 Conflict.
    let (status, _) = send_json(&app, Method::DELETE, "/v1/admin/pools/anthropic-main", None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Delete account, then delete pool succeeds.
    let (status, _) = send_json(&app, Method::DELETE, "/v1/admin/accounts/anth-1", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = send_json(&app, Method::DELETE, "/v1/admin/pools/anthropic-main", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn admin_grpc_pools_accounts_and_dry_run_work_on_wired_server() {
    let config = GatewayConfig::default();
    let limits = config.limits.clone();
    let state = AppState::new(config).with_admin_token(AdminToken::new("grpc-pool-token"));

    // Seed one pool and account via PoolStore.
    let now = Utc::now();
    let pool = Pool::new("openai-main", ProviderKind::OpenAi, Strategy::Priority);
    state
        .pool_runtime
        .pool_store()
        .put_pool(&pool, now)
        .await
        .unwrap();
    let acc = Account::new(
        "oai-1",
        "openai-main",
        ProviderKind::OpenAi,
        CredentialKind::Local,
    );
    state
        .pool_runtime
        .pool_store()
        .put_account(&acc, now)
        .await
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, router, &limits, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = AdminServiceClient::new(channel);

    let pools = client
        .list_pools(sign_grpc(proto::ListPoolsRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pools.pools.len(), 1);
    assert_eq!(pools.pools[0].name, "openai-main");

    let accounts = client
        .list_accounts(sign_grpc(proto::ListAccountsRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(accounts.accounts.len(), 1);
    assert_eq!(accounts.accounts[0].id, "oai-1");

    let dry_run = client
        .inspect_dry_run_route(sign_grpc(proto::InspectDryRunRouteRequest {
            provider: Some("openai".to_string()),
            pool_name: Some("openai-main".to_string()),
            model: "gpt-5".to_string(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(dry_run.outcome(), proto::RouteOutcome::Routable);
    assert_eq!(dry_run.selected.unwrap().account_id, "oai-1");

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

struct CountingRefresher {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl TokenRefresher for CountingRefresher {
    async fn refresh(
        &self,
        _account: &Account,
        _refresh_token: &Secret,
    ) -> Result<OAuthTokens, RefreshFailure> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(OAuthTokens {
            access_token: Secret::new(format!("access-new-{n}")),
            refresh_token: Some(Secret::new(format!("refresh-new-{n}"))),
            expires_at: Some(Utc::now() + TimeDelta::hours(2)),
        })
    }
}

#[tokio::test]
async fn delegated_refresher_maintenance_cycle_and_drain_work() {
    let calls = Arc::new(AtomicUsize::new(0));
    let refresher = Arc::new(DelegatedTokenRefresher::new().with_provider(
        ProviderKind::Anthropic,
        Arc::new(CountingRefresher {
            calls: calls.clone(),
        }),
    ));
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let runtime = PoolRuntime::in_memory("pod-test-1", Some(keys.clone()), refresher.clone());
    let now = Utc::now();

    // Unconfigured provider returns not_sent without consuming token.
    let oai_acc = Account::new(
        "oai-oauth",
        "p",
        ProviderKind::OpenAi,
        CredentialKind::OAuth,
    );
    let err = refresher
        .refresh(&oai_acc, &Secret::new("rt-1"))
        .await
        .unwrap_err();
    assert_eq!(err.code, "provider_refresher_not_configured");

    // Seed an expiring Anthropic OAuth account and an expired affinity binding.
    let pool = Pool::new("oauth-pool", ProviderKind::Anthropic, Strategy::Priority);
    runtime.pool_store().put_pool(&pool, now).await.unwrap();
    let acc = Account::new(
        "anth-oauth",
        "oauth-pool",
        ProviderKind::Anthropic,
        CredentialKind::OAuth,
    );
    let stored = runtime.pool_store().put_account(&acc, now).await.unwrap();
    let acc_ref = stored.reference().unwrap();
    let sealed = keys
        .seal(
            &acc_ref,
            &Credentials::OAuth(OAuthTokens {
                access_token: Secret::new("access-old"),
                refresh_token: Some(Secret::new("refresh-old")),
                expires_at: Some(now + TimeDelta::seconds(30)),
            }),
        )
        .unwrap();
    runtime
        .credential_store()
        .put_credentials(&acc_ref, &sealed, now)
        .await
        .unwrap();

    let expired_key = SessionKey::new("app-1", "oauth-pool", "expired-session");
    let expired_binding = Binding {
        account_id: "anth-oauth".to_string(),
        expires_at: now - TimeDelta::seconds(5),
    };
    runtime
        .affinity_store()
        .bind(
            &expired_key,
            None,
            &expired_binding,
            now - TimeDelta::seconds(60),
        )
        .await
        .unwrap();

    // Run one maintenance cycle: purges expired affinity and refreshes due OAuth login.
    let manager = runtime.refresh_manager().unwrap();
    run_maintenance_cycle(
        runtime.affinity_store().as_ref(),
        Some(manager.as_ref()),
        now,
    )
    .await;

    assert!(runtime
        .affinity_store()
        .binding(&expired_key, now)
        .await
        .unwrap()
        .is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Background maintenance task starts and cancels cleanly on shutdown.
    let cancel = CancellationToken::new();
    let handle = spawn_pool_maintenance(
        runtime.affinity_store(),
        runtime.refresh_manager(),
        Duration::from_millis(50),
        cancel,
    );
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert!(handle.shutdown(Duration::from_secs(2)).await);

    // Drain completes cleanly with no unfinished or unstored refreshes.
    let drained = manager.drain(DEFAULT_REFRESH_DRAIN_TIMEOUT).await;
    assert!(drained.unfinished.is_empty());
    assert!(drained.unstored.is_empty());
}

#[tokio::test]
async fn header_quota_reader_extracts_and_reports_readings() {
    let reader = HeaderQuotaReader::new();
    let mut headers = HeaderMap::new();
    headers.insert("x-quota-5h-used-pct", HeaderValue::from_static("72.5"));
    headers.insert(
        "x-quota-5h-resets-at",
        HeaderValue::from_static("2026-12-26T00:00:00Z"),
    );
    headers.insert(
        "anthropic-ratelimit-unified-7d-utilization",
        HeaderValue::from_static("0.45"),
    );
    headers.insert(
        "x-quota-day-used-pct",
        HeaderValue::from_static("not-a-num"),
    );

    let now = Utc::now();
    let readings = reader.read_quota(&headers, Some("claude-sonnet-4-6"), now);
    assert_eq!(readings.len(), 2);
    assert_eq!(readings[0].kind, WindowKind::FiveHour);
    assert_eq!(readings[0].model.as_deref(), Some("claude-sonnet-4-6"));
    assert!((readings[0].used_pct - 72.5).abs() < f64::EPSILON);
    assert_eq!(readings[1].kind, WindowKind::Weekly);
    // Unified 5h/7d utilization headers are account-wide (`model: None`).
    assert_eq!(readings[1].model, None);
    assert!((readings[1].used_pct - 45.0).abs() < f64::EPSILON);

    // Report extracted readings into PoolScheduler.
    let runtime = PoolRuntime::in_memory(
        "pod-quota",
        Some(Arc::new(EnvelopeKeys::ephemeral().unwrap())),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let pool = Pool::new("quota-pool", ProviderKind::Anthropic, Strategy::Priority);
    runtime.pool_store().put_pool(&pool, now).await.unwrap();
    let acc = Account::new(
        "q-1",
        "quota-pool",
        ProviderKind::Anthropic,
        CredentialKind::ApiKey,
    );
    let stored = runtime.pool_store().put_account(&acc, now).await.unwrap();
    let acc_ref = stored.reference().unwrap();

    report_quota_headers(
        runtime.scheduler(),
        &acc_ref,
        &reader,
        &headers,
        Some("claude-sonnet-4-6"),
        0,
        now,
    )
    .await
    .unwrap();

    let listed = runtime.pool_store().list_accounts(now).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state.windows.len(), 2);
}

#[test]
fn postgres_store_pool_accessor_feeds_postgres_pool_store() {
    // Compile-time + signature check that PostgresStore::pool() shares the deadpool_postgres::Pool
    // directly with PostgresPoolStore::from_pool().
    fn _wire(pg: &PostgresStore) -> PostgresPoolStore {
        PostgresPoolStore::from_pool(pg.pool().clone())
    }
    let _ = _wire as fn(&PostgresStore) -> PostgresPoolStore;
}

#[tokio::test]
async fn admin_concurrent_create_pool_and_account_return_one_201_and_rest_409() {
    let state = AppState::new(GatewayConfig::default())
        .with_admin_token(AdminToken::new("test-admin-token"));
    let app = build_router(state);

    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let app = app.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let (status, _) = send_json(
                &app,
                Method::POST,
                "/v1/admin/pools",
                Some(json!({
                    "name": "race-http-pool",
                    "provider": "anthropic",
                    "strategy": "priority",
                    "reserve_threshold_pct": 80,
                    "enabled": true
                })),
            )
            .await;
            status
        }));
    }
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::CREATED)
            .count(),
        1,
        "expected exactly one 201, got {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::CONFLICT)
            .count(),
        5,
        "expected five 409s, got {statuses:?}"
    );

    // Concurrent create_account returns exactly one 201 and rest 409.
    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let mut acc_tasks = Vec::new();
    for i in 0..6 {
        let app = app.clone();
        let barrier = barrier.clone();
        acc_tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let (status, _) = send_json(
                &app,
                Method::POST,
                "/v1/admin/accounts",
                Some(json!({
                    "id": "race-http-acc",
                    "provider": "anthropic",
                    "track": "direct_http",
                    "credential_kind": "api_key",
                    "pool_name": "race-http-pool",
                    "priority": 1,
                    "enabled": true,
                    "api_key": format!("sk-ant-race-{i}")
                })),
            )
            .await;
            status
        }));
    }
    let mut acc_statuses = Vec::new();
    for t in acc_tasks {
        acc_statuses.push(t.await.unwrap());
    }
    assert_eq!(
        acc_statuses
            .iter()
            .filter(|&&s| s == StatusCode::CREATED)
            .count(),
        1,
        "expected exactly one 201, got {acc_statuses:?}"
    );
    assert_eq!(
        acc_statuses
            .iter()
            .filter(|&&s| s == StatusCode::CONFLICT)
            .count(),
        5,
        "expected five 409s, got {acc_statuses:?}"
    );
}

#[tokio::test]
async fn admin_dry_run_propagates_real_app_name_and_preserves_credential_free_track() {
    let state = AppState::new(GatewayConfig::default())
        .with_admin_token(AdminToken::new("test-admin-token"));
    let affinity = state.pool_runtime.affinity_store();
    let app = build_router(state);

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/admin/pools",
        Some(json!({
            "name": "sticky-http",
            "provider": "anthropic",
            "strategy": "priority",
            "reserve_threshold_pct": 80,
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Create two accounts: a-1 (priority 1) and a-2 (priority 2), plus a credential-free OAuth track account.
    for (id, prio) in [("a-1", 1), ("a-2", 2)] {
        let (status, _) = send_json(
            &app,
            Method::POST,
            "/v1/admin/accounts",
            Some(json!({
                "id": id,
                "provider": "anthropic",
                "track": "direct_http",
                "credential_kind": "api_key",
                "pool_name": "sticky-http",
                "priority": prio,
                "enabled": true,
                "api_key": format!("sk-{id}")
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    let (status, oauth_none) = send_json(
        &app,
        Method::POST,
        "/v1/admin/accounts",
        Some(json!({
            "id": "a-oauth-none",
            "provider": "anthropic",
            "track": "oauth_official_sdk_cli",
            "credential_kind": "none",
            "pool_name": "sticky-http",
            "priority": 10,
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(oauth_none["track"], "oauth_official_sdk_cli");

    // Verify track is preserved on GET /v1/admin/accounts.
    let (status, listed) = send_json(&app, Method::GET, "/v1/admin/accounts", None).await;
    assert_eq!(status, StatusCode::OK);
    let found = listed["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "a-oauth-none")
        .unwrap();
    assert_eq!(found["track"], "oauth_official_sdk_cli");

    // Create a sticky binding for app "billing-svc" -> a-2.
    let now = Utc::now();
    let key = SessionKey::new("sticky-http", "billing-svc", "sess-77");
    affinity
        .bind(
            &key,
            None,
            &Binding {
                account_id: "a-2".to_string(),
                expires_at: now + TimeDelta::minutes(10),
            },
            now,
        )
        .await
        .unwrap();

    // Create app "billing-svc" so app policy checks pass (empty denylist permits all models).
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/v1/admin/apps/billing-svc",
        Some(json!({ "model_policy_mode": "denylist", "allowed_models": [] })),
    )
    .await;
    assert!(
        status.is_success(),
        "expected 2xx creating app, got {status}"
    );

    // Dry-run with app_name = "billing-svc" must predict sticky a-2 (not hardcoded "admin-dry-run").
    let (status, dry_sticky) = send_json(
        &app,
        Method::POST,
        "/v1/admin/dry-run/route",
        Some(json!({
            "app_name": "billing-svc",
            "provider": "anthropic",
            "pool_name": "sticky-http",
            "model": "claude-sonnet-4-6",
            "session_id": "sess-77"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {dry_sticky}");
    assert_eq!(dry_sticky["outcome"], "routable");
    assert_eq!(dry_sticky["selected"]["account_id"], "a-2");
    assert_eq!(
        dry_sticky["selected"]["reason"],
        "sticky session affinity in pool \"sticky-http\""
    );
}

#[tokio::test]
async fn unified_quota_100_pct_reported_on_model_a_holds_back_model_b() {
    let runtime = PoolRuntime::in_memory(
        "pod-unified",
        Some(Arc::new(EnvelopeKeys::ephemeral().unwrap())),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let now = Utc::now();
    let pool = Pool::new("unified-pool", ProviderKind::Anthropic, Strategy::Priority);
    runtime.pool_store().create_pool(&pool, now).await.unwrap();

    let keys = EnvelopeKeys::ephemeral().unwrap();
    let acc = Account::new(
        "u-1",
        "unified-pool",
        ProviderKind::Anthropic,
        CredentialKind::ApiKey,
    );
    let stored = runtime
        .pool_store()
        .create_account_with_credential(
            &acc,
            Some((&keys, &Credentials::ApiKey(Secret::new("sk-u-1")))),
            now,
        )
        .await
        .unwrap();
    let acc_ref = stored.reference().unwrap();

    // Report 100% unified 5h utilization on model-a.
    let mut headers = HeaderMap::new();
    headers.insert(
        "anthropic-ratelimit-unified-5h-utilization",
        HeaderValue::from_static("1.0"),
    );
    report_quota_headers(
        runtime.scheduler(),
        &acc_ref,
        runtime.quota_reader().as_ref(),
        &headers,
        Some("model-a"),
        0,
        now,
    )
    .await
    .unwrap();

    // Selecting model-b must now be held back because unified quota is account-wide (`model: None`).
    let mut req = SelectRequest::new("unified-pool", "app-1", Track::DirectHttp, "req-b");
    req.model = Some("model-b".to_string());
    let err = runtime.scheduler().select(&req, now).await.unwrap_err();
    assert!(
        matches!(err, SelectError::NoAccount { .. }),
        "expected u-1 to be held back for model-b, got {err:?}"
    );
}

#[tokio::test]
async fn proxy_route_reports_unified_quota_headers_into_pool_scheduler() {
    // Start a mock upstream that returns unified 5h utilization = 1.0.
    let upstream_app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async {
            let mut resp = axum::response::Response::new(Body::from(
                r#"{"id":"chatcmpl_1","object":"chat.completion","choices":[]}"#,
            ));
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            resp.headers_mut().insert(
                "anthropic-ratelimit-unified-5h-utilization",
                HeaderValue::from_static("1.0"),
            );
            resp
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream_app).await.unwrap();
    });

    let mut config = GatewayConfig::default();
    config.upstreams.push(UpstreamConfig {
        name: "local-proxy-1".to_string(),
        provider: ProviderKind::LocalLlm,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::None,
        auth_mode: None,
        api_key: None,
        base_url: Some(format!("http://{upstream_addr}")),
        headers: Default::default(),
        enabled: true,
    });
    let state = AppState::new(config).with_admin_token(AdminToken::new("test-admin-token"));
    let now = Utc::now();
    let pool = Pool::new("proxy-q-pool", ProviderKind::LocalLlm, Strategy::Priority);
    state
        .pool_runtime
        .pool_store()
        .create_pool(&pool, now)
        .await
        .unwrap();
    let acc = Account::new(
        "local-proxy-1",
        "proxy-q-pool",
        ProviderKind::LocalLlm,
        CredentialKind::None,
    );
    state
        .pool_runtime
        .pool_store()
        .create_account_with_credential(&acc, None, now)
        .await
        .unwrap();

    let router = build_router(state.clone());
    // Mint an app token via the Admin REST API.
    let (status, app_resp) = send_json(
        &router,
        Method::PUT,
        "/v1/admin/apps/proxy-app",
        Some(json!({
            "model_policy_mode": "denylist",
            "allowed_models": []
        })),
    )
    .await;
    assert!(
        status.is_success(),
        "expected 2xx, got {status}: {app_resp}"
    );
    let raw_token = app_resp["token"].as_str().unwrap().to_string();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header("authorization", format!("Bearer {raw_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}"#,
        ))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify account-wide unified 5h window was recorded asynchronously with model: None.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let check_now = Utc::now();
        let accounts = state
            .pool_runtime
            .pool_store()
            .list_accounts(check_now)
            .await
            .unwrap();
        assert_eq!(accounts.len(), 1);
        let recorded = accounts[0].state.windows.iter().any(|w| {
            w.kind == WindowKind::FiveHour && w.model.is_none() && w.used_pct(check_now) >= 99.9
        });
        if recorded {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "expected account-wide 100% 5h window, got {:?}",
            accounts[0].state.windows
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    server.abort();
}

#[tokio::test]
async fn empty_delegated_refresher_does_not_increment_failure_counts() {
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let runtime = PoolRuntime::in_memory(
        "pod-empty-refresher",
        Some(keys.clone()),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let now = Utc::now();
    let pool = Pool::new("oauth-idle", ProviderKind::Anthropic, Strategy::Priority);
    runtime.pool_store().create_pool(&pool, now).await.unwrap();
    let acc = Account::new(
        "anth-expiring",
        "oauth-idle",
        ProviderKind::Anthropic,
        CredentialKind::OAuth,
    );
    let stored = runtime
        .pool_store()
        .create_account_with_credential(
            &acc,
            Some((
                &keys,
                &Credentials::OAuth(OAuthTokens {
                    access_token: Secret::new("at-old"),
                    refresh_token: Some(Secret::new("rt-old")),
                    expires_at: Some(now + TimeDelta::seconds(30)),
                }),
            )),
            now,
        )
        .await
        .unwrap();
    let acc_ref = stored.reference().unwrap();

    let manager = runtime.refresh_manager().unwrap();
    run_maintenance_cycle(
        runtime.affinity_store().as_ref(),
        Some(manager.as_ref()),
        now,
    )
    .await;

    let creds = runtime
        .credential_store()
        .credentials(&acc_ref)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(creds.refresh.failures, 0);
    assert!(creds.refresh.retry_at.is_none());
    assert!(creds.refresh.last_error.is_none());
}

struct SlowAffinityStore {
    started: Arc<tokio::sync::Notify>,
    ticks_after_cancel: Arc<AtomicUsize>,
    cancelled: CancellationToken,
}

#[async_trait]
impl AffinityStore for SlowAffinityStore {
    async fn binding(
        &self,
        _key: &SessionKey,
        _now: chrono::DateTime<Utc>,
    ) -> Result<Option<Binding>, StoreError> {
        Ok(None)
    }

    async fn bind(
        &self,
        _key: &SessionKey,
        _expected: Option<&str>,
        binding: &Binding,
        _now: chrono::DateTime<Utc>,
    ) -> Result<Binding, StoreError> {
        Ok(binding.clone())
    }

    async fn purge(&self, _now: chrono::DateTime<Utc>) -> Result<u64, StoreError> {
        if self.cancelled.is_cancelled() {
            self.ticks_after_cancel.fetch_add(1, Ordering::SeqCst);
        }
        self.started.notify_one();
        // Simulate a slow/stalled purge that would outlive shutdown if not cancelled/aborted.
        tokio::time::sleep(Duration::from_secs(30)).await;
        Ok(0)
    }
}

#[tokio::test]
async fn maintenance_loop_stops_on_sigterm_cancel_and_does_not_run_after_shutdown() {
    let cancel = CancellationToken::new();
    let started = Arc::new(tokio::sync::Notify::new());
    let ticks_after_cancel = Arc::new(AtomicUsize::new(0));
    let slow_store = Arc::new(SlowAffinityStore {
        started: started.clone(),
        ticks_after_cancel: ticks_after_cancel.clone(),
        cancelled: cancel.clone(),
    });

    let handle =
        spawn_pool_maintenance(slow_store, None, Duration::from_millis(20), cancel.clone());
    // Wait until the first slow maintenance cycle starts.
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("maintenance cycle should start");

    // Trigger cooperative cancellation (SIGTERM) and assert shutdown returns quickly.
    let t0 = std::time::Instant::now();
    cancel.cancel();
    let clean = handle.shutdown(Duration::from_millis(200)).await;
    assert!(clean, "cooperative select should exit cleanly on cancel");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "shutdown should not wait for 30s stalled purge"
    );

    // Wait briefly and confirm no further purge ticks occurred after cancel.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(ticks_after_cancel.load(Ordering::SeqCst), 0);
}

#[test]
fn shutdown_budgets_stay_within_kubernetes_30s_grace_period() {
    let b = compute_shutdown_budgets(Duration::from_secs(30));
    assert!(b.total <= Duration::from_secs(25));
    assert_eq!(
        b.serve + b.maintenance + b.refresh_drain + b.unstored_persist,
        b.total
    );
}

struct FailingCredentialStore;

#[async_trait]
impl CredentialStore for FailingCredentialStore {
    async fn credentials(
        &self,
        _account: &gateway_pools::AccountRef,
    ) -> Result<Option<gateway_pools::StoredCredentials>, StoreError> {
        Err(StoreError::Backend("db unreachable".to_string()))
    }

    async fn put_credentials(
        &self,
        _account: &gateway_pools::AccountRef,
        _sealed: &gateway_pools::SealedCredentials,
        _now: chrono::DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        Err(StoreError::Backend("db unreachable".to_string()))
    }

    async fn replace_envelope(
        &self,
        _account: &gateway_pools::AccountRef,
        _version: i64,
        _envelope: &[u8],
    ) -> Result<bool, StoreError> {
        Err(StoreError::Backend("db unreachable".to_string()))
    }

    async fn begin_refresh(
        &self,
        _start: &RefreshStart,
        _now: chrono::DateTime<Utc>,
    ) -> Result<gateway_pools::BeginRefresh, StoreError> {
        Err(StoreError::Backend("db unreachable".to_string()))
    }

    async fn finish_refresh(
        &self,
        _ticket: &RefreshTicket,
        _result: &RefreshResult,
        _now: chrono::DateTime<Utc>,
    ) -> Result<gateway_pools::FinishRefresh, StoreError> {
        Err(StoreError::Backend("db unreachable".to_string()))
    }

    async fn expiring(
        &self,
        _before: chrono::DateTime<Utc>,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<LoginPage, StoreError> {
        Err(StoreError::Backend("db unreachable".to_string()))
    }

    async fn all_credentials(
        &self,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<LoginPage, StoreError> {
        Err(StoreError::Backend("db unreachable".to_string()))
    }
}

#[tokio::test]
async fn persist_unstored_refreshes_writes_sealed_fallback_and_recovers_on_startup() {
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let failing_manager = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );

    // Prepare a healthy store with an active refresh ticket so startup recovery replays as Stored.
    let now = Utc::now();
    let healthy_runtime = PoolRuntime::in_memory(
        "pod-recover",
        Some(keys.clone()),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let pool = Pool::new("recover-pool", ProviderKind::Anthropic, Strategy::Priority);
    healthy_runtime
        .pool_store()
        .create_pool(&pool, now)
        .await
        .unwrap();
    let acc = Account::new(
        "acc-unstored",
        "recover-pool",
        ProviderKind::Anthropic,
        CredentialKind::OAuth,
    );
    let stored_acc = healthy_runtime
        .pool_store()
        .create_account_with_credential(
            &acc,
            Some((
                &keys,
                &Credentials::OAuth(OAuthTokens {
                    access_token: Secret::new("at-old-1"),
                    refresh_token: Some(Secret::new("rt-old-1")),
                    expires_at: Some(now + TimeDelta::minutes(5)),
                }),
            )),
            now,
        )
        .await
        .unwrap();
    let acc_ref = stored_acc.reference().unwrap();
    let initial_creds = healthy_runtime
        .credential_store()
        .credentials(&acc_ref)
        .await
        .unwrap()
        .unwrap();
    let ticket = match healthy_runtime
        .credential_store()
        .begin_refresh(
            &RefreshStart {
                account: acc_ref.clone(),
                attempt_id: "attempt-1".to_string(),
                holder: "pod-recover".to_string(),
                replaces: initial_creds.version,
                fingerprint: initial_creds
                    .sealed
                    .refresh_fingerprint
                    .clone()
                    .unwrap_or_default(),
                lease: Duration::from_secs(300),
                reusable_token: false,
            },
            now,
        )
        .await
        .unwrap()
    {
        gateway_pools::BeginRefresh::Go(ticket) => ticket,
        other => panic!("expected BeginRefresh::Go ticket, got {other:?}"),
    };

    let sealed = keys
        .seal(
            &acc_ref,
            &Credentials::OAuth(OAuthTokens {
                access_token: Secret::new("at-fresh-1"),
                refresh_token: Some(Secret::new("rt-fresh-1")),
                expires_at: Some(now + TimeDelta::hours(2)),
            }),
        )
        .unwrap();
    let unstored = vec![UnstoredRefresh {
        ticket,
        result: RefreshResult::Renewed(sealed),
    }];

    let fallback_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("gateway-unstored-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&fallback_path);

    let report = persist_unstored_refreshes(
        &failing_manager,
        &unstored,
        Duration::from_millis(500),
        Some(&fallback_path),
    )
    .await;
    assert!(report.stored_in_pool_store.is_empty());
    assert_eq!(report.written_to_fallback, vec!["acc-unstored"]);
    assert!(report.lost.is_empty());
    assert!(fallback_path.is_file());

    // Verify plaintext tokens are NOT in the fallback file (it's envelope-sealed).
    let file_text = std::fs::read_to_string(&fallback_path).unwrap();
    assert!(!file_text.contains("at-fresh-1"));
    assert!(!file_text.contains("rt-fresh-1"));

    // Startup recovery against the healthy store replays the file, stores the renewed token,
    // and removes the fallback file.
    let healthy_manager = healthy_runtime.refresh_manager().unwrap();
    let recovered = recover_unstored_refreshes(healthy_manager.as_ref(), &fallback_path).await;
    assert_eq!(recovered, 1);
    assert!(!fallback_path.exists());

    let after = healthy_runtime
        .credential_store()
        .credentials(&acc_ref)
        .await
        .unwrap()
        .unwrap();
    match keys.open(&acc_ref, &after.sealed).unwrap() {
        Credentials::OAuth(tokens) => {
            assert_eq!(tokens.access_token.expose(), "at-fresh-1");
            assert_eq!(
                tokens.refresh_token.as_ref().map(|s| s.expose()),
                Some("rt-fresh-1")
            );
        }
        other => panic!("expected OAuth credentials, got {other:?}"),
    }
}

fn make_sealed_unstored(
    keys: &EnvelopeKeys,
    account_id: &str,
    uid: &str,
    access: &str,
    refresh: &str,
) -> UnstoredRefresh {
    let now = Utc::now();
    let acc_ref = gateway_pools::AccountRef {
        id: account_id.to_string(),
        uid: uid.to_string(),
        provider: ProviderKind::Anthropic,
        auth_class: CredentialKind::OAuth,
    };
    let sealed = keys
        .seal(
            &acc_ref,
            &Credentials::OAuth(OAuthTokens {
                access_token: Secret::new(access),
                refresh_token: Some(Secret::new(refresh)),
                expires_at: Some(now + TimeDelta::hours(2)),
            }),
        )
        .unwrap();
    UnstoredRefresh {
        ticket: RefreshTicket {
            account: acc_ref,
            attempt_id: format!("attempt-{account_id}"),
            fingerprint: format!("fp-{account_id}"),
            failures: 0,
        },
        result: RefreshResult::Renewed(sealed),
    }
}

#[tokio::test]
async fn persist_unstored_refreshes_merges_existing_pending_entries_without_overwrite() {
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let failing_manager = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );
    let fallback_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("gateway-merge-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&fallback_path);

    // First write persists acc-A.
    let entry_a = make_sealed_unstored(&keys, "acc-A", "uid-A", "at-A", "rt-A");
    let r1 = persist_unstored_refreshes(
        &failing_manager,
        &[entry_a],
        Duration::from_millis(500),
        Some(&fallback_path),
    )
    .await;
    assert_eq!(r1.written_to_fallback, vec!["acc-A"]);
    assert!(r1.lost.is_empty());

    // Second write persists acc-B; acc-A must NOT be erased.
    let entry_b = make_sealed_unstored(&keys, "acc-B", "uid-B", "at-B", "rt-B");
    let r2 = persist_unstored_refreshes(
        &failing_manager,
        &[entry_b],
        Duration::from_millis(500),
        Some(&fallback_path),
    )
    .await;
    assert_eq!(r2.written_to_fallback, vec!["acc-B"]);
    assert!(r2.lost.is_empty());

    let raw = std::fs::read_to_string(&fallback_path).unwrap();
    assert!(
        raw.contains("acc-A"),
        "acc-A must be preserved after acc-B write"
    );
    assert!(raw.contains("acc-B"), "acc-B must be present");
    let _ = std::fs::remove_file(&fallback_path);
}

#[cfg(unix)]
#[tokio::test]
async fn sealed_fallback_rejects_symlink_and_permissive_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let failing_manager = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let pid = std::process::id();

    // 1) Planted symlink at fallback path must be rejected without modifying the symlink target.
    let target_file = tmp.join(format!("gateway-symlink-target-{pid}.txt"));
    let link_path = tmp.join(format!("gateway-symlink-fallback-{pid}.json"));
    let _ = std::fs::remove_file(&link_path);
    std::fs::write(&target_file, "sentinel-content").unwrap();
    symlink(&target_file, &link_path).unwrap();

    let entry = make_sealed_unstored(&keys, "acc-sym", "uid-sym", "at-sym", "rt-sym");
    let report = persist_unstored_refreshes(
        &failing_manager,
        std::slice::from_ref(&entry),
        Duration::from_millis(500),
        Some(&link_path),
    )
    .await;
    assert_eq!(report.lost, vec!["acc-sym"]);
    assert!(report.written_to_fallback.is_empty());
    assert_eq!(
        std::fs::read_to_string(&target_file).unwrap(),
        "sentinel-content",
        "symlink target must never be overwritten"
    );

    let healthy_runtime = PoolRuntime::in_memory(
        "pod-sym",
        Some(keys.clone()),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let recovered = recover_unstored_refreshes(
        healthy_runtime.refresh_manager().unwrap().as_ref(),
        &link_path,
    )
    .await;
    assert_eq!(recovered, 0);
    let _ = std::fs::remove_file(&link_path);
    let _ = std::fs::remove_file(&target_file);

    // 2) Pre-existing file with permissive 0o666 mode must be rejected on read and write.
    let perm_path = tmp.join(format!("gateway-perm-fallback-{pid}.json"));
    let _ = std::fs::remove_file(&perm_path);
    std::fs::write(&perm_path, "[]").unwrap();
    std::fs::set_permissions(&perm_path, std::fs::Permissions::from_mode(0o666)).unwrap();

    let recovered = recover_unstored_refreshes(
        healthy_runtime.refresh_manager().unwrap().as_ref(),
        &perm_path,
    )
    .await;
    assert_eq!(recovered, 0);
    let report = persist_unstored_refreshes(
        &failing_manager,
        std::slice::from_ref(&entry),
        Duration::from_millis(500),
        Some(&perm_path),
    )
    .await;
    assert_eq!(report.lost, vec!["acc-sym"]);
    assert!(report.written_to_fallback.is_empty());
    let _ = std::fs::remove_file(&perm_path);

    // 3) Pre-existing file with mode 0o700 (execute bit set) must also be rejected.
    let exec_path = tmp.join(format!("gateway-exec-fallback-{pid}.json"));
    let _ = std::fs::remove_file(&exec_path);
    std::fs::write(&exec_path, "[]").unwrap();
    std::fs::set_permissions(&exec_path, std::fs::Permissions::from_mode(0o700)).unwrap();

    let recovered = recover_unstored_refreshes(
        healthy_runtime.refresh_manager().unwrap().as_ref(),
        &exec_path,
    )
    .await;
    assert_eq!(recovered, 0);
    let report = persist_unstored_refreshes(
        &failing_manager,
        &[entry],
        Duration::from_millis(500),
        Some(&exec_path),
    )
    .await;
    assert_eq!(report.lost, vec!["acc-sym"]);
    assert!(report.written_to_fallback.is_empty());
    let _ = std::fs::remove_file(&exec_path);
}

struct PartialRecoveryCredentialStore {
    inner: Arc<gateway_pools::InMemoryPoolStore>,
    fail_account: String,
}

#[async_trait]
impl CredentialStore for PartialRecoveryCredentialStore {
    async fn credentials(
        &self,
        account: &gateway_pools::AccountRef,
    ) -> Result<Option<gateway_pools::StoredCredentials>, StoreError> {
        self.inner.credentials(account).await
    }

    async fn put_credentials(
        &self,
        account: &gateway_pools::AccountRef,
        sealed: &gateway_pools::SealedCredentials,
        now: chrono::DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        self.inner.put_credentials(account, sealed, now).await
    }

    async fn replace_envelope(
        &self,
        account: &gateway_pools::AccountRef,
        version: i64,
        envelope: &[u8],
    ) -> Result<bool, StoreError> {
        self.inner
            .replace_envelope(account, version, envelope)
            .await
    }

    async fn begin_refresh(
        &self,
        start: &RefreshStart,
        now: chrono::DateTime<Utc>,
    ) -> Result<gateway_pools::BeginRefresh, StoreError> {
        self.inner.begin_refresh(start, now).await
    }

    async fn finish_refresh(
        &self,
        ticket: &RefreshTicket,
        result: &RefreshResult,
        now: chrono::DateTime<Utc>,
    ) -> Result<gateway_pools::FinishRefresh, StoreError> {
        if ticket.account.id == self.fail_account {
            return Err(StoreError::Backend("transient db error".to_string()));
        }
        self.inner.finish_refresh(ticket, result, now).await
    }

    async fn expiring(
        &self,
        before: chrono::DateTime<Utc>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        self.inner.expiring(before, after, limit).await
    }

    async fn all_credentials(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<LoginPage, StoreError> {
        self.inner.all_credentials(after, limit).await
    }
}

#[tokio::test]
async fn recover_unstored_refreshes_drops_superseded_and_retains_transient_failures() {
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let failing_manager = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );
    let fallback_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "gateway-superseded-test-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&fallback_path);

    let superseded = make_sealed_unstored(&keys, "acc-superseded", "uid-sup", "at-s", "rt-s");
    let transient = make_sealed_unstored(&keys, "acc-transient", "uid-tr", "at-t", "rt-t");
    let report = persist_unstored_refreshes(
        &failing_manager,
        &[superseded, transient],
        Duration::from_millis(500),
        Some(&fallback_path),
    )
    .await;
    assert_eq!(report.written_to_fallback.len(), 2);

    // Partial store: acc-superseded hits FinishRefresh::Superseded (no active attempt in store),
    // while acc-transient hits a transient Backend error.
    let partial_store = Arc::new(PartialRecoveryCredentialStore {
        inner: Arc::new(gateway_pools::InMemoryPoolStore::new()),
        fail_account: "acc-transient".to_string(),
    });
    let partial_manager = OAuthRefreshManager::with_shared_keys(
        partial_store,
        Arc::new(DelegatedTokenRefresher::new()),
        keys,
        RefreshConfig::default(),
    );
    let recovered = recover_unstored_refreshes(&partial_manager, &fallback_path).await;
    assert_eq!(recovered, 0, "neither entry was newly stored");
    assert!(
        fallback_path.is_file(),
        "transient failure must remain on disk"
    );
    let remaining = std::fs::read_to_string(&fallback_path).unwrap();
    assert!(
        !remaining.contains("acc-superseded"),
        "superseded entry must be dropped cleanly"
    );
    assert!(
        remaining.contains("acc-transient"),
        "transient failure entry must be retained"
    );
    let _ = std::fs::remove_file(&fallback_path);
}

#[tokio::test]
async fn recover_unstored_refreshes_rejects_tampered_envelope() {
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let failing_manager = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );
    let fallback_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("gateway-tamper-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&fallback_path);

    let entry = make_sealed_unstored(&keys, "acc-tamper", "uid-tamper", "at-1", "rt-1");
    persist_unstored_refreshes(
        &failing_manager,
        &[entry],
        Duration::from_millis(500),
        Some(&fallback_path),
    )
    .await;

    // Tamper with a byte in the sealed envelope ciphertext.
    let mut doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&fallback_path).unwrap()).unwrap();
    let bytes = doc["entries"][0]["refresh"]["result"]["Renewed"]["envelope"]
        .as_array_mut()
        .expect("envelope bytes");
    let last = bytes.len() - 1;
    let orig = bytes[last].as_u64().unwrap();
    bytes[last] = json!(orig ^ 0xff);
    std::fs::write(&fallback_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    // Recovery must reject the tampered envelope (drops corrupted entry, never replays it).
    let healthy_runtime = PoolRuntime::in_memory(
        "pod-tamper",
        Some(keys),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let recovered = recover_unstored_refreshes(
        healthy_runtime.refresh_manager().unwrap().as_ref(),
        &fallback_path,
    )
    .await;
    assert_eq!(recovered, 0);
    assert!(!fallback_path.exists());
}

struct SlowFailingCredentialStore(Duration);

#[async_trait]
impl CredentialStore for SlowFailingCredentialStore {
    async fn credentials(
        &self,
        _account: &gateway_pools::AccountRef,
    ) -> Result<Option<gateway_pools::StoredCredentials>, StoreError> {
        tokio::time::sleep(self.0).await;
        Err(StoreError::Backend("slow db".to_string()))
    }

    async fn put_credentials(
        &self,
        _account: &gateway_pools::AccountRef,
        _sealed: &gateway_pools::SealedCredentials,
        _now: chrono::DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        tokio::time::sleep(self.0).await;
        Err(StoreError::Backend("slow db".to_string()))
    }

    async fn replace_envelope(
        &self,
        _account: &gateway_pools::AccountRef,
        _version: i64,
        _envelope: &[u8],
    ) -> Result<bool, StoreError> {
        tokio::time::sleep(self.0).await;
        Err(StoreError::Backend("slow db".to_string()))
    }

    async fn begin_refresh(
        &self,
        _start: &RefreshStart,
        _now: chrono::DateTime<Utc>,
    ) -> Result<gateway_pools::BeginRefresh, StoreError> {
        tokio::time::sleep(self.0).await;
        Err(StoreError::Backend("slow db".to_string()))
    }

    async fn finish_refresh(
        &self,
        _ticket: &RefreshTicket,
        _result: &RefreshResult,
        _now: chrono::DateTime<Utc>,
    ) -> Result<gateway_pools::FinishRefresh, StoreError> {
        tokio::time::sleep(self.0).await;
        Err(StoreError::Backend("slow db".to_string()))
    }

    async fn expiring(
        &self,
        _before: chrono::DateTime<Utc>,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<LoginPage, StoreError> {
        tokio::time::sleep(self.0).await;
        Err(StoreError::Backend("slow db".to_string()))
    }

    async fn all_credentials(
        &self,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<LoginPage, StoreError> {
        tokio::time::sleep(self.0).await;
        Err(StoreError::Backend("slow db".to_string()))
    }
}

#[tokio::test]
async fn shutdown_budgets_align_http_drain_and_enforce_strict_persist_deadline() {
    let b = compute_shutdown_budgets(Duration::from_secs(30));
    let (pre_drain, inflight) =
        b.effective_http_drain(Duration::from_secs(5), Duration::from_secs(20));
    assert!(
        pre_drain + inflight <= b.serve,
        "effective HTTP drain ({pre_drain:?} + {inflight:?}) must fit within serve budget {:?}",
        b.serve
    );
    // When HTTP finishes quickly, refresh drain receives the unused budget (> 2s) while still
    // reserving `unstored_persist`.
    let refresh_budget = b.refresh_drain_budget(Duration::from_secs(20));
    assert!(
        refresh_budget > Duration::from_secs(2),
        "expected unused budget to flow to refresh drain, got {refresh_budget:?}"
    );
    assert_eq!(refresh_budget, Duration::from_secs(20) - b.unstored_persist);

    // Strict total deadline on persist_unstored_refreshes: 5 entries against a 5s-hanging store
    // with a 150ms total budget must finish promptly (no per-entry floor blowing past deadline).
    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let slow_manager = OAuthRefreshManager::with_shared_keys(
        Arc::new(SlowFailingCredentialStore(Duration::from_secs(5))),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );
    let entries: Vec<UnstoredRefresh> = (0..5)
        .map(|i| {
            make_sealed_unstored(
                &keys,
                &format!("acc-slow-{i}"),
                &format!("uid-slow-{i}"),
                "at",
                "rt",
            )
        })
        .collect();
    let fallback_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("gateway-deadline-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&fallback_path);

    let start = std::time::Instant::now();
    let report = persist_unstored_refreshes(
        &slow_manager,
        &entries,
        Duration::from_millis(150),
        Some(&fallback_path),
    )
    .await;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(800),
        "persist_unstored_refreshes blew past 150ms budget: {elapsed:?}"
    );
    assert_eq!(report.written_to_fallback.len(), 5);
    assert!(report.lost.is_empty());
    let _ = std::fs::remove_file(&fallback_path);
}

#[tokio::test]
async fn proxy_route_does_not_block_response_on_slow_quota_store_write() {
    use gateway_pools::{
        AccountPatch, Cooldown, PoolPatch, PoolState, PoolStore, QuotaLimit, QuotaReading,
        StoredAccount, StoredPool,
    };

    struct SlowQuotaPoolStore {
        inner: Arc<gateway_pools::InMemoryPoolStore>,
        usage_delay: Duration,
    }

    #[async_trait]
    impl PoolStore for SlowQuotaPoolStore {
        async fn put_pool(
            &self,
            pool: &Pool,
            now: chrono::DateTime<Utc>,
        ) -> Result<(), StoreError> {
            self.inner.put_pool(pool, now).await
        }
        async fn create_pool(
            &self,
            pool: &Pool,
            now: chrono::DateTime<Utc>,
        ) -> Result<(), StoreError> {
            self.inner.create_pool(pool, now).await
        }
        async fn update_pool(
            &self,
            pool: &Pool,
            now: chrono::DateTime<Utc>,
        ) -> Result<bool, StoreError> {
            self.inner.update_pool(pool, now).await
        }
        async fn patch_pool(
            &self,
            name: &str,
            patch: &PoolPatch,
            now: chrono::DateTime<Utc>,
        ) -> Result<bool, StoreError> {
            self.inner.patch_pool(name, patch, now).await
        }
        async fn list_pools(&self) -> Result<Vec<StoredPool>, StoreError> {
            self.inner.list_pools().await
        }
        async fn delete_pool(&self, name: &str) -> Result<bool, StoreError> {
            self.inner.delete_pool(name).await
        }
        async fn put_account(
            &self,
            account: &Account,
            now: chrono::DateTime<Utc>,
        ) -> Result<Account, StoreError> {
            self.inner.put_account(account, now).await
        }
        async fn create_account_with_credential(
            &self,
            account: &Account,
            credential: Option<(&EnvelopeKeys, &Credentials)>,
            now: chrono::DateTime<Utc>,
        ) -> Result<Account, StoreError> {
            self.inner
                .create_account_with_credential(account, credential, now)
                .await
        }
        async fn update_account_with_credential(
            &self,
            account: &Account,
            sealed: Option<&gateway_pools::SealedCredentials>,
            now: chrono::DateTime<Utc>,
        ) -> Result<Option<Account>, StoreError> {
            self.inner
                .update_account_with_credential(account, sealed, now)
                .await
        }
        async fn patch_account_with_credential(
            &self,
            id: &str,
            patch: &AccountPatch,
            credential: Option<(&EnvelopeKeys, &Credentials)>,
            now: chrono::DateTime<Utc>,
        ) -> Result<Option<Account>, StoreError> {
            self.inner
                .patch_account_with_credential(id, patch, credential, now)
                .await
        }
        async fn account(&self, id: &str) -> Result<Option<Account>, StoreError> {
            self.inner.account(id).await
        }
        async fn list_accounts(
            &self,
            now: chrono::DateTime<Utc>,
        ) -> Result<Vec<StoredAccount>, StoreError> {
            self.inner.list_accounts(now).await
        }
        async fn delete_account(&self, id: &str) -> Result<bool, StoreError> {
            self.inner.delete_account(id).await
        }
        async fn clear_cooldown(
            &self,
            account_id: &str,
            now: chrono::DateTime<Utc>,
        ) -> Result<bool, StoreError> {
            self.inner.clear_cooldown(account_id, now).await
        }
        async fn pool_state(
            &self,
            pool: &str,
            model: Option<&str>,
            now: chrono::DateTime<Utc>,
        ) -> Result<Option<PoolState>, StoreError> {
            self.inner.pool_state(pool, model, now).await
        }
        async fn record_failure(
            &self,
            failure: &Failure,
            policy: &CooldownPolicy,
            now: chrono::DateTime<Utc>,
        ) -> Result<Option<Cooldown>, StoreError> {
            self.inner.record_failure(failure, policy, now).await
        }
        async fn record_success(
            &self,
            account: &gateway_pools::AccountRef,
            model: Option<&str>,
            sent_at: chrono::DateTime<Utc>,
        ) -> Result<(), StoreError> {
            self.inner.record_success(account, model, sent_at).await
        }
        async fn record_usage(
            &self,
            account: &gateway_pools::AccountRef,
            model: Option<&str>,
            tokens: i64,
            readings: &[QuotaReading],
            now: chrono::DateTime<Utc>,
        ) -> Result<(), StoreError> {
            tokio::time::sleep(self.usage_delay).await;
            self.inner
                .record_usage(account, model, tokens, readings, now)
                .await
        }
        async fn set_limit(&self, account_id: &str, limit: &QuotaLimit) -> Result<(), StoreError> {
            self.inner.set_limit(account_id, limit).await
        }
        async fn take_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError> {
            self.inner.take_turn(account_ids).await
        }
        async fn peek_next_turn(&self, account_ids: &[&str]) -> Result<Option<String>, StoreError> {
            self.inner.peek_next_turn(account_ids).await
        }
    }

    let upstream_app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async {
            let mut resp = axum::response::Response::new(Body::from(
                r#"{"id":"chatcmpl_slow","object":"chat.completion","choices":[]}"#,
            ));
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            resp.headers_mut().insert(
                "anthropic-ratelimit-unified-5h-utilization",
                HeaderValue::from_static("0.9"),
            );
            resp
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream_app).await.unwrap();
    });

    let inner = Arc::new(gateway_pools::InMemoryPoolStore::new());
    let slow_store = Arc::new(SlowQuotaPoolStore {
        inner: inner.clone(),
        usage_delay: Duration::from_secs(2),
    });
    let runtime = PoolRuntime::from_stores(
        slow_store,
        inner.clone(),
        inner.clone(),
        "pod-slow-quota",
        None,
        Arc::new(DelegatedTokenRefresher::new()),
    );

    let now = Utc::now();
    let pool = Pool::new("slow-q-pool", ProviderKind::LocalLlm, Strategy::Priority);
    inner.create_pool(&pool, now).await.unwrap();
    let acc = Account::new(
        "slow-upstream",
        "slow-q-pool",
        ProviderKind::LocalLlm,
        CredentialKind::None,
    );
    inner
        .create_account_with_credential(&acc, None, now)
        .await
        .unwrap();

    let mut config = GatewayConfig::default();
    config.upstreams.push(UpstreamConfig {
        name: "slow-upstream".to_string(),
        provider: ProviderKind::LocalLlm,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::None,
        auth_mode: None,
        api_key: None,
        base_url: Some(format!("http://{upstream_addr}")),
        headers: Default::default(),
        enabled: true,
    });
    let state = AppState::new(config)
        .with_pool_runtime(runtime)
        .with_admin_token(AdminToken::new("test-admin-token"));
    let router = build_router(state);

    let (status, app_resp) = send_json(
        &router,
        Method::PUT,
        "/v1/admin/apps/slow-app",
        Some(json!({ "model_policy_mode": "denylist", "allowed_models": [] })),
    )
    .await;
    assert!(status.is_success());
    let raw_token = app_resp["token"].as_str().unwrap().to_string();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header("authorization", format!("Bearer {raw_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}"#,
        ))
        .unwrap();

    let t0 = std::time::Instant::now();
    let resp = router.oneshot(req).await.unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        elapsed < Duration::from_millis(800),
        "HTTP proxy response stalled on 2s slow quota write: {elapsed:?}"
    );

    server.abort();
}

#[tokio::test]
async fn recover_unstored_refreshes_retains_unknown_key_until_restored() {
    let keys_k1 =
        Arc::new(EnvelopeKeys::parse("k1:ERERERERERERERERERERERERERERERERERERERERERE=").unwrap());
    let keys_k2 =
        Arc::new(EnvelopeKeys::parse("k2:IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=").unwrap());

    let fallback_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("gateway-unknown-key-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&fallback_path);

    let runtime_k1 = PoolRuntime::in_memory(
        "pod-k1",
        Some(keys_k1.clone()),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let now = Utc::now();
    let pool = Pool::new("uk-pool", ProviderKind::Anthropic, Strategy::Priority);
    runtime_k1
        .pool_store()
        .create_pool(&pool, now)
        .await
        .unwrap();
    let acc = Account::new(
        "acc-uk",
        "uk-pool",
        ProviderKind::Anthropic,
        CredentialKind::OAuth,
    );
    let initial_creds_val = Credentials::OAuth(OAuthTokens {
        access_token: Secret::new("at-old-uk"),
        refresh_token: Some(Secret::new("rt-old-uk")),
        expires_at: Some(now - TimeDelta::minutes(5)),
    });
    runtime_k1
        .pool_store()
        .create_account_with_credential(&acc, Some((keys_k1.as_ref(), &initial_creds_val)), now)
        .await
        .unwrap();
    let acc_ref = runtime_k1
        .pool_store()
        .account("acc-uk")
        .await
        .unwrap()
        .unwrap()
        .reference()
        .unwrap();
    let initial_creds = runtime_k1
        .credential_store()
        .credentials(&acc_ref)
        .await
        .unwrap()
        .unwrap();
    let ticket = match runtime_k1
        .credential_store()
        .begin_refresh(
            &RefreshStart {
                account: acc_ref.clone(),
                attempt_id: "attempt-uk-1".to_string(),
                holder: "pod-k1".to_string(),
                replaces: initial_creds.version,
                fingerprint: initial_creds
                    .sealed
                    .refresh_fingerprint
                    .clone()
                    .unwrap_or_default(),
                lease: Duration::from_secs(300),
                reusable_token: false,
            },
            now,
        )
        .await
        .unwrap()
    {
        gateway_pools::BeginRefresh::Go(ticket) => ticket,
        other => panic!("expected BeginRefresh::Go ticket, got {other:?}"),
    };
    let sealed_uk = keys_k1
        .seal(
            &acc_ref,
            &Credentials::OAuth(OAuthTokens {
                access_token: Secret::new("at-uk"),
                refresh_token: Some(Secret::new("rt-uk")),
                expires_at: Some(now + TimeDelta::hours(2)),
            }),
        )
        .unwrap();

    let failing_k1 = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys_k1.clone(),
        RefreshConfig::default(),
    );
    let entry = UnstoredRefresh {
        ticket,
        result: RefreshResult::Renewed(sealed_uk),
    };
    let report = persist_unstored_refreshes(
        &failing_k1,
        &[entry],
        Duration::from_millis(500),
        Some(&fallback_path),
    )
    .await;
    assert_eq!(report.written_to_fallback, vec!["acc-uk"]);
    assert!(fallback_path.is_file());

    // Recover with only k2: entry must NOT be deleted from disk.
    let runtime_k2 = PoolRuntime::in_memory(
        "pod-k2",
        Some(keys_k2),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let recovered_k2 = recover_unstored_refreshes(
        runtime_k2.refresh_manager().unwrap().as_ref(),
        &fallback_path,
    )
    .await;
    assert_eq!(recovered_k2, 0);
    assert!(
        fallback_path.is_file(),
        "entry with unknown key must remain on disk"
    );
    let retained = std::fs::read_to_string(&fallback_path).unwrap();
    assert!(
        retained.contains("acc-uk"),
        "acc-uk must stay pending in fallback file"
    );

    // Restore k1: entry now recovers cleanly and the fallback file is removed.
    let recovered_k1 = recover_unstored_refreshes(
        runtime_k1.refresh_manager().unwrap().as_ref(),
        &fallback_path,
    )
    .await;
    assert_eq!(recovered_k1, 1);
    assert!(!fallback_path.exists());

    let stored = runtime_k1
        .credential_store()
        .credentials(&acc_ref)
        .await
        .unwrap()
        .unwrap();
    match keys_k1.open(&acc_ref, &stored.sealed).unwrap() {
        Credentials::OAuth(tokens) => {
            assert_eq!(tokens.access_token.expose(), "at-uk");
            assert_eq!(
                tokens.refresh_token.as_ref().map(|s| s.expose()),
                Some("rt-uk")
            );
        }
        other => panic!("expected OAuth credentials, got {other:?}"),
    }
}

#[tokio::test]
async fn recover_unstored_refreshes_retains_unsupported_version() {
    let dir = tempfile::tempdir().unwrap();
    let fallback_path = dir.path().join("unstored-unsupported-version.json");
    let keys =
        Arc::new(EnvelopeKeys::parse("k1:ERERERERERERERERERERERERERERERERERERERERERE=").unwrap());

    let runtime = PoolRuntime::in_memory(
        "pod-uv",
        Some(keys.clone()),
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let now = Utc::now();
    runtime
        .pool_store()
        .create_pool(
            &Pool::new("pool-uv", ProviderKind::Anthropic, Strategy::Priority),
            now,
        )
        .await
        .unwrap();
    let acc = Account::new(
        "acc-uv",
        "pool-uv",
        ProviderKind::Anthropic,
        CredentialKind::OAuth,
    );
    let initial_creds = Credentials::OAuth(OAuthTokens {
        access_token: Secret::new("at-old-uv"),
        refresh_token: Some(Secret::new("rt-old-uv")),
        expires_at: Some(now - TimeDelta::minutes(5)),
    });
    runtime
        .pool_store()
        .create_account_with_credential(&acc, Some((keys.as_ref(), &initial_creds)), now)
        .await
        .unwrap();
    let acc_ref = runtime
        .pool_store()
        .account("acc-uv")
        .await
        .unwrap()
        .unwrap()
        .reference()
        .unwrap();
    let mut sealed = keys
        .seal(
            &acc_ref,
            &Credentials::OAuth(OAuthTokens {
                access_token: Secret::new("at-uv"),
                refresh_token: Some(Secret::new("rt-uv")),
                expires_at: Some(now + chrono::Duration::hours(1)),
            }),
        )
        .unwrap();
    // Simulate a future envelope format version written before a rollback.
    sealed.envelope[0] = 9;

    let entry = UnstoredRefresh {
        ticket: RefreshTicket {
            account: acc_ref,
            attempt_id: "attempt-uv".to_string(),
            fingerprint: sealed.refresh_fingerprint.clone().unwrap(),
            failures: 0,
        },
        result: RefreshResult::Renewed(sealed),
    };
    let failing_mgr = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );
    let report = persist_unstored_refreshes(
        &failing_mgr,
        &[entry],
        Duration::from_millis(500),
        Some(&fallback_path),
    )
    .await;
    assert_eq!(report.written_to_fallback, vec!["acc-uv"]);

    let recovered =
        recover_unstored_refreshes(runtime.refresh_manager().unwrap().as_ref(), &fallback_path)
            .await;
    assert_eq!(recovered, 0);
    assert!(
        fallback_path.is_file(),
        "entry with unsupported envelope version must remain on disk"
    );
    let retained = std::fs::read_to_string(&fallback_path).unwrap();
    assert!(retained.contains("acc-uv"));
}

#[cfg(unix)]
#[tokio::test]
async fn persist_unstored_refreshes_respects_deadline_when_lock_held() {
    use std::os::unix::fs::OpenOptionsExt;

    let keys = Arc::new(EnvelopeKeys::ephemeral().unwrap());
    let failing_manager = OAuthRefreshManager::with_shared_keys(
        Arc::new(FailingCredentialStore),
        Arc::new(DelegatedTokenRefresher::new()),
        keys.clone(),
        RefreshConfig::default(),
    );
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let pid = std::process::id();
    let fallback_path = tmp.join(format!("gateway-locked-fallback-{pid}.json"));
    let lock_path =
        fallback_path.with_file_name(format!(".gateway-locked-fallback-{pid}.json.lock"));
    let _ = std::fs::remove_file(&fallback_path);
    let _ = std::fs::remove_file(&lock_path);

    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    let guard = nix::fcntl::Flock::lock(lock_file, nix::fcntl::FlockArg::LockExclusive).unwrap();

    let entry = make_sealed_unstored(&keys, "acc-lock", "uid-lock", "at-lock", "rt-lock");
    let start = std::time::Instant::now();
    let report = persist_unstored_refreshes(
        &failing_manager,
        &[entry],
        Duration::from_millis(150),
        Some(&fallback_path),
    )
    .await;
    let elapsed = start.elapsed();

    assert_eq!(report.lost, vec!["acc-lock"]);
    assert!(report.written_to_fallback.is_empty());
    assert!(
        elapsed < Duration::from_millis(500),
        "persist_unstored_refreshes stalled while fallback lock was held: {elapsed:?}"
    );
    assert!(
        !fallback_path.exists(),
        "fallback file must not be written when deadline expires on lock"
    );

    // Release the lock and give any stray writer thread a chance to misbehave.
    drop(guard);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !fallback_path.exists(),
        "fallback file must never be written late after reporting lost"
    );
    let _ = std::fs::remove_file(&lock_path);
}

#[tokio::test]
async fn translated_messages_request_records_openai_upstream_quota() {
    let upstream_app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async {
            let mut resp = axum::response::Response::new(Body::from(
                serde_json::to_vec(&json!({
                    "id": "chatcmpl_tr_quota",
                    "object": "chat.completion",
                    "model": "gpt-4o-mini",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "translated ok" },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7 }
                }))
                .unwrap(),
            ));
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            resp.headers_mut().insert(
                "anthropic-ratelimit-unified-5h-utilization",
                HeaderValue::from_static("0.75"),
            );
            resp
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream_app).await.unwrap();
    });

    let runtime = PoolRuntime::in_memory(
        "pod-tr-quota",
        None,
        Arc::new(DelegatedTokenRefresher::new()),
    );
    let now = Utc::now();
    let pool = Pool::new("oai-tr-pool", ProviderKind::OpenAi, Strategy::Priority);
    runtime.pool_store().create_pool(&pool, now).await.unwrap();
    let acc = Account::new(
        "oai-translated",
        "oai-tr-pool",
        ProviderKind::OpenAi,
        CredentialKind::ApiKey,
    );
    runtime
        .pool_store()
        .create_account_with_credential(&acc, None, now)
        .await
        .unwrap();

    let config = GatewayConfig {
        upstreams: vec![UpstreamConfig {
            name: "oai-translated".to_string(),
            provider: ProviderKind::OpenAi,
            track: Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            auth_mode: Some("api_key".to_string()),
            api_key: Some("sk-test-tr".to_string()),
            base_url: Some(format!("http://{upstream_addr}")),
            headers: Default::default(),
            enabled: true,
        }],
        allow_local_upstreams_for_tests: true,
        ..Default::default()
    };
    let state = AppState::new(config)
        .with_pool_runtime(runtime.clone())
        .with_admin_token(AdminToken::new("test-admin-token"));
    let router = build_router(state);

    let (status, app_resp) = send_json(
        &router,
        Method::PUT,
        "/v1/admin/apps/tr-quota-app",
        Some(json!({ "model_policy_mode": "denylist", "allowed_models": [] })),
    )
    .await;
    assert!(status.is_success());
    let raw_token = app_resp["token"].as_str().unwrap().to_string();

    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/messages")
                .header("authorization", format!("Bearer {raw_token}"))
                .header("content-type", "application/json")
                .header("x-gateway-translate", "true")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "model": "gpt-4o-mini",
                        "max_tokens": 32,
                        "messages": [{"role": "user", "content": "hi"}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Wait briefly for the async background quota writer task to record the reading.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let check_now = Utc::now();
        let accounts = runtime.pool_store().list_accounts(check_now).await.unwrap();
        let recorded = accounts
            .iter()
            .find(|a| a.state.account.id == "oai-translated")
            .is_some_and(|a| {
                a.state
                    .windows
                    .iter()
                    .any(|w| w.kind == WindowKind::FiveHour && w.used_pct(check_now) >= 74.9)
            });
        if recorded {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "expected quota windows to be recorded for translated OpenAI upstream, got {accounts:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    server.abort();
}
