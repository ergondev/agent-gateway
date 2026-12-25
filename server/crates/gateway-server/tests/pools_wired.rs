use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use chrono::{TimeDelta, Utc};
use gateway_admin::grpc::proto::{self, admin_service_client::AdminServiceClient};
use gateway_core::{AdminToken, CredentialKind, GatewayConfig, ProviderKind};
use gateway_pools::{
    Account, Binding, CooldownPolicy, Credentials, EnvelopeKeys, Failure, FailureKind, OAuthTokens,
    Pool, PostgresPoolStore, RefreshFailure, Secret, SessionKey, Strategy, TokenRefresher,
    WindowKind,
};
use gateway_server::serve::serve;
use gateway_server::{
    build_router, report_quota_headers, run_maintenance_cycle, spawn_pool_maintenance, AppState,
    DelegatedTokenRefresher, HeaderQuotaReader, PoolRuntime, QuotaReader,
    DEFAULT_REFRESH_DRAIN_TIMEOUT,
};
use gateway_store::PostgresStore;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::sync::oneshot;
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
    let handle = spawn_pool_maintenance(
        runtime.affinity_store(),
        runtime.refresh_manager(),
        Duration::from_millis(50),
    );
    tokio::time::sleep(Duration::from_millis(75)).await;
    handle.shutdown(Duration::from_secs(2)).await;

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
    assert!((readings[0].used_pct - 72.5).abs() < f64::EPSILON);
    assert_eq!(readings[1].kind, WindowKind::Weekly);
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
