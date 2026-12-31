use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use axum::Router;
use chrono::Utc;
use gateway_core::{
    hash_token, AdminToken, ClassBConfig, ConnectProxySettings, ConnectTargetSetting,
    CredentialKind, GatewayConfig, ProviderKind, RequestAttribution, Track, UpstreamConfig,
};
use gateway_metering::{CircuitBreaker, InMemoryMeteringStore, RunawayLimits, Scope};
use gateway_pools::{
    Account, InMemoryPoolStore, Pool, PoolScheduler, PoolStore, SchedulerConfig, Strategy,
};
use gateway_runner::{
    ClassBState, CooldownPolicy, Custody, CustodyConfig, Engine, InMemoryClassBStore, MasterKey,
    MasterKeyring, Runner, RunnerConfig, RunnerError, Turn, TurnErrorCode, TurnEventKind,
    ValidatedLogin, CONNECT_SCOPE,
};
use gateway_server::serve::serve;
use gateway_server::{
    build_class_b_runtime, build_connect_proxy, build_router, classify_and_judge_cooldown,
    custody_config_from_settings, load_class_b_keyring, report_pool_failure_for_route,
    runner_binaries_from_config, runner_config_from_settings, shutdown_runner_bounded,
    start_runner_turn, to_connect_proxy_config, validate_class_b_shutdown_budget, AppState,
    BreakerLeaseGate, RouteFailureReport, RunnerWiringError,
};
use gateway_store::{AppTokenStore, InMemoryStore, UpsertAppTokenRequest};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

fn test_keyring() -> Arc<MasterKeyring> {
    let key = MasterKey::from_bytes(
        "k1",
        &[0x42u8; 32]
            .into_iter()
            .enumerate()
            .map(|(i, b)| b ^ (i as u8))
            .collect::<Vec<_>>(),
    )
    .expect("valid test master key");
    Arc::new(MasterKeyring::new(key, vec![]).expect("valid keyring"))
}

fn scratch_dir() -> (TempDir, PathBuf) {
    let temp = TempDir::new().expect("create temp scratch dir");
    let dir = temp.path().join("runner-scratch");
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    (temp, dir)
}

fn fake_cli_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../gateway-runner/tests/fixtures/fake-cli.sh")
        .canonicalize()
        .expect("fake-cli.sh fixture must exist")
}

fn all_fake_cli_settings(scratch: &std::path::Path) -> ClassBConfig {
    let cli = fake_cli_path().to_string_lossy().to_string();
    ClassBConfig {
        enabled: true,
        scratch_dir: Some(scratch.to_string_lossy().to_string()),
        agy_bin: Some(cli.clone()),
        claude_bin: Some(cli.clone()),
        codex_bin: Some(cli.clone()),
        grok_bin: Some(cli),
        ..ClassBConfig::default()
    }
}

fn claude_login_json(access_token: &str) -> Vec<u8> {
    let expires_at = (Utc::now() + chrono::Duration::hours(24)).timestamp_millis();
    serde_json::to_vec(&json!({
        "claudeAiOauth": {
            "accessToken": access_token,
            "refreshToken": "vendor-refresh-token-0001",
            "expiresAt": expires_at,
            "scopes": ["user:inference"],
            "subscriptionType": "max"
        }
    }))
    .unwrap()
}

async fn setup_connect_app(store: &InMemoryStore, name: &str, token: &str, models: Vec<String>) {
    store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: name.to_string(),
            new_token_hash: hash_token(token),
            overlap_secs: 60,
            rotate: false,
            force: false,
            model_policy_mode: Some(if models.is_empty() {
                gateway_core::ModelPolicyMode::Denylist
            } else {
                gateway_core::ModelPolicyMode::Allowlist
            }),
            allowed_models: Some(models),
            daily_token_cap: Some(None),
            daily_usd_micros_cap: Some(None),
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: Utc::now(),
        })
        .await
        .expect("upsert connect app");
}

#[test]
fn omitted_limits_have_no_hardcoded_defaults_in_toml_or_env() {
    let cfg = GatewayConfig::from_toml_str(
        r#"
[class_b]
enabled = true
scratch_dir = "/dev/shm/agent-gateway-class-b"

[connect_proxy]
enabled = true
token_recheck_secs = 30
"#,
    )
    .expect("valid config with omitted limits");

    assert_eq!(cfg.class_b.max_lease_lifetime_secs, None);
    assert_eq!(cfg.connect_proxy.max_tunnels, None);
    assert_eq!(cfg.connect_proxy.max_tunnels_per_app, None);
    assert_eq!(cfg.connect_proxy.max_tunnel_age_secs, None);

    let custody_cfg = custody_config_from_settings(&cfg.class_b);
    assert_eq!(custody_cfg.max_lease_lifetime, None);

    let proxy_cfg = to_connect_proxy_config(&cfg.connect_proxy).expect("convert proxy config");
    assert_eq!(proxy_cfg.max_tunnels, None);
    assert_eq!(proxy_cfg.max_tunnels_per_app, None);
    assert_eq!(proxy_cfg.max_tunnel_age_secs, None);
    assert_eq!(proxy_cfg.token_recheck_secs, Some(30));

    // Env overrides set explicit limits cleanly.
    let mut env_cfg = GatewayConfig::default();
    env_cfg
        .apply_env_lookup(|key| match key {
            "GATEWAY_CLASS_B_MAX_LEASE_LIFETIME_SECS" => Some("7200".to_string()),
            "GATEWAY_CONNECT_PROXY_MAX_TUNNELS" => Some("64".to_string()),
            "GATEWAY_CONNECT_PROXY_MAX_TUNNELS_PER_APP" => Some("8".to_string()),
            "GATEWAY_CONNECT_PROXY_MAX_TUNNEL_AGE_SECS" => Some("1800".to_string()),
            "GATEWAY_CONNECT_PROXY_TOKEN_RECHECK_SECS" => Some("15".to_string()),
            "GATEWAY_CLASS_B_SCRATCH_DIR" => Some("/dev/shm/gw".to_string()),
            "GATEWAY_CLASS_B_CLAUDE_BIN" => Some("/usr/local/bin/claude".to_string()),
            _ => None,
        })
        .expect("env overrides succeed");
    assert_eq!(env_cfg.class_b.max_lease_lifetime_secs, Some(7200));
    assert_eq!(env_cfg.connect_proxy.max_tunnels, Some(64));
    assert_eq!(env_cfg.connect_proxy.max_tunnels_per_app, Some(8));
    assert_eq!(env_cfg.connect_proxy.max_tunnel_age_secs, Some(1800));
    assert_eq!(env_cfg.connect_proxy.token_recheck_secs, Some(15));
    assert_eq!(
        custody_config_from_settings(&env_cfg.class_b).max_lease_lifetime,
        Some(Duration::from_secs(7200))
    );
    let converted = to_connect_proxy_config(&env_cfg.connect_proxy).unwrap();
    assert_eq!(converted.max_tunnels, Some(64));
    assert_eq!(converted.max_tunnels_per_app, Some(8));
    assert_eq!(converted.max_tunnel_age_secs, Some(1800));
}

#[test]
fn runner_config_requires_absolute_scratch_dir_and_all_four_absolute_cli_paths() {
    let missing_scratch = ClassBConfig {
        enabled: true,
        scratch_dir: None,
        ..ClassBConfig::default()
    };
    assert!(matches!(
        runner_config_from_settings(&missing_scratch),
        Err(RunnerWiringError::MissingScratchDir)
    ));

    let relative_scratch = ClassBConfig {
        enabled: true,
        scratch_dir: Some("relative/scratch".to_string()),
        agy_bin: Some("/usr/local/bin/agy".to_string()),
        claude_bin: Some("/usr/local/bin/claude".to_string()),
        codex_bin: Some("/usr/local/bin/codex".to_string()),
        grok_bin: Some("/usr/local/bin/grok".to_string()),
        ..ClassBConfig::default()
    };
    assert!(matches!(
        runner_config_from_settings(&relative_scratch),
        Err(RunnerWiringError::RelativeScratchDir)
    ));

    let missing_all = ClassBConfig {
        enabled: true,
        scratch_dir: Some("/dev/shm/gw".to_string()),
        ..ClassBConfig::default()
    };
    assert!(matches!(
        runner_binaries_from_config(&missing_all),
        Err(RunnerWiringError::MissingBinary(Engine::Agy))
    ));

    let partial = ClassBConfig {
        enabled: true,
        scratch_dir: Some("/dev/shm/gw".to_string()),
        agy_bin: Some("/usr/local/bin/agy".to_string()),
        claude_bin: Some("/usr/local/bin/claude".to_string()),
        codex_bin: Some("/usr/local/bin/codex".to_string()),
        grok_bin: None,
        ..ClassBConfig::default()
    };
    assert!(matches!(
        runner_binaries_from_config(&partial),
        Err(RunnerWiringError::MissingBinary(Engine::Grok))
    ));

    let relative_bin = ClassBConfig {
        enabled: true,
        scratch_dir: Some("/dev/shm/gw".to_string()),
        agy_bin: Some("/usr/local/bin/agy".to_string()),
        claude_bin: Some("bin/claude".to_string()),
        codex_bin: Some("/usr/local/bin/codex".to_string()),
        grok_bin: Some("/usr/local/bin/grok".to_string()),
        ..ClassBConfig::default()
    };
    assert!(matches!(
        runner_binaries_from_config(&relative_bin),
        Err(RunnerWiringError::Runner(RunnerError::RelativeBinary(
            Engine::Claude
        )))
    ));

    let complete = ClassBConfig {
        enabled: true,
        scratch_dir: Some("/dev/shm/gw".to_string()),
        agy_bin: Some("/usr/local/bin/agy".to_string()),
        claude_bin: Some("/usr/local/bin/claude".to_string()),
        codex_bin: Some("/usr/local/bin/codex".to_string()),
        grok_bin: Some("/usr/local/bin/grok".to_string()),
        ..ClassBConfig::default()
    };
    assert_eq!(
        runner_config_from_settings(&complete)
            .unwrap()
            .binaries
            .len(),
        4
    );

    // Default 30s grace (25s total budget, 5s breaker reserve) provides 20s >= 15s + 5s.
    assert_eq!(
        validate_class_b_shutdown_budget(
            Duration::from_secs(25),
            Duration::from_secs(15),
            Duration::from_secs(5),
        )
        .unwrap(),
        Duration::from_secs(20)
    );
    assert!(matches!(
        validate_class_b_shutdown_budget(
            Duration::from_secs(20),
            Duration::from_secs(15),
            Duration::from_secs(5),
        ),
        Err(RunnerWiringError::ShutdownGraceTooShort { .. })
    ));
}

#[test]
fn keyring_loader_allows_keyless_when_disabled_and_fails_closed_when_required() {
    if std::env::var_os("GATEWAY_CLASS_B_MASTER_KEYS").is_none()
        && std::env::var_os("GATEWAY_CLASS_B_MASTER_KEYS_FILE").is_none()
    {
        assert!(load_class_b_keyring(false).unwrap().is_none());
        assert!(load_class_b_keyring(true).is_err());
    }
}

#[tokio::test]
async fn class_b_router_merges_only_when_configured() {
    let base_app = build_router(AppState::new(GatewayConfig::default()));
    let resp = base_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let state = AppState::new(GatewayConfig::default()).with_admin_token(AdminToken::new("adm"));
    let custody = Custody::new(
        Arc::new(InMemoryClassBStore::default()),
        test_keyring(),
        CustodyConfig::default(),
    )
    .unwrap();
    let class_b = ClassBState {
        custody,
        app_tokens: state.app_store.clone(),
        admin_token: state.admin_token.clone(),
        metrics: state.metrics.clone(),
        lease_gate: Some(Arc::new(BreakerLeaseGate::new(state.breaker.clone()))),
    };
    let app = build_router(state.with_class_b(class_b));
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn class_b_lease_api_refuses_tripped_app_and_tracks_live_lease_until_revoked() {
    let (_tmp, dir) = scratch_dir();
    let settings = all_fake_cli_settings(&dir);
    let mem = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &mem,
        "lease-app",
        "agw_lease_test_token",
        vec![Engine::Claude.scope()],
    )
    .await;

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let (class_b_state, runner) = build_class_b_runtime(
        Arc::new(InMemoryClassBStore::default()),
        test_keyring(),
        &settings,
        mem.clone(),
        AdminToken::new("adm"),
        Arc::new(gateway_core::MetricsRegistry::new()),
        breaker.clone(),
    )
    .expect("build class b runtime");

    let login = ValidatedLogin::parse(
        Engine::Claude,
        &claude_login_json("vendor-access-token-0001"),
    )
    .expect("parse login");
    class_b_state
        .custody
        .enrol("acct-1", &login, false)
        .await
        .expect("enrol login");

    let state = AppState::new(GatewayConfig::default())
        .with_stores(mem.clone(), mem)
        .with_class_b(class_b_state)
        .with_runner(runner.clone());
    assert!(state.runner.is_some());
    let app = build_router(state);

    // Trip the app before requesting a lease.
    let scope = Scope {
        app_id: "lease-app".to_string(),
        session_id: Some("default".to_string()),
        agent_id: None,
    };
    breaker.trip(&scope, None, Utc::now()).await.unwrap();

    let blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_lease_test_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let blocked_bytes = blocked.into_body().collect().await.unwrap().to_bytes();
    let blocked_json: Value = serde_json::from_slice(&blocked_bytes).unwrap();
    assert_eq!(blocked_json["error"], "runaway_blocked");

    // Reset the circuit and verify the login was never handed out while tripped.
    breaker.reset(&scope, None, Utc::now()).await.unwrap();
    let issued = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_lease_test_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issued.status(), StatusCode::CREATED);
    let issued_bytes = issued.into_body().collect().await.unwrap().to_bytes();
    let issued_json: Value = serde_json::from_slice(&issued_bytes).unwrap();
    let lease_id = issued_json["lease"]["lease_id"].as_str().unwrap();

    // Revoke the lease cleanly.
    let revoked = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/class-b/claude/leases/{lease_id}/revoke"))
                .header("authorization", "Bearer agw_lease_test_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::OK);
    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn connect_proxy_upgrade_works_through_serve_and_preserves_regular_routes() {
    // Start a tiny echo target on loopback.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = socket.read(&mut buf).await.unwrap();
        socket.write_all(&buf[..n]).await.unwrap();
    });

    let config = GatewayConfig::default();
    let limits = config.limits.clone();
    let state = AppState::new(config);
    let mem = Arc::new(InMemoryStore::new());
    let app_token = "agw_connect_test_token";
    setup_connect_app(
        &mem,
        "tunnel-app",
        app_token,
        vec![CONNECT_SCOPE.to_string()],
    )
    .await;

    let settings = ConnectProxySettings {
        enabled: true,
        targets: vec![ConnectTargetSetting {
            host: "127.0.0.1".to_string(),
            port: target_addr.port(),
            kind: "local_model".to_string(),
        }],
        connect_timeout_secs: Some(5),
        idle_timeout_secs: Some(10),
        token_recheck_secs: Some(30),
        max_tunnels: None,
        max_tunnels_per_app: None,
        max_tunnel_age_secs: None,
    };
    let proxy = build_connect_proxy(&settings, mem.clone(), state.drain.clone())
        .expect("build proxy")
        .expect("proxy enabled");
    let router = build_router(
        state
            .with_stores(mem.clone(), mem)
            .with_connect_proxy(proxy),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, router, &limits, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // Regular route still works with CONNECT proxy mounted.
    let mut health = TcpStream::connect(gateway_addr).await.unwrap();
    health
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut health_resp = String::new();
    health.read_to_string(&mut health_resp).await.unwrap();
    assert!(health_resp.starts_with("HTTP/1.1 200 OK"), "{health_resp}");

    // Unauthenticated CONNECT is rejected with 407.
    let mut unauth = TcpStream::connect(gateway_addr).await.unwrap();
    let unauth_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        target_addr.port(),
        target_addr.port()
    );
    unauth.write_all(unauth_req.as_bytes()).await.unwrap();
    let mut unauth_resp = String::new();
    unauth.read_to_string(&mut unauth_resp).await.unwrap();
    assert!(
        unauth_resp.starts_with("HTTP/1.1 407"),
        "expected 407, got {unauth_resp}"
    );

    // Authenticated CONNECT upgrades and relays bytes bidirectionally.
    let mut client = TcpStream::connect(gateway_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Bearer {app_token}\r\n\r\n",
        target_addr.port(),
        target_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut header_buf = [0u8; 256];
    let n = client.read(&mut header_buf).await.unwrap();
    let header_str = String::from_utf8_lossy(&header_buf[..n]);
    assert!(header_str.starts_with("HTTP/1.1 200 OK"), "{header_str}");

    client.write_all(b"ping-tunnel").await.unwrap();
    let mut echoed = [0u8; 11];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping-tunnel");
    drop(client);

    let _ = target_task.await;
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server shuts down cleanly")
        .unwrap();
}

#[tokio::test]
async fn route_class_cooldown_prevents_metadata_calls_from_resting_pool_accounts() {
    let policy = CooldownPolicy::default();
    let now = Utc::now();

    let side_verdict = classify_and_judge_cooldown(
        &policy,
        "POST",
        "/v1/messages/count_tokens",
        Engine::Claude,
        "acct-1",
        429,
        Some(Duration::from_secs(60)),
    )
    .unwrap();
    assert!(!side_verdict.failover);
    assert!(side_verdict.cooldown.is_none());

    let account_verdict = classify_and_judge_cooldown(
        &policy,
        "POST",
        "/v1internal:fetchUserInfo",
        Engine::Agy,
        "acct-1",
        429,
        Some(Duration::from_secs(60)),
    )
    .unwrap();
    assert!(!account_verdict.failover);
    assert!(account_verdict.cooldown.is_none());

    let model_verdict = classify_and_judge_cooldown(
        &policy,
        "POST",
        "/v1/messages",
        Engine::Claude,
        "acct-1",
        429,
        Some(Duration::from_secs(60)),
    )
    .unwrap();
    assert!(model_verdict.failover);
    assert!(model_verdict.cooldown.is_some());

    // Verify PoolScheduler does NOT rest the account on Side/Account calls, and DOES rest on Model
    // calls with durations matching CooldownPolicy on 429, 401, and 500.
    let store = Arc::new(InMemoryPoolStore::new());
    let scheduler = PoolScheduler::new(store.clone(), store.clone(), SchedulerConfig::default());
    let pool = Pool::new("claude-main", ProviderKind::Anthropic, Strategy::Priority);
    store.put_pool(&pool, now).await.unwrap();
    let account = Account::new(
        "acct-1",
        "claude-main",
        ProviderKind::Anthropic,
        CredentialKind::OAuth,
    );
    let stored = store.put_account(&account, now).await.unwrap();
    let account_ref = stored.reference().unwrap();

    // Metadata 429 must NOT cool down the account.
    let side_res = report_pool_failure_for_route(
        &scheduler,
        &policy,
        RouteFailureReport {
            method: "POST",
            path: "/v1/messages/count_tokens",
            engine: Engine::Claude,
            account: &account_ref,
            model: Some("claude-sonnet-4"),
            status: 429,
            retry_after: Some(Duration::from_secs(120)),
            sent_at: now,
            now,
        },
    )
    .await
    .unwrap();
    assert!(side_res.cooldown.is_none());
    let after_side = store.list_accounts(now).await.unwrap();
    assert!(after_side[0].state.cooldowns.is_empty());

    // Model 429 MUST cool down the account with the verdict duration.
    let model_res = report_pool_failure_for_route(
        &scheduler,
        &policy,
        RouteFailureReport {
            method: "POST",
            path: "/v1/messages",
            engine: Engine::Claude,
            account: &account_ref,
            model: Some("claude-sonnet-4"),
            status: 429,
            retry_after: Some(Duration::from_secs(120)),
            sent_at: now,
            now,
        },
    )
    .await
    .unwrap();
    assert!(model_res.cooldown.is_some());
    let after_model = store.list_accounts(now).await.unwrap();
    assert_eq!(after_model[0].state.cooldowns.len(), 1);
    assert_eq!(
        after_model[0].state.cooldowns[0].until,
        now + chrono::Duration::seconds(120)
    );

    // Model 401 MUST use policy.auth_failure (300s) instead of ignoring order.duration().
    let auth_res = report_pool_failure_for_route(
        &scheduler,
        &policy,
        RouteFailureReport {
            method: "POST",
            path: "/v1/messages",
            engine: Engine::Claude,
            account: &account_ref,
            model: Some("claude-sonnet-4"),
            status: 401,
            retry_after: None,
            sent_at: now,
            now,
        },
    )
    .await
    .unwrap();
    let expected_auth_secs = auth_res.cooldown.unwrap().duration().num_seconds();
    assert_eq!(expected_auth_secs, policy.auth_failure.as_secs() as i64);
    let after_auth = store.list_accounts(now).await.unwrap();
    let auth_cd = after_auth[0]
        .state
        .cooldowns
        .iter()
        .find(|c| c.reason == gateway_pools::FailureKind::Unauthorized)
        .expect("unauthorized cooldown recorded");
    assert!(auth_cd.until >= now + chrono::Duration::seconds(expected_auth_secs));
}

#[derive(Clone)]
struct MockGeminiHits {
    count_tokens_hits: Arc<AtomicUsize>,
    generate_hits: Arc<AtomicUsize>,
    generate_status: Arc<AtomicUsize>,
}

async fn mock_gemini_handler(
    AxumState(state): AxumState<MockGeminiHits>,
    req: Request<Body>,
) -> (StatusCode, &'static str) {
    let path = req.uri().path();
    if path.ends_with(":countTokens") {
        state.count_tokens_hits.fetch_add(1, Ordering::SeqCst);
        (StatusCode::TOO_MANY_REQUESTS, r#"{"error":"rate_limited"}"#)
    } else if path.ends_with(":generateContent") {
        state.generate_hits.fetch_add(1, Ordering::SeqCst);
        let code = StatusCode::from_u16(state.generate_status.load(Ordering::SeqCst) as u16)
            .unwrap_or(StatusCode::OK);
        if code == StatusCode::OK {
            (code, r#"{"candidates":[]}"#)
        } else {
            (code, r#"{"error":"rate_limited"}"#)
        }
    } else {
        (StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#)
    }
}

#[tokio::test]
async fn count_tokens_429_does_not_cool_down_generate_content_via_router() {
    let primary_state = MockGeminiHits {
        count_tokens_hits: Arc::new(AtomicUsize::new(0)),
        generate_hits: Arc::new(AtomicUsize::new(0)),
        generate_status: Arc::new(AtomicUsize::new(200)),
    };
    let secondary_state = MockGeminiHits {
        count_tokens_hits: Arc::new(AtomicUsize::new(0)),
        generate_hits: Arc::new(AtomicUsize::new(0)),
        generate_status: Arc::new(AtomicUsize::new(200)),
    };

    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let primary_router = Router::new()
        .route("/v1beta/models/{*path}", post(mock_gemini_handler))
        .with_state(primary_state.clone());
    tokio::spawn(async move {
        axum::serve(primary_listener, primary_router).await.unwrap();
    });

    let secondary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secondary_addr = secondary_listener.local_addr().unwrap();
    let secondary_router = Router::new()
        .route("/v1beta/models/{*path}", post(mock_gemini_handler))
        .with_state(secondary_state.clone());
    tokio::spawn(async move {
        axum::serve(secondary_listener, secondary_router)
            .await
            .unwrap();
    });

    let config = GatewayConfig {
        upstreams: vec![
            UpstreamConfig {
                name: "gemini-primary".to_string(),
                provider: ProviderKind::Gemini,
                track: Track::DirectHttp,
                credential_kind: CredentialKind::ApiKey,
                auth_mode: None,
                api_key: Some("fake-paid-gemini-key-1".to_string()),
                base_url: Some(format!("http://{primary_addr}")),
                headers: BTreeMap::new(),
                enabled: true,
            },
            UpstreamConfig {
                name: "gemini-secondary".to_string(),
                provider: ProviderKind::Gemini,
                track: Track::DirectHttp,
                credential_kind: CredentialKind::ApiKey,
                auth_mode: None,
                api_key: Some("fake-paid-gemini-key-2".to_string()),
                base_url: Some(format!("http://{secondary_addr}")),
                headers: BTreeMap::new(),
                enabled: true,
            },
        ],
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    };

    let mem = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &mem,
        "gemini-app",
        "agw_gemini_test_token",
        vec!["gemini-2.5-flash".to_string()],
    )
    .await;

    let app = build_router(AppState::new(config).with_stores(mem.clone(), mem));

    // 1. countTokens returns 429 on primary. Must NOT cool down or fail over to secondary.
    let count_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1beta/models/gemini-2.5-flash:countTokens")
                .header("authorization", "Bearer agw_gemini_test_token")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"contents":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(count_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(primary_state.count_tokens_hits.load(Ordering::SeqCst), 1);
    assert_eq!(secondary_state.count_tokens_hits.load(Ordering::SeqCst), 0);

    // 2. Subsequent generateContent must STILL hit primary (not cooled down!).
    let gen_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1beta/models/gemini-2.5-flash:generateContent")
                .header("authorization", "Bearer agw_gemini_test_token")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"contents":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gen_resp.status(), StatusCode::OK);
    assert_eq!(primary_state.generate_hits.load(Ordering::SeqCst), 1);
    assert_eq!(secondary_state.generate_hits.load(Ordering::SeqCst), 0);

    // 3. Now primary returns 429 on a Model call (generateContent) -> MUST cool down and fail over.
    primary_state.generate_status.store(429, Ordering::SeqCst);
    let failover_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1beta/models/gemini-2.5-flash:generateContent")
                .header("authorization", "Bearer agw_gemini_test_token")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"contents":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(failover_resp.status(), StatusCode::OK);
    assert_eq!(primary_state.generate_hits.load(Ordering::SeqCst), 2);
    assert_eq!(secondary_state.generate_hits.load(Ordering::SeqCst), 1);

    // 4. Subsequent generateContent skips cooled-down primary and goes directly to secondary.
    primary_state.generate_status.store(200, Ordering::SeqCst);
    let cooled_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1beta/models/gemini-2.5-flash:generateContent")
                .header("authorization", "Bearer agw_gemini_test_token")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"contents":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cooled_resp.status(), StatusCode::OK);
    assert_eq!(primary_state.generate_hits.load(Ordering::SeqCst), 2);
    assert_eq!(secondary_state.generate_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn start_runner_turn_checks_breaker_first_and_aborts_hanging_cli_with_runaway() {
    let (_tmp, dir) = scratch_dir();
    let settings = all_fake_cli_settings(&dir);
    let store = Arc::new(InMemoryClassBStore::default());
    let app_store = Arc::new(InMemoryStore::new());
    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let (class_b_state, runner) = build_class_b_runtime(
        store,
        test_keyring(),
        &settings,
        app_store,
        AdminToken::new("adm"),
        Arc::new(gateway_core::MetricsRegistry::new()),
        breaker.clone(),
    )
    .expect("build class b runtime");

    // Enrol a real Claude login so the hanging fake CLI actually starts and runs.
    let login = ValidatedLogin::parse(
        Engine::Claude,
        &claude_login_json("vendor-access-token-0001"),
    )
    .expect("parse login");
    class_b_state
        .custody
        .enrol("acct-runaway", &login, false)
        .await
        .expect("enrol login");

    let turn = |app: &str, model: &str, session: &str| Turn {
        engine: Engine::Claude,
        model: model.to_string(),
        prompt: "hello".to_string(),
        account_id: Some("acct-runaway".to_string()),
        attribution: RequestAttribution::from_raw_headers(app, None, None, None, Some(session))
            .expect("valid attribution"),
        runaway_abort: None,
    };

    // Mismatched app_id vs attribution must be rejected so breaker & lease identity match.
    let mismatch = start_runner_turn(
        &runner,
        &breaker,
        "other-app",
        "t-mismatch",
        turn("app-a", "hang", "sess-mismatch"),
        None,
        false,
        Utc::now(),
    )
    .await;
    assert!(matches!(
        mismatch,
        Err(gateway_server::RunnerTurnError::Start(
            gateway_runner::StartError::InvalidTurn(_)
        ))
    ));

    // Strict require_explicit_project must reject missing project header before touching runner/breaker.
    let missing_proj = start_runner_turn(
        &runner,
        &breaker,
        "app-a",
        "t-missing-proj",
        turn("app-a", "hang", "sess-strict"),
        Some("default-proj"),
        true,
        Utc::now(),
    )
    .await;
    assert!(matches!(
        missing_proj,
        Err(gateway_server::RunnerTurnError::Attribution(
            gateway_core::AttributionError::MissingProjectAttribution
        ))
    ));

    // Open a circuit for app-a/sess-blocked before starting the turn.
    let blocked_scope = Scope {
        app_id: "app-a".to_string(),
        session_id: Some("sess-blocked".to_string()),
        agent_id: None,
    };
    breaker
        .trip(&blocked_scope, None, Utc::now())
        .await
        .unwrap();
    let res = start_runner_turn(
        &runner,
        &breaker,
        "app-a",
        "t-blocked",
        turn("app-a", "hang", "sess-blocked"),
        None,
        false,
        Utc::now(),
    )
    .await;
    assert!(matches!(
        res,
        Err(gateway_server::RunnerTurnError::Breaker(_))
    ));

    // Closed circuit allows start with the hanging fake CLI fixture.
    let (mut handle, running) = start_runner_turn(
        &runner,
        &breaker,
        "app-a",
        "t-hang",
        turn("app-a", "hang", "sess-ok"),
        None,
        false,
        Utc::now(),
    )
    .await
    .expect("closed circuit allows turn");

    // Let the fake CLI finish booting and start hanging.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Trip the circuit after start; turn must stop specifically with error.runaway.
    breaker
        .trip(
            &Scope {
                app_id: "app-a".to_string(),
                session_id: Some("sess-ok".to_string()),
                agent_id: None,
            },
            None,
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(running.abort_token().is_cancelled());

    let mut last_event = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(10), handle.next())
        .await
        .expect("turn exits after runaway abort")
    {
        last_event = Some(ev);
    }
    let last_event = last_event.expect("terminal event emitted");
    match last_event.kind {
        TurnEventKind::Error { error } => {
            assert!(
                error.runaway,
                "expected error.runaway == true, got {error:?}"
            );
            assert_eq!(error.code, TurnErrorCode::Cancelled);
        }
        other => panic!("expected error.runaway terminal event, got {other:?}"),
    }

    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn runner_shutdown_persists_refreshed_login_and_zero_budget_returns_false() {
    let (_tmp, dir) = scratch_dir();
    let settings = all_fake_cli_settings(&dir);
    let store = Arc::new(InMemoryClassBStore::default());
    let app_store = Arc::new(InMemoryStore::new());
    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let (class_b_state, runner) = build_class_b_runtime(
        store,
        test_keyring(),
        &settings,
        app_store,
        AdminToken::new("adm"),
        Arc::new(gateway_core::MetricsRegistry::new()),
        breaker,
    )
    .expect("build class b runtime");

    let login = ValidatedLogin::parse(
        Engine::Claude,
        &claude_login_json("vendor-access-token-0001"),
    )
    .expect("parse login");
    class_b_state
        .custody
        .enrol("acct-refresh", &login, false)
        .await
        .expect("enrol login");

    // Zero budget must ALWAYS return false without claiming clean shutdown.
    assert!(!shutdown_runner_bounded(&runner, Duration::ZERO).await);

    let turn = Turn {
        engine: Engine::Claude,
        model: "refresh-and-hang".to_string(),
        prompt: "refresh then wait".to_string(),
        account_id: Some("acct-refresh".to_string()),
        attribution: RequestAttribution::from_raw_headers("app-r", None, None, None, Some("s1"))
            .expect("valid attribution"),
        runaway_abort: None,
    };
    let _handle = runner.start(turn).expect("start refresh-and-hang turn");
    // Wait deterministically for the fake CLI to write its child pidfile, which happens strictly
    // after `replace_token vendor-access-token-0002` in `fake-cli.sh`.
    let child_pidfile = dir.join("child");
    let wait_for_refresh = async {
        while !std::fs::metadata(&child_pidfile).is_ok_and(|meta| meta.len() > 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), wait_for_refresh)
        .await
        .expect("fake CLI must finish refreshing its token before shutdown");

    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(10)).await);

    // Issue a new lease and confirm the refreshed token was persisted back into custody.
    let after = class_b_state
        .custody
        .issue_lease(Engine::Claude, Some("acct-refresh"), "verify", None)
        .await
        .expect("issue verification lease");
    let json: Value = serde_json::from_slice(after.login.expose()).expect("login json");
    let token = json["claudeAiOauth"]["accessToken"]
        .as_str()
        .expect("accessToken field");
    assert_eq!(token, "vendor-access-token-0002");
}

#[tokio::test]
async fn runner_shutdown_helper_completes_within_budget_and_rejects_zero() {
    let (_tmp, dir) = scratch_dir();
    let custody = Custody::new(
        Arc::new(InMemoryClassBStore::default()),
        test_keyring(),
        CustodyConfig::default(),
    )
    .unwrap();
    let runner = Runner::new(custody, RunnerConfig::new(dir, BTreeMap::new())).unwrap();
    assert!(!shutdown_runner_bounded(&runner, Duration::ZERO).await);
    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(2)).await);
}

#[tokio::test]
async fn breaker_lease_gate_drops_expired_leases_without_lockout() {
    use std::sync::RwLock;

    use gateway_runner::LeaseGate;

    // Start the store clock in the past so each 1s lease is already past wall-clock expiry on the
    // next iteration, proving lazy sweeping inside `start_lease` drops expired entries before
    // `RunawayLimits::default().active_turns` (100) can lock the app out.
    let clock = Arc::new(RwLock::new(Utc::now() - chrono::Duration::seconds(500)));
    let clock_clone = Arc::clone(&clock);
    let store = Arc::new(InMemoryClassBStore::with_clock(move || {
        *clock_clone.read().unwrap()
    }));
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "exp-app",
        "agw_exp_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-exp", &login, false).await.unwrap();

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker.clone(), store.clone()));
    let class_b = ClassBState {
        custody,
        app_tokens: app_store,
        admin_token: AdminToken::new("adm"),
        metrics: Arc::new(gateway_core::MetricsRegistry::new()),
        lease_gate: Some(gate.clone()),
    };
    let app = gateway_runner::class_b_router(class_b);

    // Issue and expire >100 short-TTL leases without revoking any of them.
    for _ in 0..105 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/class-b/claude/leases")
                    .header("authorization", "Bearer agw_exp_tok")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"account_id":"acct-exp","ttl_secs":1}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        *clock.write().unwrap() += chrono::Duration::seconds(2);
    }

    // Reconcile/sweep must drop all expired tracked entries (never leaking past expiry).
    gate.reconcile().await;
    assert_eq!(gate.active_count(), 0);

    // Restore the store clock to real time so the final lease is live.
    *clock.write().unwrap() = Utc::now();
    // One more lease must succeed (no 429 lockout after >100 expired leases).
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_exp_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"account_id":"acct-exp","ttl_secs":60}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(gate.active_count(), 1);
}

#[tokio::test]
async fn breaker_lease_gate_reconciles_cross_replica_revoke_and_reenrol() {
    use gateway_runner::{ClassBStore, Revoker};

    let store = Arc::new(InMemoryClassBStore::default());
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "rep-app",
        "agw_rep_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-rep", &login, false).await.unwrap();

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker, store.clone()));
    let class_b = ClassBState {
        custody,
        app_tokens: app_store,
        admin_token: AdminToken::new("adm"),
        metrics: Arc::new(gateway_core::MetricsRegistry::new()),
        lease_gate: Some(gate.clone()),
    };
    let app = gateway_runner::class_b_router(class_b);

    // 1. Cross-replica revoke directly in the shared store releases tracking on reconcile.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_rep_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"account_id":"acct-rep","ttl_secs":60}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let lease_id = json["lease"]["lease_id"].as_str().unwrap().to_string();
    assert_eq!(gate.active_count(), 1);

    // Simulate another replica revoking the lease in the shared store.
    store
        .revoke_lease(Engine::Claude, &lease_id, &Revoker::Operator, None)
        .await
        .unwrap();
    assert_eq!(gate.reconcile_leases().await, 1);
    assert_eq!(gate.active_count(), 0);

    // 2. Local operator re-enrolment with end_active_lease=true releases tracking immediately.
    let updated_body = claude_login_json("vendor-access-token-02");
    let enrol_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/admin/class-b/claude/accounts/acct-rep?end_active_lease=true")
                .header("authorization", "Bearer adm")
                .header("content-type", "application/json")
                .body(Body::from(updated_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enrol_resp.status(), StatusCode::NO_CONTENT);

    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_rep_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"account_id":"acct-rep","ttl_secs":60}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::CREATED);
    assert_eq!(gate.active_count(), 1);

    let reenrol_resp = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/admin/class-b/claude/accounts/acct-rep?end_active_lease=true")
                .header("authorization", "Bearer adm")
                .header("content-type", "application/json")
                .body(Body::from(updated_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reenrol_resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(gate.active_count(), 0);
}

#[tokio::test]
async fn breaker_lease_gate_refuses_renewal_when_app_breaker_is_tripped() {
    use gateway_runner::ClassBStore;

    let store = Arc::new(InMemoryClassBStore::default());
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "trip-app",
        "agw_trip_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-trip", &login, false).await.unwrap();

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker.clone(), store.clone()));
    let class_b = ClassBState {
        custody,
        app_tokens: app_store,
        admin_token: AdminToken::new("adm"),
        metrics: Arc::new(gateway_core::MetricsRegistry::new()),
        lease_gate: Some(gate.clone()),
    };
    let app = gateway_runner::class_b_router(class_b);

    let issue_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_trip_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"account_id":"acct-trip","ttl_secs":30}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp.status(), StatusCode::CREATED);
    let body = issue_resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let lease_id = json["lease"]["lease_id"].as_str().unwrap().to_string();
    let original_expiry = store
        .find_lease(Engine::Claude, &lease_id)
        .await
        .unwrap()
        .unwrap()
        .expires_at;

    // Trip the app's runaway circuit breaker.
    let scope = Scope {
        app_id: "trip-app".to_string(),
        session_id: None,
        agent_id: None,
    };
    breaker.trip(&scope, None, Utc::now()).await.unwrap();

    // Renewal must be refused with 429 and must NOT extend the lease expiry in custody.
    let renew_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/class-b/claude/leases/{lease_id}/renew"))
                .header("authorization", "Bearer agw_trip_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"ttl_secs":600}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(renew_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let after_expiry = store
        .find_lease(Engine::Claude, &lease_id)
        .await
        .unwrap()
        .unwrap()
        .expires_at;
    assert_eq!(after_expiry, original_expiry);
    assert_eq!(gate.active_count(), 0);
}

#[tokio::test]
async fn breaker_lease_gate_aborted_lease_cannot_renew_after_reset_or_cross_app() {
    use gateway_runner::{ClassBStore, LeaseGate};

    let store = Arc::new(InMemoryClassBStore::default());
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "app-a",
        "agw_a_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-abort", &login, false).await.unwrap();

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker.clone(), store.clone()));
    let class_b = ClassBState {
        custody,
        app_tokens: app_store,
        admin_token: AdminToken::new("adm"),
        metrics: Arc::new(gateway_core::MetricsRegistry::new()),
        lease_gate: Some(gate.clone()),
    };
    let app = gateway_runner::class_b_router(class_b);

    let issue_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_a_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"account_id":"acct-abort","ttl_secs":60}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp.status(), StatusCode::CREATED);
    let body = issue_resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let lease_id = json["lease"]["lease_id"].as_str().unwrap().to_string();
    let original_expiry = store
        .find_lease(Engine::Claude, &lease_id)
        .await
        .unwrap()
        .unwrap()
        .expires_at;

    // Trip app-a's breaker (fires the abort token on the tracked lease) and then reset it.
    let scope = Scope {
        app_id: "app-a".to_string(),
        session_id: None,
        agent_id: None,
    };
    breaker.trip(&scope, None, Utc::now()).await.unwrap();
    breaker.sync(Utc::now()).await.unwrap();
    breaker.reset(&scope, None, Utc::now()).await.unwrap();

    // Another app calling check_renew with app-a's lease_id must NOT drop app-a's entry.
    gate.check_renew(&lease_id, "app-b").await.unwrap();
    assert_eq!(gate.active_count(), 1);

    // Even after breaker reset, the aborted lease itself must be refused with 429.
    let renew_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/class-b/claude/leases/{lease_id}/renew"))
                .header("authorization", "Bearer agw_a_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"ttl_secs":600}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(renew_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let after_expiry = store
        .find_lease(Engine::Claude, &lease_id)
        .await
        .unwrap()
        .unwrap()
        .expires_at;
    assert_eq!(after_expiry, original_expiry);
    assert_eq!(gate.active_count(), 0);
}

#[tokio::test]
async fn breaker_lease_gate_cross_replica_renewal_retains_tracking() {
    use std::sync::RwLock;

    use gateway_runner::{ClassBStore, LeaseGate, RenewRequest};

    // Start the store clock in the past so the locally cached expires_at is already past Utc::now().
    let clock = Arc::new(RwLock::new(Utc::now() - chrono::Duration::seconds(50)));
    let clock_clone = Arc::clone(&clock);
    let store = Arc::new(InMemoryClassBStore::with_clock(move || {
        *clock_clone.read().unwrap()
    }));
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "xr-app",
        "agw_xr_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-xr", &login, false).await.unwrap();

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker, store.clone()));
    let class_b = ClassBState {
        custody,
        app_tokens: app_store,
        admin_token: AdminToken::new("adm"),
        metrics: Arc::new(gateway_core::MetricsRegistry::new()),
        lease_gate: Some(gate.clone()),
    };
    let app = gateway_runner::class_b_router(class_b);

    let issue_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_xr_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"account_id":"acct-xr","ttl_secs":10}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp.status(), StatusCode::CREATED);
    let body = issue_resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let lease_id = json["lease"]["lease_id"].as_str().unwrap().to_string();

    // Simulate another replica renewing the lease before it expired on the store clock,
    // extending it well past wall-clock Utc::now().
    *clock.write().unwrap() += chrono::Duration::seconds(5);
    store
        .renew_lease(RenewRequest {
            engine: Engine::Claude,
            lease_id: lease_id.clone(),
            holder: "xr-app".to_string(),
            ttl: chrono::Duration::seconds(120),
            max_lifetime: None,
            updated: None,
        })
        .await
        .unwrap();
    *clock.write().unwrap() = Utc::now();

    // Both reconcile_leases and start_lease must consult custody and retain the renewed lease.
    assert_eq!(gate.reconcile_leases().await, 0);
    assert_eq!(gate.active_count(), 1);
    let guard = gate.start_lease("xr-app", Engine::Claude).await.unwrap();
    assert_eq!(gate.active_count(), 1);
    drop(guard);
}

#[tokio::test]
async fn breaker_lease_gate_renew_after_commit_is_infallible() {
    use gateway_runner::{ClassBStore, LeaseGate};

    let store = Arc::new(InMemoryClassBStore::default());
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "inf-app",
        "agw_inf_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-inf", &login, false).await.unwrap();

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker.clone(), store.clone()));
    let guard = gate.start_lease("inf-app", Engine::Claude).await.unwrap();
    let issued = custody
        .issue_lease(
            Engine::Claude,
            Some("acct-inf"),
            "inf-app",
            Some(Duration::from_secs(30)),
        )
        .await
        .unwrap();
    guard.attach_lease(
        issued.lease.lease_id.clone(),
        Engine::Claude,
        "acct-inf".to_string(),
        issued.lease.expires_at,
    );

    // Even if the breaker trips between custody.renew_lease committing and gate.renew_lease,
    // gate.renew_lease is infallible (returns ()) and keeps the lease tracked.
    let scope = Scope {
        app_id: "inf-app".to_string(),
        session_id: None,
        agent_id: None,
    };
    breaker.trip(&scope, None, Utc::now()).await.unwrap();
    gate.renew_lease(
        &issued.lease.lease_id,
        "inf-app",
        issued.lease.expires_at + chrono::Duration::seconds(60),
    );
    assert_eq!(gate.active_count(), 1);
    assert!(store
        .find_lease(Engine::Claude, &issued.lease.lease_id)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn breaker_lease_gate_reenrol_does_not_drop_replacement_lease() {
    use async_trait::async_trait;
    use gateway_runner::{
        ClassBError, ClassBStore, CooldownOrder, IssueRequest, Lease, LeaseGate, NewSession,
        RenewRequest, RevokedLease, Revoker, SealedLogin, SessionEnd, SessionUsage, StoredLogin,
    };

    struct RacingEnrolStore {
        inner: Arc<InMemoryClassBStore>,
        gate: std::sync::Mutex<Option<Arc<BreakerLeaseGate>>>,
        replacement_id: std::sync::Mutex<Option<String>>,
    }

    #[async_trait]
    impl ClassBStore for RacingEnrolStore {
        async fn enrol(
            &self,
            login: StoredLogin,
            end_active_lease: bool,
        ) -> Result<(), ClassBError> {
            let engine = login.engine;
            let account_id = login.account_id.clone();
            self.inner.enrol(login, end_active_lease).await?;
            if end_active_lease {
                let maybe_gate = self.gate.lock().unwrap().clone();
                if let Some(gate) = maybe_gate {
                    let guard = gate.start_lease("race-app", engine).await.unwrap();
                    let (lease, _) = self
                        .inner
                        .issue_lease(IssueRequest {
                            lease_id: "cbl_replacement".to_string(),
                            engine,
                            account_id: Some(account_id.clone()),
                            holder: "race-app".to_string(),
                            ttl: chrono::Duration::seconds(60),
                        })
                        .await?;
                    *self.replacement_id.lock().unwrap() = Some(lease.lease_id.clone());
                    guard.attach_lease(lease.lease_id, engine, account_id, lease.expires_at);
                }
            }
            Ok(())
        }

        async fn issue_lease(
            &self,
            request: IssueRequest,
        ) -> Result<(Lease, SealedLogin), ClassBError> {
            self.inner.issue_lease(request).await
        }

        async fn find_lease(
            &self,
            engine: Engine,
            lease_id: &str,
        ) -> Result<Option<Lease>, ClassBError> {
            self.inner.find_lease(engine, lease_id).await
        }

        async fn find_login(
            &self,
            engine: Engine,
            account_id: &str,
        ) -> Result<Option<SealedLogin>, ClassBError> {
            self.inner.find_login(engine, account_id).await
        }

        async fn renew_lease(&self, request: RenewRequest) -> Result<Lease, ClassBError> {
            self.inner.renew_lease(request).await
        }

        async fn revoke_lease(
            &self,
            engine: Engine,
            lease_id: &str,
            revoker: &Revoker,
            updated: Option<SealedLogin>,
        ) -> Result<RevokedLease, ClassBError> {
            self.inner
                .revoke_lease(engine, lease_id, revoker, updated)
                .await
        }

        async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError> {
            self.inner.cool_down(order).await
        }

        async fn logins_on_other_keys(
            &self,
            active_key_id: &str,
        ) -> Result<Vec<StoredLogin>, ClassBError> {
            self.inner.logins_on_other_keys(active_key_id).await
        }

        async fn replace_key_wrap(
            &self,
            old: &StoredLogin,
            new: &SealedLogin,
        ) -> Result<bool, ClassBError> {
            self.inner.replace_key_wrap(old, new).await
        }

        async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError> {
            self.inner.start_session(session).await
        }

        async fn finish_session(
            &self,
            session_id: &str,
            end: SessionEnd,
            usage: SessionUsage,
        ) -> Result<(), ClassBError> {
            self.inner.finish_session(session_id, end, usage).await
        }
    }

    let inner = Arc::new(InMemoryClassBStore::default());
    let store = Arc::new(RacingEnrolStore {
        inner,
        gate: std::sync::Mutex::new(None),
        replacement_id: std::sync::Mutex::new(None),
    });
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "race-app",
        "agw_race_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-race", &login, false).await.unwrap();

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker, store.clone()));
    *store.gate.lock().unwrap() = Some(gate.clone());
    let class_b = ClassBState {
        custody,
        app_tokens: app_store,
        admin_token: AdminToken::new("adm"),
        metrics: Arc::new(gateway_core::MetricsRegistry::new()),
        lease_gate: Some(gate.clone()),
    };
    let app = gateway_runner::class_b_router(class_b);

    let issue_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_race_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"account_id":"acct-race","ttl_secs":60}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp.status(), StatusCode::CREATED);
    assert_eq!(gate.active_count(), 1);

    let reenrol_resp = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/admin/class-b/claude/accounts/acct-race?end_active_lease=true")
                .header("authorization", "Bearer adm")
                .header("content-type", "application/json")
                .body(Body::from(claude_login_json("vendor-access-token-02")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reenrol_resp.status(), StatusCode::NO_CONTENT);

    let replacement_id = store.replacement_id.lock().unwrap().clone().unwrap();
    assert_eq!(
        gate.account_lease_ids(Engine::Claude, "acct-race"),
        vec![replacement_id]
    );
}

#[tokio::test]
async fn lease_reconciler_cancels_mid_lookup_and_handles_zero_interval() {
    use async_trait::async_trait;
    use gateway_runner::{LeaseDenied, LeaseGate, LeaseGuard};
    use tokio::sync::Notify;

    struct HangingGate {
        entered: Arc<Notify>,
    }

    #[async_trait]
    impl LeaseGate for HangingGate {
        async fn start_lease(
            &self,
            _app_id: &str,
            _engine: Engine,
        ) -> Result<Box<dyn LeaseGuard>, LeaseDenied> {
            unreachable!()
        }

        fn end_lease(&self, _lease_id: &str) {}

        async fn reconcile(&self) {
            self.entered.notify_one();
            std::future::pending::<()>().await;
        }
    }

    let entered = Arc::new(Notify::new());
    let gate: Arc<dyn LeaseGate> = Arc::new(HangingGate {
        entered: Arc::clone(&entered),
    });
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = gateway_server::spawn_lease_reconciler(
        Arc::clone(&gate),
        Duration::from_millis(10),
        cancel.clone(),
    );
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .expect("reconciler should enter reconcile()");
    cancel.cancel();
    tokio::time::timeout(Duration::from_millis(500), handle)
        .await
        .expect("reconciler should cancel mid-lookup")
        .expect("reconciler task should not panic");

    // Zero interval must fall back to a non-zero default instead of panicking.
    let cancel_zero = tokio_util::sync::CancellationToken::new();
    let zero_handle =
        gateway_server::spawn_lease_reconciler(gate, Duration::ZERO, cancel_zero.clone());
    cancel_zero.cancel();
    tokio::time::timeout(Duration::from_millis(500), zero_handle)
        .await
        .expect("zero-interval reconciler should exit cleanly")
        .expect("zero-interval reconciler task should not panic");
}

#[tokio::test]
async fn breaker_lease_gate_aborted_lease_stays_refused_across_retries_reconcile_and_other_apps() {
    use gateway_runner::{ClassBStore, LeaseGate, Revoker};

    let store = Arc::new(InMemoryClassBStore::default());
    let custody = Custody::new(store.clone(), test_keyring(), CustodyConfig::default()).unwrap();
    let app_store = Arc::new(InMemoryStore::new());
    setup_connect_app(
        &app_store,
        "app-a",
        "agw_a_tok",
        vec![Engine::Claude.scope()],
    )
    .await;
    setup_connect_app(
        &app_store,
        "app-b",
        "agw_b_tok",
        vec![Engine::Claude.scope()],
    )
    .await;

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = Arc::new(BreakerLeaseGate::with_store(breaker.clone(), store.clone()));
    let class_b = ClassBState {
        custody: custody.clone(),
        app_tokens: app_store,
        admin_token: AdminToken::new("adm"),
        metrics: Arc::new(gateway_core::MetricsRegistry::new()),
        lease_gate: Some(gate.clone()),
    };
    let app = gateway_runner::class_b_router(class_b);

    // Enrol an account and issue a 3600s lease for app-a.
    let login = ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
        .unwrap();
    custody.enrol("acct-persist", &login, false).await.unwrap();
    let issue_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/class-b/claude/leases")
                .header("authorization", "Bearer agw_a_tok")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"account_id":"acct-persist","ttl_secs":3600}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp.status(), StatusCode::CREATED);
    let body = issue_resp.into_body().collect().await.unwrap().to_bytes();
    let issued: Value = serde_json::from_slice(&body).unwrap();
    let lease_id = issued["lease"]["lease_id"].as_str().unwrap().to_string();

    // Trip app-a's circuit breaker and sync so the abort token fires.
    let scope = Scope {
        app_id: "app-a".to_string(),
        session_id: None,
        agent_id: None,
    };
    breaker.trip(&scope, None, Utc::now()).await.unwrap();
    breaker.sync(Utc::now()).await.unwrap();

    // Sequence 1: renewal while breaker is open returns 429 and retains the aborted marker.
    let open_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/class-b/claude/leases/{lease_id}/renew"))
                .header("authorization", "Bearer agw_a_tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"ttl_secs":600}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(open_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(gate.active_count(), 0);
    assert_eq!(gate.tracked_count(), 1);

    // Sequence 2: reconciler tick must NOT drop the aborted marker while custody says live.
    assert_eq!(gate.reconcile_leases().await, 0);
    assert_eq!(gate.tracked_count(), 1);

    // Sequence 3: another app calling start_lease must NOT drop app-a's aborted marker.
    let other_guard = gate.start_lease("app-b", Engine::Claude).await.unwrap();
    drop(other_guard);
    assert_eq!(gate.tracked_count(), 1);

    // Reset the breaker; repeated renewals of the aborted lease must STILL be refused with 429.
    breaker.reset(&scope, None, Utc::now()).await.unwrap();
    for attempt in 0..2 {
        let retry_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/class-b/claude/leases/{lease_id}/renew"))
                    .header("authorization", "Bearer agw_a_tok")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"ttl_secs":600}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            retry_resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "aborted lease must remain refused on retry attempt {attempt}"
        );
    }
    assert_eq!(gate.tracked_count(), 1);

    // Once custody revokes the lease, reconciliation finally drops the aborted marker.
    store
        .revoke_lease(
            Engine::Claude,
            &lease_id,
            &Revoker::Holder("app-a".to_string()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(gate.reconcile_leases().await, 1);
    assert_eq!(gate.tracked_count(), 0);
}

#[tokio::test]
async fn breaker_lease_gate_delayed_reconcile_preserves_local_and_cross_replica_renewals() {
    use async_trait::async_trait;
    use gateway_runner::{
        ClassBError, ClassBStore, CooldownOrder, IssueRequest, Lease, LeaseGate, NewSession,
        RenewRequest, RevokedLease, Revoker, SealedLogin, SessionEnd, SessionUsage, StoredLogin,
    };
    use tokio::sync::Notify;

    struct DelayedFindStore {
        inner: Arc<InMemoryClassBStore>,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl ClassBStore for DelayedFindStore {
        async fn enrol(
            &self,
            login: StoredLogin,
            end_active_lease: bool,
        ) -> Result<(), ClassBError> {
            self.inner.enrol(login, end_active_lease).await
        }
        async fn issue_lease(
            &self,
            request: IssueRequest,
        ) -> Result<(Lease, SealedLogin), ClassBError> {
            self.inner.issue_lease(request).await
        }
        async fn find_lease(
            &self,
            engine: Engine,
            lease_id: &str,
        ) -> Result<Option<Lease>, ClassBError> {
            // Snapshot BEFORE renewal, then delay delivery until after the original expiry passes.
            let snapshot = self.inner.find_lease(engine, lease_id).await?;
            self.entered.notify_one();
            self.release.notified().await;
            Ok(snapshot)
        }
        async fn find_login(
            &self,
            engine: Engine,
            account_id: &str,
        ) -> Result<Option<SealedLogin>, ClassBError> {
            self.inner.find_login(engine, account_id).await
        }
        async fn renew_lease(&self, request: RenewRequest) -> Result<Lease, ClassBError> {
            self.inner.renew_lease(request).await
        }
        async fn revoke_lease(
            &self,
            engine: Engine,
            lease_id: &str,
            revoker: &Revoker,
            updated: Option<SealedLogin>,
        ) -> Result<RevokedLease, ClassBError> {
            self.inner
                .revoke_lease(engine, lease_id, revoker, updated)
                .await
        }
        async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError> {
            self.inner.cool_down(order).await
        }
        async fn logins_on_other_keys(
            &self,
            active_key_id: &str,
        ) -> Result<Vec<StoredLogin>, ClassBError> {
            self.inner.logins_on_other_keys(active_key_id).await
        }
        async fn replace_key_wrap(
            &self,
            old: &StoredLogin,
            new: &SealedLogin,
        ) -> Result<bool, ClassBError> {
            self.inner.replace_key_wrap(old, new).await
        }
        async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError> {
            self.inner.start_session(session).await
        }
        async fn finish_session(
            &self,
            session_id: &str,
            end: SessionEnd,
            usage: SessionUsage,
        ) -> Result<(), ClassBError> {
            self.inner.finish_session(session_id, end, usage).await
        }
    }

    for local_renewal in [true, false] {
        let inner = Arc::new(InMemoryClassBStore::default());
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let delayed = Arc::new(DelayedFindStore {
            inner: Arc::clone(&inner),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        });
        let custody =
            Custody::new(inner.clone(), test_keyring(), CustodyConfig::default()).unwrap();
        let login =
            ValidatedLogin::parse(Engine::Claude, &claude_login_json("vendor-access-token-01"))
                .unwrap();
        custody.enrol("acct-delay", &login, false).await.unwrap();

        let (lease, _) = inner
            .issue_lease(IssueRequest {
                lease_id: "cbl_delayed".to_string(),
                engine: Engine::Claude,
                account_id: Some("acct-delay".to_string()),
                holder: "app-delay".to_string(),
                ttl: chrono::Duration::milliseconds(80),
            })
            .await
            .unwrap();

        let metering_store = Arc::new(InMemoryMeteringStore::new());
        let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
        let gate = Arc::new(BreakerLeaseGate::with_store(breaker, delayed));
        let guard = gate.start_lease("app-delay", Engine::Claude).await.unwrap();
        guard.attach_lease(
            lease.lease_id.clone(),
            Engine::Claude,
            "acct-delay".to_string(),
            lease.expires_at,
        );

        let gate_bg = Arc::clone(&gate);
        let reconcile_task = tokio::spawn(async move { gate_bg.reconcile_leases().await });
        entered.notified().await;

        // Renewal commits while the reconcile read is in flight.
        let renewed = inner
            .renew_lease(RenewRequest {
                engine: Engine::Claude,
                lease_id: lease.lease_id.clone(),
                holder: "app-delay".to_string(),
                ttl: chrono::Duration::seconds(600),
                max_lifetime: None,
                updated: None,
            })
            .await
            .unwrap();
        if local_renewal {
            gate.renew_lease(&lease.lease_id, "app-delay", renewed.expires_at);
        }

        // Wait until the original snapshot expiry has passed, then release the stale read.
        tokio::time::sleep(Duration::from_millis(120)).await;
        release.notify_one();
        let removed = reconcile_task.await.unwrap();
        assert_eq!(
            removed, 0,
            "delayed reconcile must not drop renewed lease (local_renewal={local_renewal})"
        );
        assert_eq!(gate.active_count(), 1);
    }
}

#[tokio::test]
async fn breaker_lease_gate_start_lease_bounds_stalled_store_lookup_by_store_timeout() {
    use async_trait::async_trait;
    use gateway_runner::{
        ClassBError, ClassBStore, CooldownOrder, IssueRequest, Lease, LeaseGate, NewSession,
        RenewRequest, RevokedLease, Revoker, SealedLogin, SessionEnd, SessionUsage, StoredLogin,
    };

    struct HangingFindStore {
        inner: Arc<InMemoryClassBStore>,
    }

    #[async_trait]
    impl ClassBStore for HangingFindStore {
        async fn enrol(
            &self,
            login: StoredLogin,
            end_active_lease: bool,
        ) -> Result<(), ClassBError> {
            self.inner.enrol(login, end_active_lease).await
        }
        async fn issue_lease(
            &self,
            request: IssueRequest,
        ) -> Result<(Lease, SealedLogin), ClassBError> {
            self.inner.issue_lease(request).await
        }
        async fn find_lease(
            &self,
            _engine: Engine,
            _lease_id: &str,
        ) -> Result<Option<Lease>, ClassBError> {
            std::future::pending().await
        }
        async fn find_login(
            &self,
            engine: Engine,
            account_id: &str,
        ) -> Result<Option<SealedLogin>, ClassBError> {
            self.inner.find_login(engine, account_id).await
        }
        async fn renew_lease(&self, request: RenewRequest) -> Result<Lease, ClassBError> {
            self.inner.renew_lease(request).await
        }
        async fn revoke_lease(
            &self,
            engine: Engine,
            lease_id: &str,
            revoker: &Revoker,
            updated: Option<SealedLogin>,
        ) -> Result<RevokedLease, ClassBError> {
            self.inner
                .revoke_lease(engine, lease_id, revoker, updated)
                .await
        }
        async fn cool_down(&self, order: &CooldownOrder) -> Result<(), ClassBError> {
            self.inner.cool_down(order).await
        }
        async fn logins_on_other_keys(
            &self,
            active_key_id: &str,
        ) -> Result<Vec<StoredLogin>, ClassBError> {
            self.inner.logins_on_other_keys(active_key_id).await
        }
        async fn replace_key_wrap(
            &self,
            old: &StoredLogin,
            new: &SealedLogin,
        ) -> Result<bool, ClassBError> {
            self.inner.replace_key_wrap(old, new).await
        }
        async fn start_session(&self, session: &NewSession) -> Result<(), ClassBError> {
            self.inner.start_session(session).await
        }
        async fn finish_session(
            &self,
            session_id: &str,
            end: SessionEnd,
            usage: SessionUsage,
        ) -> Result<(), ClassBError> {
            self.inner.finish_session(session_id, end, usage).await
        }
    }

    let hanging = Arc::new(HangingFindStore {
        inner: Arc::new(InMemoryClassBStore::default()),
    });
    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let gate = BreakerLeaseGate::with_store(breaker, hanging)
        .with_store_timeout(Duration::from_millis(100));

    // Attach an already-expired lease for app-a so start_lease must reconcile it.
    let guard_a = gate.start_lease("app-a", Engine::Claude).await.unwrap();
    guard_a.attach_lease(
        "cbl_expired_a".to_string(),
        Engine::Claude,
        "acct-a".to_string(),
        Utc::now() - chrono::Duration::seconds(30),
    );

    // An unrelated app's start_lease must return within the bounded store_timeout, not hang.
    let start = tokio::time::Instant::now();
    let guard_b = tokio::time::timeout(
        Duration::from_millis(600),
        gate.start_lease("app-b", Engine::Claude),
    )
    .await
    .expect("start_lease must not hang past store_timeout on stalled store")
    .expect("start_lease should succeed for unrelated app");
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "elapsed {:?} exceeded bound",
        start.elapsed()
    );
    drop(guard_b);
    assert_eq!(gate.active_count(), 1);
}

#[tokio::test]
async fn recorded_runner_turn_captures_prompt_and_streamed_events_into_transcript_store() {
    use gateway_server::start_runner_turn_recorded;
    use gateway_transcripts::{
        InMemoryTranscriptStore, RawPayloadDirection, TranscriptFilter, TranscriptRecorder,
        TranscriptRecorderConfig, TranscriptStore,
    };

    let (_tmp, dir) = scratch_dir();
    let settings = all_fake_cli_settings(&dir);
    let store = Arc::new(InMemoryClassBStore::default());
    let app_store = Arc::new(InMemoryStore::new());
    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let (class_b_state, runner) = build_class_b_runtime(
        store,
        test_keyring(),
        &settings,
        app_store,
        AdminToken::new("adm"),
        Arc::new(gateway_core::MetricsRegistry::new()),
        breaker.clone(),
    )
    .expect("build class b runtime");

    let login = ValidatedLogin::parse(
        Engine::Claude,
        &claude_login_json("vendor-access-token-rec"),
    )
    .expect("parse login");
    class_b_state
        .custody
        .enrol("acct-rec", &login, false)
        .await
        .expect("enrol login");

    let transcript_store = Arc::new(InMemoryTranscriptStore::new());
    let recorder = TranscriptRecorder::new(
        transcript_store.clone(),
        TranscriptRecorderConfig::default(),
    );

    let t = Turn {
        engine: Engine::Claude,
        model: "claude-sonnet-4-5".to_string(),
        prompt: "hello from class b".to_string(),
        account_id: Some("acct-rec".to_string()),
        attribution: RequestAttribution::from_raw_headers(
            "app-rec",
            Some("proj-rec"),
            Some("mo-jd4400"),
            Some("agent-1"),
            Some("sess-rec"),
        )
        .expect("valid attribution"),
        runaway_abort: None,
    };

    let (mut handle, _running) = start_runner_turn_recorded(
        &runner,
        &breaker,
        &recorder,
        "app-rec",
        "turn-rec-1",
        t,
        Some("default-rec-proj"),
        false,
        Utc::now(),
    )
    .await
    .expect("start recorded runner turn");

    let mut events = 0usize;
    while let Some(_ev) = tokio::time::timeout(Duration::from_secs(10), handle.next())
        .await
        .expect("turn event within timeout")
    {
        events += 1;
    }
    assert!(events > 0, "expected at least one runner event");

    recorder.drain(Duration::from_secs(5)).await;

    let page = transcript_store
        .list(&TranscriptFilter::default())
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let rec = transcript_store
        .get(&page.items[0].id)
        .await
        .unwrap()
        .expect("full runner transcript record");
    assert_eq!(rec.app_id, "app-rec");
    assert_eq!(rec.track, "oauth_official_sdk_cli");
    assert_eq!(rec.api_dialect, "runner_cli");
    assert_eq!(rec.project.as_deref(), Some("proj-rec"));
    assert_eq!(rec.issue_id.as_deref(), Some("mo-jd4400"));

    let (req_bytes, _) = transcript_store
        .get_raw_payload(&rec.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .expect("runner prompt captured");
    assert!(String::from_utf8(req_bytes)
        .unwrap()
        .contains("hello from class b"));

    let (resp_bytes, resp_ct) = transcript_store
        .get_raw_payload(&rec.id, RawPayloadDirection::Response)
        .await
        .unwrap()
        .expect("runner events captured");
    assert_eq!(resp_ct.as_deref(), Some("application/x-ndjson"));
    assert!(!resp_bytes.is_empty());

    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn recorded_runner_turn_resolves_missing_project_before_recording() {
    use gateway_server::start_runner_turn_recorded;
    use gateway_transcripts::{
        InMemoryTranscriptStore, TranscriptFilter, TranscriptRecorder, TranscriptRecorderConfig,
        TranscriptStore,
    };

    let (_tmp, dir) = scratch_dir();
    let settings = all_fake_cli_settings(&dir);
    let store = Arc::new(InMemoryClassBStore::default());
    let app_store = Arc::new(InMemoryStore::new());
    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());
    let (class_b_state, runner) = build_class_b_runtime(
        store,
        test_keyring(),
        &settings,
        app_store,
        AdminToken::new("adm"),
        Arc::new(gateway_core::MetricsRegistry::new()),
        breaker.clone(),
    )
    .expect("build class b runtime");

    let login = ValidatedLogin::parse(
        Engine::Claude,
        &claude_login_json("vendor-access-token-rec-default"),
    )
    .expect("parse login");
    class_b_state
        .custody
        .enrol("acct-rec-default", &login, false)
        .await
        .expect("enrol login");

    let transcript_store = Arc::new(InMemoryTranscriptStore::new());
    let recorder = TranscriptRecorder::new(
        transcript_store.clone(),
        TranscriptRecorderConfig::default(),
    );

    let t = Turn {
        engine: Engine::Claude,
        model: "claude-sonnet-4-5".to_string(),
        prompt: "hello without explicit project".to_string(),
        account_id: Some("acct-rec-default".to_string()),
        attribution: RequestAttribution::from_raw_headers("app-rec", None, None, None, None)
            .expect("valid attribution"),
        runaway_abort: None,
    };

    let (mut handle, _running) = start_runner_turn_recorded(
        &runner,
        &breaker,
        &recorder,
        "app-rec",
        "turn-rec-default-1",
        t,
        Some("default-rec-proj"),
        false,
        Utc::now(),
    )
    .await
    .expect("start recorded runner turn with default project");

    while let Some(_ev) = tokio::time::timeout(Duration::from_secs(10), handle.next())
        .await
        .expect("turn event within timeout")
    {}

    recorder.drain(Duration::from_secs(5)).await;

    let page = transcript_store
        .list(&TranscriptFilter::default())
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let rec = transcript_store
        .get(&page.items[0].id)
        .await
        .unwrap()
        .expect("full runner transcript record");
    assert_eq!(rec.project.as_deref(), Some("default-rec-proj"));

    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(5)).await);
}
