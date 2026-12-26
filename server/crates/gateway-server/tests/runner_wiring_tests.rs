use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use gateway_core::{
    hash_token, AdminToken, ClassBConfig, ConnectProxySettings, ConnectTargetSetting,
    CredentialKind, GatewayConfig, ProviderKind, RequestAttribution,
};
use gateway_metering::{CircuitBreaker, InMemoryMeteringStore, RunawayLimits, Scope};
use gateway_pools::{
    Account, InMemoryPoolStore, Pool, PoolScheduler, PoolStore, SchedulerConfig, Strategy,
};
use gateway_runner::{
    ClassBState, CooldownPolicy, Custody, CustodyConfig, Engine, InMemoryClassBStore, MasterKey,
    MasterKeyring, Runner, RunnerConfig, RunnerError, Turn, TurnEventKind, CONNECT_SCOPE,
};
use gateway_server::serve::serve;
use gateway_server::{
    build_class_b_runtime, build_connect_proxy, build_router, classify_and_judge_cooldown,
    custody_config_from_settings, load_class_b_keyring, report_pool_failure_for_route,
    runner_binaries_from_config, runner_config_from_settings, shutdown_runner_bounded,
    start_runner_turn, to_connect_proxy_config, AppState, RouteFailureReport, RunnerWiringError,
};
use gateway_store::{AppTokenStore, InMemoryStore, UpsertAppTokenRequest};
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

fn scratch_dir(label: &str) -> PathBuf {
    let dir = std::env::current_dir()
        .unwrap()
        .join("../../..")
        .join(".data/ergondev/agent-gateway")
        .join(format!("test-runner-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn fake_cli_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../gateway-runner/tests/fixtures/fake-cli.sh")
        .canonicalize()
        .expect("fake-cli.sh fixture must exist")
}

async fn setup_connect_app(store: &InMemoryStore, name: &str, token: &str, models: Vec<String>) {
    store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: name.to_string(),
            new_token_hash: hash_token(token),
            overlap_secs: 60,
            rotate: false,
            force: false,
            allowed_models: Some(models),
            daily_token_cap: Some(None),
            daily_usd_micros_cap: Some(None),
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
fn runner_config_requires_scratch_dir_and_absolute_binary_paths() {
    let missing = ClassBConfig {
        enabled: true,
        scratch_dir: None,
        ..ClassBConfig::default()
    };
    assert!(matches!(
        runner_config_from_settings(&missing),
        Err(RunnerWiringError::MissingScratchDir)
    ));

    let relative = ClassBConfig {
        enabled: true,
        scratch_dir: Some("/dev/shm/gw".to_string()),
        claude_bin: Some("bin/claude".to_string()),
        ..ClassBConfig::default()
    };
    assert!(matches!(
        runner_binaries_from_config(&relative),
        Err(RunnerWiringError::Runner(RunnerError::RelativeBinary(
            Engine::Claude
        )))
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

    // Verify PoolScheduler does NOT rest the account on Side/Account calls, and DOES rest on Model calls.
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

    // Model 429 MUST cool down the account.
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
}

#[tokio::test]
async fn start_runner_turn_checks_breaker_first_and_wires_runaway_abort_and_shutdown() {
    let dir = scratch_dir("abort-shutdown");
    let cli = fake_cli_path();
    let mut binaries = BTreeMap::new();
    binaries.insert(Engine::Claude, cli);
    let settings = ClassBConfig {
        enabled: true,
        scratch_dir: Some(dir.to_string_lossy().to_string()),
        claude_bin: Some(binaries[&Engine::Claude].to_string_lossy().to_string()),
        ..ClassBConfig::default()
    };
    let store = Arc::new(InMemoryClassBStore::default());
    let app_store = Arc::new(InMemoryStore::new());
    let (_class_b_state, runner) = build_class_b_runtime(
        store,
        test_keyring(),
        &settings,
        app_store,
        AdminToken::new("adm"),
        Arc::new(gateway_core::MetricsRegistry::new()),
    )
    .expect("build class b runtime");

    let metering_store = Arc::new(InMemoryMeteringStore::new());
    let breaker = CircuitBreaker::new(metering_store, RunawayLimits::default());

    let turn = |session: &str| Turn {
        engine: Engine::Claude,
        model: "claude-sonnet-4".to_string(),
        prompt: "hello".to_string(),
        account_id: None,
        attribution: RequestAttribution::from_raw_headers("app-a", None, None, None, Some(session))
            .expect("valid attribution"),
        runaway_abort: None,
    };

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
        turn("sess-blocked"),
        Utc::now(),
    )
    .await;
    assert!(matches!(
        res,
        Err(gateway_server::RunnerTurnError::Breaker(_))
    ));

    // Closed circuit allows start and attaches abort token.
    let (mut handle, running) = start_runner_turn(
        &runner,
        &breaker,
        "app-a",
        "t-ok",
        turn("sess-ok"),
        Utc::now(),
    )
    .await
    .expect("closed circuit allows turn");

    // Trip the circuit after start; turn stops cleanly with a terminal event.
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
    while let Some(ev) = handle.next().await {
        last_event = Some(ev);
    }
    let last_event = last_event.expect("terminal event emitted");
    assert!(matches!(
        last_event.kind,
        TurnEventKind::Error { .. } | TurnEventKind::Done { .. }
    ));

    // Bounded runner shutdown finishes cleanly.
    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(5)).await);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn runner_shutdown_helper_completes_within_budget() {
    let dir = scratch_dir("shutdown-only");
    let custody = Custody::new(
        Arc::new(InMemoryClassBStore::default()),
        test_keyring(),
        CustodyConfig::default(),
    )
    .unwrap();
    let runner = Runner::new(custody, RunnerConfig::new(dir.clone(), BTreeMap::new())).unwrap();
    assert!(shutdown_runner_bounded(&runner, Duration::from_secs(2)).await);
    let _ = std::fs::remove_dir_all(&dir);
}
