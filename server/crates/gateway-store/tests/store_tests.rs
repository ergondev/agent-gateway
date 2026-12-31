use chrono::{Duration, Utc};
use gateway_core::hash_token;
use gateway_store::{
    validate_tls_policy, AppTokenStore, InMemoryStore, PostgresStore, StoreError,
    UpsertAppTokenRequest, UsageEvent, UsageLedgerStore, UsageQueryFilter, INITIAL_SCHEMA_SQL,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn in_memory_app_token_create_policy_update_rotate_conflict_list_revoke() {
    let store = InMemoryStore::new();
    let t0 = Utc::now();
    let h1 = hash_token("agw_first");
    let h2 = hash_token("agw_second");
    let h3 = hash_token("agw_third");

    // Create
    let created = store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "app-one".to_string(),
            new_token_hash: h1.clone(),
            overlap_secs: 300,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: Some(vec!["gpt-5".to_string()]),
            daily_token_cap: Some(Some(100_000)),
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: t0,
        })
        .await
        .expect("create app");
    assert!(created.created);
    assert!(!created.rotated);
    assert!(!created.metadata.has_previous_token);

    // Policy-only update keeps existing token hash unchanged
    let updated = store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "app-one".to_string(),
            new_token_hash: h2.clone(),
            overlap_secs: 300,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: Some(vec!["gpt-5".to_string(), "gpt-5-mini".to_string()]),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: t0 + Duration::seconds(5),
        })
        .await
        .expect("policy update");
    assert!(!updated.created);
    assert!(!updated.rotated);
    assert!(store
        .lookup_by_token_hash(h1.as_str())
        .await
        .unwrap()
        .is_some());
    assert!(store
        .lookup_by_token_hash(h2.as_str())
        .await
        .unwrap()
        .is_none());

    // Rotate with 300s overlap
    let rotated = store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "app-one".to_string(),
            new_token_hash: h2.clone(),
            overlap_secs: 300,
            rotate: true,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: t0 + Duration::seconds(10),
        })
        .await
        .expect("rotate app");
    assert!(!rotated.created);
    assert!(rotated.rotated);
    assert!(rotated.metadata.has_previous_token);
    assert_eq!(
        rotated.metadata.previous_expires_at,
        Some(t0 + Duration::seconds(310))
    );
    assert_eq!(rotated.metadata.daily_token_cap, Some(100_000));

    // Rotating again while overlap is active without force -> Conflict
    let conflict = store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "app-one".to_string(),
            new_token_hash: h3.clone(),
            overlap_secs: 300,
            rotate: true,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: t0 + Duration::seconds(20),
        })
        .await;
    assert!(matches!(conflict, Err(StoreError::Conflict(_))));

    // Both h1 and h2 still resolve after conflict
    assert!(store
        .lookup_by_token_hash(h1.as_str())
        .await
        .unwrap()
        .is_some());
    assert!(store
        .lookup_by_token_hash(h2.as_str())
        .await
        .unwrap()
        .is_some());

    // Forced rotation succeeds
    let forced = store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "app-one".to_string(),
            new_token_hash: h3.clone(),
            overlap_secs: 300,
            rotate: true,
            force: true,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: t0 + Duration::seconds(25),
        })
        .await
        .expect("forced rotate");
    assert!(forced.rotated);
    assert!(store
        .lookup_by_token_hash(h3.as_str())
        .await
        .unwrap()
        .is_some());

    // List metadata never contains hashes
    let listed = store.list_apps().await.unwrap();
    assert_eq!(listed.len(), 1);
    let json = serde_json::to_string(&listed).unwrap();
    assert!(!json.contains(h1.as_str()));
    assert!(!json.contains(h2.as_str()));
    assert!(!json.contains(h3.as_str()));
    assert!(!json.contains("token_hash"));

    // Revoke
    assert!(store.revoke_app("app-one").await.unwrap());
    assert!(!store.revoke_app("app-one").await.unwrap());
    assert!(store.get_app_auth("app-one").await.unwrap().is_none());
}

#[tokio::test]
async fn in_memory_overlap_secs_overflow_rejected_before_mutation() {
    let store = InMemoryStore::new();
    let t0 = Utc::now();
    let h1 = hash_token("agw_live");
    let h2 = hash_token("agw_next");

    store
        .upsert_or_rotate_app(UpsertAppTokenRequest {
            app_name: "safe-app".to_string(),
            new_token_hash: h1.clone(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: t0,
        })
        .await
        .unwrap();

    for bad_overlap in [i64::MAX as u64, 9_000_000_000_000_u64] {
        let err = store
            .upsert_or_rotate_app(UpsertAppTokenRequest {
                app_name: "safe-app".to_string(),
                new_token_hash: h2.clone(),
                overlap_secs: bad_overlap,
                rotate: true,
                force: true,
                model_policy_mode: None,
                allowed_models: None,
                daily_token_cap: None,
                daily_usd_micros_cap: None,
                default_project: None,
                require_explicit_project: None,
                enabled: None,
                now: t0,
            })
            .await;
        assert!(matches!(err, Err(StoreError::InvalidInput(_))));
    }

    // Live token remains untouched
    assert!(store
        .lookup_by_token_hash(h1.as_str())
        .await
        .unwrap()
        .is_some());
    assert!(store
        .lookup_by_token_hash(h2.as_str())
        .await
        .unwrap()
        .is_none());
}

#[test]
fn postgres_tls_policy_enforcement() {
    // TLS enabled by default
    assert!(validate_tls_policy("postgres://user:pass@db.example.com/app", false).unwrap());
    // Plaintext to non-loopback rejected by default
    assert!(matches!(
        validate_tls_policy(
            "postgres://user:pass@db.example.com/app?sslmode=disable",
            false
        ),
        Err(StoreError::InvalidInput(_))
    ));
    // Plaintext to non-loopback allowed when explicitly opted in
    assert!(!validate_tls_policy(
        "postgres://user:pass@db.example.com/app?sslmode=disable",
        true
    )
    .unwrap());
    // Plaintext to loopback allowed with sslmode=disable
    assert!(
        !validate_tls_policy("postgres://user:pass@127.0.0.1/app?sslmode=disable", false).unwrap()
    );
    assert!(
        !validate_tls_policy("postgres://user:pass@localhost/app?sslmode=disable", false).unwrap()
    );
    assert!(!validate_tls_policy("postgres://user:pass@[::1]/app?sslmode=disable", false).unwrap());
    // The client connects to `hostaddr`, so a loopback `host` does not make it a local connection
    for hostaddr in ["203.0.113.10", "127.0.0.1,203.0.113.10"] {
        let url = format!("postgres://u:pw@localhost:5432/x?sslmode=disable&hostaddr={hostaddr}");
        assert!(matches!(
            validate_tls_policy(&url, false),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(!validate_tls_policy(&url, true).unwrap());
    }
    let local = "postgres://u:pw@localhost:5432/x?sslmode=disable&hostaddr=127.0.0.1";
    assert!(!validate_tls_policy(local, false).unwrap());
}

#[test]
fn the_tls_policy_reads_a_connection_string_like_the_driver() {
    let check = |url: &str| validate_tls_policy(url, false);
    let refused = |url: &str| matches!(check(url), Err(StoreError::InvalidInput(_)));
    // Plaintext to another host, in every form that the driver accepts.
    for url in [
        "host=db.example.com user=u password=p dbname=d sslmode=disable",
        "host = db.example.com user=u dbname=d sslmode = 'disable'",
        "postgresql://u:p@db.example.com/d?sslmode=disable",
        "postgres://u:p@db.example.com/d?%73slmode=disable",
        "postgres://u:p@localhost,db.example.com/d?sslmode=disable",
        // The driver connects to `hostaddr`.
        "host=localhost hostaddr=192.0.2.1 user=u dbname=d sslmode=disable",
        "hostaddr=192.0.2.1 user=u dbname=d sslmode=disable",
        "postgres://u:p@localhost/d?hostaddr=192.0.2.1&sslmode=disable",
    ] {
        assert!(refused(url), "{url}");
        assert!(!validate_tls_policy(url, true).expect("it is allowed"));
    }
    // The driver takes the last one. Nobody can tell which one is meant, so not even the flag helps.
    for url in [
        "postgres://u:p@db.example.com/d?sslmode=require&sslmode=disable",
        "postgres://u:p@db.example.com/d?sslmode=disable&sslmode=require",
        "postgres://u:p@localhost/d?sslmode=require&%73slmode=disable",
        "postgres://u:a?b@localhost/d?sslmode=require&sslmode=disable",
        "host=db.example.com sslmode=require user=u sslmode=disable",
        "host=localhost sslmode='require'sslmode=disable",
    ] {
        assert!(refused(url), "{url}");
        assert!(validate_tls_policy(url, true).is_err(), "{url}");
    }
    for url in [
        "host=db.example.com user=u dbname=d",
        "host=db.example.com user=u dbname=d sslmode=prefer",
        "postgres://u:p@db.example.com/d?sslmode=prefer",
        "postgres://u:p@db.example.com/d?sslmode=require",
        // A value can look like another parameter.
        r"host=db.example.com password='it\'s sslmode=disable' sslmode=require",
        r"host=db.example.com password=a\ sslmode=disable sslmode=require",
        "postgres://u:x?sslmode=disable&y@db.example.com/d?sslmode=require",
    ] {
        assert!(check(url).expect("a valid string"), "{url}");
    }
    for url in [
        "host=localhost user=u dbname=d sslmode=disable",
        "host=localhost hostaddr=127.0.0.1 user=u dbname=d sslmode=disable",
        "host=/run/postgresql user=u dbname=d sslmode=disable",
    ] {
        assert!(!check(url).expect("a valid string"), "{url}");
    }
}

/// A server, or anybody between it and the gateway, says that there is no TLS.
#[tokio::test]
async fn no_password_goes_to_a_server_without_tls() {
    const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("port");
    let port = listener.local_addr().expect("address").port();
    for url in [
        format!("postgres://gateway:hunter2@127.0.0.1:{port}/d"),
        format!("postgres://gateway:hunter2@127.0.0.1:{port}/d?sslmode=prefer"),
        format!("postgres://gateway:hunter2@127.0.0.1:{port}/d?sslmode=require"),
        format!("host=127.0.0.1 port={port} user=gateway password=hunter2 dbname=d"),
    ] {
        let server = async {
            let (mut client, _) = listener.accept().await.expect("connection");
            let mut request = [0; 8];
            client.read_exact(&mut request).await.expect("request");
            assert_eq!(request, SSL_REQUEST, "{url}");
            client.write_all(b"N").await.expect("answer");
            // A client that goes on in plaintext sends its user name now, and then waits. The
            // password would be next.
            let mut more = [0; 256];
            let sent = client.read(&mut more).await.unwrap_or(0);
            assert_eq!(sent, 0, "{url}: the client goes on without TLS");
        };
        let store = PostgresStore::from_url(&url).expect("store");
        let limit = std::time::Duration::from_secs(20);
        let call = async { tokio::join!(server, store.list_apps()).1 };
        let answer = tokio::time::timeout(limit, call).await.expect("it hangs");
        let error = answer.expect_err("there is no TLS");
        assert!(matches!(error, StoreError::Unavailable(_)), "{error:?}");
        assert!(!error.to_string().contains("hunter2"));
    }
}

#[tokio::test]
async fn in_memory_usage_ledger_record_validation_and_rollups() {
    let store = InMemoryStore::new();
    let t0 = Utc::now();

    let negative_err = store
        .record_usage(UsageEvent {
            app_name: "app-a".to_string(),
            project_id: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "openai".to_string(),
            model: "gpt-5".to_string(),
            track: "direct_http".to_string(),
            input_tokens: -1,
            output_tokens: 0,
            cached_tokens: 0,
            voice_usd_micros: 0,
            status_code: 200,
            latency_ms: 10,
            timestamp: t0,
        })
        .await;
    assert!(matches!(negative_err, Err(StoreError::InvalidInput(_))));

    let events = vec![
        UsageEvent {
            app_name: "app-a".to_string(),
            project_id: Some("proj-1".to_string()),
            issue_id: Some("issue-123".to_string()),
            agent_id: Some("agent-1".to_string()),
            session_id: Some("sess-1".to_string()),
            provider: "openai".to_string(),
            model: "gpt-5".to_string(),
            track: "direct_http".to_string(),
            input_tokens: 100,
            output_tokens: 50,
            cached_tokens: 20,
            voice_usd_micros: 0,
            status_code: 200,
            latency_ms: 120,
            timestamp: t0,
        },
        UsageEvent {
            app_name: "app-a".to_string(),
            project_id: Some("proj-1".to_string()),
            issue_id: Some("issue-123".to_string()),
            agent_id: Some("agent-2".to_string()),
            session_id: Some("sess-2".to_string()),
            provider: "openai".to_string(),
            model: "gpt-5".to_string(),
            track: "direct_http".to_string(),
            input_tokens: 200,
            output_tokens: 100,
            cached_tokens: 40,
            voice_usd_micros: 500,
            status_code: 200,
            latency_ms: 150,
            timestamp: t0 + Duration::seconds(30),
        },
        UsageEvent {
            app_name: "app-b".to_string(),
            project_id: Some("proj-2".to_string()),
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "elevenlabs".to_string(),
            model: "tts-1".to_string(),
            track: "direct_http".to_string(),
            input_tokens: 0,
            output_tokens: 0,
            cached_tokens: 0,
            voice_usd_micros: 2500,
            status_code: 200,
            latency_ms: 300,
            timestamp: t0 + Duration::seconds(60),
        },
    ];

    for ev in events {
        store.record_usage(ev).await.unwrap();
    }

    let all = store
        .query_usage_summary(UsageQueryFilter::default())
        .await
        .unwrap();
    assert_eq!(all.len(), 2);

    let filtered = store
        .query_usage_summary(UsageQueryFilter {
            app_name: Some("app-a".to_string()),
            project_id: Some("proj-1".to_string()),
            issue_id: Some("issue-123".to_string()),
            since: Some(t0),
            until: Some(t0 + Duration::seconds(45)),
        })
        .await
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].request_count, 2);
    assert_eq!(filtered[0].input_tokens, 300);
    assert_eq!(filtered[0].output_tokens, 150);
    assert_eq!(filtered[0].cached_tokens, 60);
    assert_eq!(filtered[0].voice_usd_micros, 500);
}

#[test]
fn initial_sql_migration_defines_expected_tables_and_syntax() {
    let sql = INITIAL_SCHEMA_SQL;
    for table in [
        "CREATE TABLE IF NOT EXISTS app_tokens",
        "CREATE TABLE IF NOT EXISTS pools",
        "CREATE TABLE IF NOT EXISTS provider_accounts",
        "CREATE TABLE IF NOT EXISTS usage_ledger",
        "CREATE TABLE IF NOT EXISTS runaway_state",
    ] {
        assert!(sql.contains(table), "missing statement: {table}");
    }

    for col in [
        "current_token_hash",
        "previous_token_hash",
        "previous_expires_at",
        "allowed_models TEXT[]",
        "daily_token_cap BIGINT",
        "daily_usd_micros_cap BIGINT",
        "reserve_threshold_pct INT",
        "encrypted_credentials BYTEA",
        "session_id TEXT",
        "voice_usd_micros BIGINT",
        "scope_key TEXT PRIMARY KEY",
        "tripped_until TIMESTAMPTZ",
    ] {
        assert!(sql.contains(col), "missing column definition: {col}");
    }

    let open_parens = sql.chars().filter(|&c| c == '(').count();
    let close_parens = sql.chars().filter(|&c| c == ')').count();
    assert_eq!(
        open_parens, close_parens,
        "unbalanced parentheses in SQL migration"
    );
    assert!(sql.trim_end().ends_with(';'));
}

#[tokio::test]
async fn in_memory_create_app_conflict_and_update_or_rotate_missing() {
    let store = InMemoryStore::new();
    let t0 = Utc::now();
    let h1 = hash_token("agw_create_1");
    let h2 = hash_token("agw_create_2");

    // update_or_rotate_app on missing app returns Ok(None) without creating it.
    let missing = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "ghost-app".to_string(),
            new_token_hash: h1.clone(),
            overlap_secs: 60,
            rotate: true,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: t0,
        })
        .await
        .expect("missing app update should not error");
    assert!(missing.is_none());
    assert!(store.get_app_auth("ghost-app").await.unwrap().is_none());

    // create_app inserts a new app.
    let created = store
        .create_app(UpsertAppTokenRequest {
            app_name: "unique-app".to_string(),
            new_token_hash: h1.clone(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: Some(vec!["gpt-5".to_string()]),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now: t0,
        })
        .await
        .expect("first create should succeed");
    assert!(created.created);
    assert!(!created.rotated);

    // Duplicate create_app returns StoreError::Conflict and leaves the existing hash intact.
    let duplicate = store
        .create_app(UpsertAppTokenRequest {
            app_name: "unique-app".to_string(),
            new_token_hash: h2.clone(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(false),
            now: t0 + Duration::seconds(1),
        })
        .await;
    assert!(matches!(duplicate, Err(StoreError::Conflict(_))));
    assert!(store
        .lookup_by_token_hash(h1.as_str())
        .await
        .unwrap()
        .is_some());
    assert!(store
        .lookup_by_token_hash(h2.as_str())
        .await
        .unwrap()
        .is_none());

    // Revoked app is not revived by update_or_rotate_app.
    assert!(store.revoke_app("unique-app").await.unwrap());
    let after_revoke = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "unique-app".to_string(),
            new_token_hash: h2,
            overlap_secs: 60,
            rotate: true,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now: t0 + Duration::seconds(2),
        })
        .await
        .expect("update after revoke should not error");
    assert!(after_revoke.is_none());
    assert!(store.get_app_auth("unique-app").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicas_can_migrate_together() {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use tokio::sync::Barrier;

    fn find_pg_binaries() -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("GATEWAY_TEST_PG_BIN") {
            return Some(dir.into());
        }
        let packages = std::fs::read_dir("/usr/lib/postgresql")
            .into_iter()
            .flatten()
            .flatten()
            .map(|version| version.path().join("bin"));
        let path = std::env::var_os("PATH").unwrap_or_default();
        packages
            .chain(std::env::split_paths(&path))
            .find(|dir| dir.join("initdb").is_file() && dir.join("pg_ctl").is_file())
    }

    struct TempPg {
        bin: PathBuf,
        dir: PathBuf,
        port: u16,
        password: String,
    }

    impl Drop for TempPg {
        fn drop(&mut self) {
            let _ = Command::new(self.bin.join("pg_ctl"))
                .args(["stop", "--mode=immediate", "--silent", "--pgdata"])
                .arg(self.dir.join("data"))
                .status();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    let Some(bin) = find_pg_binaries() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "PostgreSQL is not installed, and CI must not skip its tests"
        );
        eprintln!("skipped: no PostgreSQL found, set GATEWAY_TEST_PG_BIN to its bin folder");
        return;
    };

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "store-pg-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let mut pw_bytes = [0u8; 16];
    std::io::Read::read_exact(
        &mut std::fs::File::open("/dev/urandom").expect("/dev/urandom"),
        &mut pw_bytes,
    )
    .expect("random password");
    let password: String = pw_bytes.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::create_dir_all(&dir).expect("server folder");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("private folder");
    }
    let password_file = dir.join("password");
    std::fs::write(&password_file, &password).expect("password file");
    let init = Command::new(bin.join("initdb"))
        .args(["--username=gateway", "--auth=password", "--no-sync"])
        .args(["--encoding=UTF8", "--locale=C"])
        .arg("--pwfile")
        .arg(&password_file)
        .arg("--pgdata")
        .arg(dir.join("data"))
        .output()
        .expect("initdb");
    let _ = std::fs::remove_file(&password_file);
    assert!(
        init.status.success(),
        "initdb failed: {}",
        String::from_utf8_lossy(&init.stderr).replace(&password, "[REDACTED]")
    );

    let mut started_port = None;
    for _ in 0..5 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let options = format!(
            "-c listen_addresses=127.0.0.1 -c port={port} -c unix_socket_directories='' \
             -c fsync=off -c synchronous_commit=off -c full_page_writes=off \
             -c max_connections=200"
        );
        let status = Command::new(bin.join("pg_ctl"))
            .args(["start", "--wait", "--silent", "--options", &options])
            .arg("--log")
            .arg(dir.join("log"))
            .arg("--pgdata")
            .arg(dir.join("data"))
            .status()
            .expect("pg_ctl");
        if status.success() {
            started_port = Some(port);
            break;
        }
    }
    let port = started_port.unwrap_or_else(|| {
        let log = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
        panic!(
            "PostgreSQL did not start:\n{}",
            log.replace(&password, "[REDACTED]")
        );
    });
    let pg = TempPg {
        bin,
        dir,
        port,
        password,
    };
    let url = format!(
        "postgres://gateway:{}@127.0.0.1:{}/postgres?sslmode=disable",
        pg.password, pg.port
    );

    let barrier = Arc::new(Barrier::new(8));
    let mut tasks = Vec::with_capacity(8);
    for _ in 0..8 {
        let replica = PostgresStore::from_url(&url).expect("replica postgres store");
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            replica.run_migrations().await
        }));
    }
    for task in tasks {
        task.await
            .expect("task join")
            .expect("concurrent migration");
    }

    let store = PostgresStore::from_url(&url).expect("postgres store");
    // Re-running after tables exist must also remain idempotent.
    store.run_migrations().await.expect("second migration");

    // Confirm the migrated schema tables actually exist and are usable.
    let pool = gateway_store::create_pool(&url, &gateway_store::PostgresOptions::default())
        .expect("verification pool");
    let client = pool.get().await.expect("verification client");
    for table in [
        "app_tokens",
        "pools",
        "provider_accounts",
        "usage_ledger",
        "runaway_state",
    ] {
        let row = client
            .query_one(
                "SELECT EXISTS ( \
                     SELECT 1 FROM information_schema.tables \
                     WHERE table_schema = 'public' AND table_name = $1 \
                 )",
                &[&table],
            )
            .await
            .expect("information_schema query");
        assert!(row.get::<_, bool>(0), "missing migrated table: {table}");
    }
    assert!(store.list_apps().await.expect("list_apps").is_empty());
}

#[test]
fn normalize_postgres_url_handles_verify_full_and_sslrootcert() {
    let url = "postgresql://agent_gateway:secret@db.example.com:5432/agent_gateway?sslmode=verify-full&sslrootcert=/etc/postgres-ca/ca.crt&application_name=gw@pod";
    let (normalized, ca) = gateway_store::normalize_postgres_url(url).expect("normalize URL");
    assert_eq!(
        ca.as_deref(),
        Some(std::path::Path::new("/etc/postgres-ca/ca.crt"))
    );
    assert!(normalized.contains("sslmode=require"), "{normalized}");
    assert!(!normalized.contains("sslrootcert"), "{normalized}");
    assert!(
        gateway_store::validate_tls_policy(url, false).expect("tls policy"),
        "verify-full must enforce TLS"
    );

    let kw = "host=db.example.com port=5432 dbname=agent_gateway sslmode='verify-ca' sslrootcert='/etc/postgres-ca/ca.crt'";
    let (normalized_kw, ca_kw) =
        gateway_store::normalize_postgres_url(kw).expect("normalize keyword connstr");
    assert_eq!(
        ca_kw.as_deref(),
        Some(std::path::Path::new("/etc/postgres-ca/ca.crt"))
    );
    assert!(normalized_kw.contains("sslmode=require"), "{normalized_kw}");
    assert!(!normalized_kw.contains("sslrootcert"), "{normalized_kw}");
    assert!(
        gateway_store::validate_tls_policy(kw, false).expect("tls policy kw"),
        "verify-ca must enforce TLS"
    );
}

#[test]
fn normalize_postgres_url_rejects_duplicates_empty_and_malformed() {
    for bad in [
        "postgres://db.example.com/gw?sslmode=verify-full&sslmode=disable",
        "postgres://db.example.com/gw?sslrootcert=/a.crt&sslrootcert=/b.crt",
        "postgres://db.example.com/gw?sslrootcert=",
        "host=db.example.com sslmode=verify-full sslmode=disable",
        "host=db.example.com sslrootcert='/a.crt' sslrootcert='/b.crt'",
        "host=db.example.com sslrootcert=''",
        "host=db.example.com sslrootcert='/unterminated",
        "host=db.example.com straytoken",
    ] {
        let err = gateway_store::normalize_postgres_url(bad).unwrap_err();
        assert!(
            matches!(err, StoreError::InvalidInput(_)),
            "expected InvalidInput for {bad}, got {err:?}"
        );
    }
}

#[test]
fn normalize_postgres_url_preserves_query_bytes_and_handles_special_credentials() {
    // 1. `%20`, `+`, and `%2B` in unrelated query params are preserved byte-for-byte
    //    (never rewritten via application/x-www-form-urlencoded).
    let url = "postgres://u:pw@db.example.com:5432/gw?options=-c%20search_path%3Dpublic&application_name=my%20app+v1%2B2&sslmode=verify-full&sslrootcert=/etc/a+b/ca%2B1%202.crt";
    let (normalized, ca) = gateway_store::normalize_postgres_url(url).expect("should normalize");
    assert_eq!(
        normalized,
        "postgres://u:pw@db.example.com:5432/gw?options=-c%20search_path%3Dpublic&application_name=my%20app+v1%2B2&sslmode=require"
    );
    assert_eq!(ca, Some(std::path::PathBuf::from("/etc/a+b/ca+1 2.crt")));

    // 2. Password containing `?` and `/` (or numeric prefix > u16::MAX) before `@` does not confuse query detection.
    let pw_url = "postgres://u:1234?SECRET/x@db.example.com:5432/gw?sslmode=verify-full&sslrootcert=/etc/ca.crt";
    let (normalized_pw, ca_pw) =
        gateway_store::normalize_postgres_url(pw_url).expect("should normalize");
    assert_eq!(
        normalized_pw,
        "postgres://u:1234?SECRET/x@db.example.com:5432/gw?sslmode=require"
    );
    assert_eq!(ca_pw, Some(std::path::PathBuf::from("/etc/ca.crt")));

    let numeric_pw_url = "postgres://u:123456?sslmode=disable&y@db.example.com/d?sslmode=require";
    let (normalized_num, ca_num) =
        gateway_store::normalize_postgres_url(numeric_pw_url).expect("numeric pw should normalize");
    assert_eq!(normalized_num, numeric_pw_url);
    assert_eq!(ca_num, None);
    assert!(gateway_store::validate_tls_policy(numeric_pw_url, false).expect("tls policy"));

    // 3. URL without `/db` path, with `@` in query and `/` in sslrootcert.
    let no_path_url =
        "postgres://u:pw@db.example.com?application_name=gw@pod&sslmode=verify-full&sslrootcert=/etc/ca.crt";
    let (normalized_np, ca_np) =
        gateway_store::normalize_postgres_url(no_path_url).expect("should normalize");
    assert_eq!(
        normalized_np,
        "postgres://u:pw@db.example.com?application_name=gw@pod&sslmode=require"
    );
    assert_eq!(ca_np, Some(std::path::PathBuf::from("/etc/ca.crt")));

    // 4. Duplicate sslmode in no-path URL with `@` in query is still rejected.
    let dup_no_path =
        "postgres://u:pw@localhost?application_name=gw@pod&sslmode=require&sslmode=disable";
    let err = gateway_store::normalize_postgres_url(dup_no_path).unwrap_err();
    assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");

    // 5. Credential-less URL with raw `@` in query is rejected as ambiguous (must use `%40`).
    for ambiguous in [
        "postgres://db.example.com/gw?application_name=gw@pod&sslrootcert=/a&sslrootcert=/b",
        "postgres://db.example.com:5432/gw?sslrootcert=/a@b",
        "postgres://db.example.com:5432?sslrootcert=/a@b&sslrootcert=/c",
        "postgres://db.example.com?application_name=gw@pod&sslrootcert=/a&sslrootcert=/b",
        "postgres://db.example.com:5432?application_name=gw@pod?sslmode=verify-full",
        "postgres://[2001:db8::1]?application_name=gw@pod?sslmode=verify-full",
        "postgres://[::1]?application_name=gw@pod?sslmode=verify-full",
    ] {
        let err = gateway_store::normalize_postgres_url(ambiguous).unwrap_err();
        assert!(
            matches!(err, StoreError::InvalidInput(_)),
            "expected InvalidInput for {ambiguous}, got {err:?}"
        );
    }
}

#[test]
fn create_pool_rejects_unreadable_sslrootcert() {
    let url = "postgres://db.example.com:5432/agent_gateway?sslmode=verify-full&sslrootcert=/nonexistent/ca.crt";
    let err = gateway_store::create_pool(url, &gateway_store::PostgresOptions::default())
        .expect_err("missing CA file must fail");
    assert!(
        matches!(err, StoreError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );
}

#[tokio::test]
async fn in_memory_store_model_policy_mode_defaults_and_preserves() {
    let store = InMemoryStore::new();
    let now = Utc::now();
    let h1 = gateway_core::TokenHash::from_hex("1".repeat(64));
    let h2 = gateway_core::TokenHash::from_hex("2".repeat(64));

    // Brand-new app defaults to Allowlist with empty allowed_models.
    let created = store
        .create_app(UpsertAppTokenRequest {
            app_name: "new-app".to_string(),
            new_token_hash: h1,
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();
    assert_eq!(
        created.metadata.model_policy_mode,
        gateway_core::ModelPolicyMode::Allowlist
    );
    assert!(created.metadata.allowed_models.is_empty());

    // Switch to Denylist.
    let switched = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "new-app".to_string(),
            new_token_hash: h2.clone(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Denylist),
            allowed_models: Some(vec!["grok-*".to_string()]),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        switched.metadata.model_policy_mode,
        gateway_core::ModelPolicyMode::Denylist
    );
    assert_eq!(switched.metadata.allowed_models, vec!["grok-*"]);

    // Partial update with model_policy_mode = None preserves Denylist.
    let preserved = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "new-app".to_string(),
            new_token_hash: h2,
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: Some(Some(500)),
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        preserved.metadata.model_policy_mode,
        gateway_core::ModelPolicyMode::Denylist
    );
    assert_eq!(preserved.metadata.allowed_models, vec!["grok-*"]);
    assert_eq!(preserved.metadata.daily_token_cap, Some(500));

    // M2: changing mode without allowed_models is rejected.
    let err = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "new-app".to_string(),
            new_token_hash: gateway_core::TokenHash::from_hex("3".repeat(64)),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Allowlist),
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now,
        })
        .await
        .expect_err("changing mode without allowed_models must fail");
    assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");

    // M2: updating allowed_models on a Denylist app without explicit mode is rejected.
    let err = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "new-app".to_string(),
            new_token_hash: gateway_core::TokenHash::from_hex("3".repeat(64)),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: Some(vec!["gpt-5".to_string()]),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now,
        })
        .await
        .expect_err("updating allowed_models on denylist without mode must fail");
    assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");
}

#[tokio::test]
async fn postgres_model_policy_mode_round_trip_check_and_upgrade_migration() {
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};

    let Some(bin) = std::env::var_os("GATEWAY_TEST_PG_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            let packages = std::fs::read_dir("/usr/lib/postgresql")
                .into_iter()
                .flatten()
                .flatten()
                .map(|version| version.path().join("bin"));
            let path = std::env::var_os("PATH").unwrap_or_default();
            packages
                .chain(std::env::split_paths(&path))
                .find(|dir| dir.join("initdb").is_file() && dir.join("pg_ctl").is_file())
        })
    else {
        assert!(
            std::env::var_os("CI").is_none(),
            "PostgreSQL is not installed, and CI must not skip its tests"
        );
        eprintln!("skipping postgres_model_policy_mode test: postgres binaries not found");
        return;
    };
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("store-pg-policy-{}-{nonce}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("private folder");
    }
    let password = format!("pw{nonce}");
    let pwfile = dir.join("pw");
    std::fs::write(&pwfile, &password).unwrap();
    let init = Command::new(bin.join("initdb"))
        .args([
            "-D",
            dir.join("data").to_str().unwrap(),
            "-U",
            "gateway",
            "--auth=scram-sha-256",
            "--pwfile",
            pwfile.to_str().unwrap(),
        ])
        .output()
        .expect("initdb");
    assert!(
        init.status.success(),
        "initdb failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let _ = std::fs::remove_file(&pwfile);
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let start = Command::new(bin.join("pg_ctl"))
        .args([
            "-D",
            dir.join("data").to_str().unwrap(),
            "-l",
            dir.join("pg.log").to_str().unwrap(),
            "-o",
            &format!(
                "-c listen_addresses=127.0.0.1 -c port={port} -c unix_socket_directories='' \
                 -c fsync=off -c synchronous_commit=off -c full_page_writes=off"
            ),
            "start",
        ])
        .output()
        .expect("pg_ctl start");
    assert!(
        start.status.success(),
        "pg_ctl start failed: {}\nlog:\n{}",
        String::from_utf8_lossy(&start.stderr),
        std::fs::read_to_string(dir.join("pg.log")).unwrap_or_default()
    );
    struct Cleanup(PathBuf, PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = Command::new(self.0.join("pg_ctl"))
                .args([
                    "-D",
                    self.1.join("data").to_str().unwrap(),
                    "-m",
                    "immediate",
                    "stop",
                ])
                .output();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
    let _cleanup = Cleanup(bin.clone(), dir.clone());
    tokio::time::sleep(StdDuration::from_millis(200)).await;

    let url = format!("postgres://gateway:{password}@127.0.0.1:{port}/postgres?sslmode=disable");
    let pool =
        gateway_store::create_pool(&url, &gateway_store::PostgresOptions::default()).unwrap();
    let client = pool.get().await.unwrap();

    // Simulate legacy schema before 0005_app_model_policy_mode.sql.
    client
        .batch_execute(
            "CREATE TABLE app_tokens (
                app_name TEXT PRIMARY KEY,
                current_token_hash TEXT NOT NULL,
                previous_token_hash TEXT,
                previous_expires_at TIMESTAMPTZ,
                allowed_models TEXT[] NOT NULL DEFAULT '{}',
                daily_token_cap BIGINT,
                daily_usd_micros_cap BIGINT,
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            INSERT INTO app_tokens (app_name, current_token_hash, allowed_models)
                VALUES ('legacy-open', 'a', '{}'), ('legacy-scoped', 'b', ARRAY['gpt-5']);",
        )
        .await
        .unwrap();

    // First run of 0005 adds column and preserves legacy empty-list apps as denylist.
    let store = PostgresStore::from_url(&url).unwrap();
    client
        .batch_execute(gateway_store::MODEL_POLICY_MODE_SCHEMA_SQL)
        .await
        .unwrap();
    client
        .batch_execute(gateway_store::DEFAULT_PROJECT_SCHEMA_SQL)
        .await
        .unwrap();
    let open = store.get_app_auth("legacy-open").await.unwrap().unwrap();
    let scoped = store.get_app_auth("legacy-scoped").await.unwrap().unwrap();
    assert_eq!(
        open.model_policy_mode,
        gateway_core::ModelPolicyMode::Denylist
    );
    assert_eq!(
        scoped.model_policy_mode,
        gateway_core::ModelPolicyMode::Allowlist
    );

    // Create a brand-new default-deny app (allowlist with empty allowed_models).
    let now = Utc::now();
    let h1 = gateway_core::TokenHash::from_hex("1".repeat(64));
    let created = store
        .create_app(UpsertAppTokenRequest {
            app_name: "new-default-deny".to_string(),
            new_token_hash: h1.clone(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: Some(true),
            now,
        })
        .await
        .unwrap();
    assert_eq!(
        created.metadata.model_policy_mode,
        gateway_core::ModelPolicyMode::Allowlist
    );

    // Re-running 0005 must NOT flip the newly created empty allowlist app to denylist.
    client
        .batch_execute(gateway_store::MODEL_POLICY_MODE_SCHEMA_SQL)
        .await
        .unwrap();
    client
        .batch_execute(gateway_store::DEFAULT_PROJECT_SCHEMA_SQL)
        .await
        .unwrap();
    let after_rerun = store
        .get_app_auth("new-default-deny")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_rerun.model_policy_mode,
        gateway_core::ModelPolicyMode::Allowlist
    );

    // Round-trip denylist and partial-update guards (M2).
    let switched = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "new-default-deny".to_string(),
            new_token_hash: h1.clone(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Denylist),
            allowed_models: Some(vec!["grok-*".to_string()]),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        switched.metadata.model_policy_mode,
        gateway_core::ModelPolicyMode::Denylist
    );

    let err = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "new-default-deny".to_string(),
            new_token_hash: h1.clone(),
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: Some(gateway_core::ModelPolicyMode::Allowlist),
            allowed_models: None,
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now,
        })
        .await
        .expect_err("changing mode without allowed_models must fail");
    assert!(matches!(err, StoreError::InvalidInput(_)));

    let err = store
        .update_or_rotate_app(UpsertAppTokenRequest {
            app_name: "new-default-deny".to_string(),
            new_token_hash: h1,
            overlap_secs: 0,
            rotate: false,
            force: false,
            model_policy_mode: None,
            allowed_models: Some(vec!["gpt-5".to_string()]),
            daily_token_cap: None,
            daily_usd_micros_cap: None,
            default_project: None,
            require_explicit_project: None,
            enabled: None,
            now,
        })
        .await
        .expect_err("updating allowed_models on denylist without mode must fail");
    assert!(matches!(err, StoreError::InvalidInput(_)));

    // SQL CHECK constraint rejects invalid mode values.
    let check_err = client
        .execute(
            "UPDATE app_tokens SET model_policy_mode = 'invalid' WHERE app_name = 'new-default-deny'",
            &[],
        )
        .await
        .expect_err("CHECK constraint must reject invalid mode");
    assert_eq!(
        check_err.code(),
        Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
        "expected CHECK_VIOLATION, got {check_err:?}"
    );

    // Separate database: verify run_migrations_with(true) preserves legacy empty-list apps
    // in allowlist (deny-all) mode instead of backfilling them to denylist.
    client
        .execute("CREATE DATABASE legacy_deny_by_default", &[])
        .await
        .unwrap();
    let deny_url = format!(
        "postgres://gateway:{password}@127.0.0.1:{port}/legacy_deny_by_default?sslmode=disable"
    );
    let deny_store = PostgresStore::from_url(&deny_url).unwrap();
    let deny_client = deny_store.pool().get().await.unwrap();
    deny_client
        .batch_execute(
            "CREATE TABLE app_tokens (
                app_name TEXT PRIMARY KEY,
                current_token_hash TEXT NOT NULL,
                previous_token_hash TEXT,
                previous_expires_at TIMESTAMPTZ,
                allowed_models TEXT[] NOT NULL DEFAULT '{}',
                daily_token_cap BIGINT,
                daily_usd_micros_cap BIGINT,
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            INSERT INTO app_tokens (app_name, current_token_hash, allowed_models)
                VALUES ('legacy-deny-all', 'c', '{}'), ('legacy-scoped', 'd', ARRAY['gpt-5']);",
        )
        .await
        .unwrap();
    drop(deny_client);
    deny_store.run_migrations_with(true).await.unwrap();
    let preserved = deny_store
        .get_app_auth("legacy-deny-all")
        .await
        .unwrap()
        .unwrap();
    let scoped_preserved = deny_store
        .get_app_auth("legacy-scoped")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        preserved.model_policy_mode,
        gateway_core::ModelPolicyMode::Allowlist
    );
    assert_eq!(
        scoped_preserved.model_policy_mode,
        gateway_core::ModelPolicyMode::Allowlist
    );
}
