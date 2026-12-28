//! Real PostgreSQL integration tests for forever transcript storage (`0006_transcript_storage.sql`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use deadpool_postgres::{Config, Runtime};
use gateway_transcripts::{
    sha256_hex, ExternalTranscriptIngest, PostgresTranscriptStore, RawCapture, RawPayloadDirection,
    TranscriptDialect, TranscriptFilter, TranscriptModality, TranscriptRecorder,
    TranscriptRecorderConfig, TranscriptStore, TranscriptUsage,
};
use tokio_postgres::error::SqlState;
use tokio_postgres::NoTls;

struct TempPostgres {
    bin: PathBuf,
    dir: PathBuf,
    host: String,
    port: u16,
    password: String,
}

impl TempPostgres {
    fn start() -> Option<Self> {
        let bin = std::env::var_os("GATEWAY_TEST_PG_BIN")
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
            })?;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("transcripts-pg-{}-{nonce}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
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

        let mut last_err = String::new();
        for _ in 0..5 {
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
            if start.status.success() {
                return Some(Self {
                    bin,
                    dir,
                    host: "127.0.0.1".to_string(),
                    port,
                    password,
                });
            }
            let log = std::fs::read_to_string(dir.join("pg.log")).unwrap_or_default();
            last_err = format!(
                "stderr={} log={log}",
                String::from_utf8_lossy(&start.stderr)
            );
        }
        panic!("pg_ctl start failed after retries: {last_err}");
    }

    fn pool(&self) -> deadpool_postgres::Pool {
        let mut cfg = Config::new();
        cfg.host = Some(self.host.clone());
        cfg.port = Some(self.port);
        cfg.user = Some("gateway".to_string());
        cfg.password = Some(self.password.clone());
        cfg.dbname = Some("postgres".to_string());
        cfg.create_pool(Some(Runtime::Tokio1), NoTls)
            .expect("create deadpool")
    }
}

impl Drop for TempPostgres {
    fn drop(&mut self) {
        let _ = Command::new(self.bin.join("pg_ctl"))
            .args([
                "-D",
                self.dir.join("data").to_str().unwrap(),
                "-m",
                "immediate",
                "stop",
            ])
            .output();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn postgres_transcript_storage_dedup_idempotency_and_constraints() {
    let Some(pg) = TempPostgres::start() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "PostgreSQL is not installed, and CI must not skip its tests"
        );
        eprintln!("skipping postgres_transcript_storage test: postgres binaries not found");
        return;
    };

    let pool = pg.pool();
    let store = Arc::new(PostgresTranscriptStore::from_pool(pool.clone()));

    // Running migration twice must be completely idempotent.
    store.run_migrations().await.expect("first migration");
    store.run_migrations().await.expect("second migration");

    let recorder = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());

    // Build two multi-turn Anthropic requests sharing a large 24 KiB system prompt so FastCDC +
    // SHA-256 content-addressed storage deduplicates across turns.
    let shared_system = "You are a helpful coding assistant. ".repeat(700);
    let req_turn_1 = serde_json::json!({
        "model": "claude-sonnet-4-5",
        "system": shared_system,
        "messages": [
            {"role": "user", "content": "Explain content-defined chunking."}
        ]
    });
    let resp_turn_1 = serde_json::json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": "Content-defined chunking splits data at rolling-hash boundaries."}],
        "stop_reason": "end_turn"
    });
    let req_turn_1_bytes = serde_json::to_vec(&req_turn_1).unwrap();
    let resp_turn_1_bytes = serde_json::to_vec(&resp_turn_1).unwrap();

    let mut req_headers = BTreeMap::new();
    req_headers.insert(
        "authorization".to_string(),
        vec!["Bearer sk-secret-should-be-redacted".to_string()],
    );
    req_headers.insert("x-api-key".to_string(), vec!["sk-ant-secret".to_string()]);
    req_headers.insert(
        "content-type".to_string(),
        vec!["application/json".to_string()],
    );

    let now = Utc::now();
    let out1 = recorder
        .record_now(RawCapture {
            source_record_id: Some("turn-1".to_string()),
            usage_ledger_v2_id: None,
            recorded_at: now,
            completed_at: Some(now),
            app_id: "app-alpha".to_string(),
            project: Some("proj-1".to_string()),
            issue_id: Some("mo-jd4400".to_string()),
            agent_id: Some("agent-1".to_string()),
            session_id: Some("sess-1".to_string()),
            provider: "anthropic".to_string(),
            account_id: Some("acct-1".to_string()),
            model: "claude-sonnet-4-5".to_string(),
            requested_model: Some("claude-sonnet-4-5".to_string()),
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::AnthropicMessages,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/messages".to_string()),
            request_query: Some("key=secret-query-key&beta=true".to_string()),
            status_code: Some(200),
            latency_ms: Some(412),
            streaming: false,
            usage: TranscriptUsage {
                input_tokens: 1200,
                output_tokens: 45,
                cost_usd_micros: Some(5000),
                ..TranscriptUsage::default()
            },
            raw_request_headers: req_headers.clone(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(req_turn_1_bytes.clone()),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(resp_turn_1_bytes.clone()),
            raw_response_content_type: Some("application/json".to_string()),
        })
        .await
        .expect("record turn 1");
    assert!(out1.inserted);

    // Replaying the exact same (source_gateway, source_record_id) must be idempotent.
    let dup = recorder
        .record_now(RawCapture {
            source_record_id: Some("turn-1".to_string()),
            usage_ledger_v2_id: None,
            recorded_at: now,
            completed_at: Some(now),
            app_id: "app-alpha".to_string(),
            project: Some("proj-1".to_string()),
            issue_id: Some("mo-jd4400".to_string()),
            agent_id: Some("agent-1".to_string()),
            session_id: Some("sess-1".to_string()),
            provider: "anthropic".to_string(),
            account_id: Some("acct-1".to_string()),
            model: "claude-sonnet-4-5".to_string(),
            requested_model: Some("claude-sonnet-4-5".to_string()),
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::AnthropicMessages,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/messages".to_string()),
            request_query: None,
            status_code: Some(200),
            latency_ms: Some(412),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(req_turn_1_bytes.clone()),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(resp_turn_1_bytes.clone()),
            raw_response_content_type: Some("application/json".to_string()),
        })
        .await
        .expect("idempotent replay");
    assert!(!dup.inserted);
    assert_eq!(dup.id, out1.id);

    // Insert turn 2 with the same shared system prompt + follow-up turn.
    let req_turn_2 = serde_json::json!({
        "model": "claude-sonnet-4-5",
        "system": shared_system,
        "messages": [
            {"role": "user", "content": "Explain content-defined chunking."},
            {"role": "assistant", "content": "Content-defined chunking splits data at rolling-hash boundaries."},
            {"role": "user", "content": "Now give an example."}
        ]
    });
    let out2 = recorder
        .record_now(RawCapture {
            source_record_id: Some("turn-2".to_string()),
            usage_ledger_v2_id: None,
            recorded_at: now + chrono::Duration::seconds(1),
            completed_at: Some(now + chrono::Duration::seconds(2)),
            app_id: "app-alpha".to_string(),
            project: Some("proj-1".to_string()),
            issue_id: Some("mo-jd4400".to_string()),
            agent_id: Some("agent-1".to_string()),
            session_id: Some("sess-1".to_string()),
            provider: "anthropic".to_string(),
            account_id: Some("acct-1".to_string()),
            model: "claude-sonnet-4-5".to_string(),
            requested_model: Some("claude-sonnet-4-5".to_string()),
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::AnthropicMessages,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/messages".to_string()),
            request_query: None,
            status_code: Some(200),
            latency_ms: Some(300),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(serde_json::to_vec(&req_turn_2).unwrap()),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(resp_turn_1_bytes.clone()),
            raw_response_content_type: Some("application/json".to_string()),
        })
        .await
        .expect("record turn 2");
    assert!(out2.inserted);

    // Dual-track ingest from legacy ergon-gateway.
    let legacy_req = br#"{"model":"gpt-5","messages":[{"role":"user","content":"legacy hi"}]}"#;
    let legacy_resp = br#"{"choices":[{"message":{"role":"assistant","content":"legacy hello"},"finish_reason":"stop"}]}"#;
    let legacy_out = recorder
        .ingest_external(ExternalTranscriptIngest {
            source_gateway: "ergon-gateway-legacy".to_string(),
            source_record_id: "legacy-rec-42".to_string(),
            usage_ledger_v2_id: Some(9001),
            recorded_at: now + chrono::Duration::seconds(3),
            completed_at: Some(now + chrono::Duration::seconds(4)),
            app_id: "app-legacy".to_string(),
            project: Some("proj-cutover".to_string()),
            issue_id: None,
            agent_id: None,
            session_id: Some("sess-legacy".to_string()),
            provider: "openai".to_string(),
            account_id: None,
            model: "gpt-5".to_string(),
            requested_model: Some("gpt-5".to_string()),
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            api_dialect: "openai_chat".to_string(),
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/chat/completions".to_string()),
            status_code: Some(200),
            latency_ms: Some(120),
            streaming: false,
            finish_reason: Some("stop".to_string()),
            usage: TranscriptUsage::default(),
            normalised: None,
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_base64: Some(STANDARD.encode(legacy_req)),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_base64: Some(STANDARD.encode(legacy_resp)),
            raw_response_content_type: Some("application/json".to_string()),
        })
        .await
        .expect("ingest legacy record");
    assert!(legacy_out.inserted);

    // Verify exact byte-for-byte raw payload reconstruction and redaction.
    let rec1 = store.get(&out1.id).await.unwrap().expect("record 1");
    assert_eq!(
        rec1.raw_request_headers
            .get("authorization")
            .and_then(|v| v.first())
            .map(String::as_str),
        Some("[REDACTED]")
    );
    assert_eq!(
        rec1.raw_request_headers
            .get("x-api-key")
            .and_then(|v| v.first())
            .map(String::as_str),
        Some("[REDACTED]")
    );
    assert!(
        !rec1
            .request_path
            .as_deref()
            .unwrap_or("")
            .contains("secret-query-key"),
        "query secret must be redacted: {:?}",
        rec1.request_path
    );
    assert_eq!(rec1.normalised.messages.len(), 1);
    assert_eq!(rec1.normalised.output.parts.len(), 1);

    let (reconstructed_req, ct) = store
        .get_raw_payload(&out1.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .expect("raw request");
    assert_eq!(reconstructed_req, req_turn_1_bytes);
    assert_eq!(ct.as_deref(), Some("application/json"));
    assert_eq!(
        sha256_hex(&reconstructed_req),
        rec1.raw_request.as_ref().unwrap().sha256
    );

    // Verify stats show both source gateways and positive compression/dedup savings.
    let stats = store.stats().await.unwrap();
    assert_eq!(stats.total_records, 3);
    assert!(stats.logical_raw_bytes > stats.stored_compressed_bytes);
    assert_eq!(stats.by_source_gateway.len(), 2);

    // Filter by source_gateway isolates legacy vs new gateway cleanly.
    let legacy_page = store
        .list(&TranscriptFilter {
            source_gateway: Some("ergon-gateway-legacy".to_string()),
            ..TranscriptFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(legacy_page.items.len(), 1);
    assert_eq!(legacy_page.items[0].source_record_id, "legacy-rec-42");

    // Verify DB CHECK constraint rejects invalid storage_tier.
    let client = pool.get().await.unwrap();
    let err = client
        .execute(
            "INSERT INTO transcript_blobs \
             (sha256, codec, raw_bytes, compressed_bytes, payload, storage_tier) \
             VALUES ('deadbeef', 'none', 4, 4, E'\\\\x01020304', 'invalid_tier')",
            &[],
        )
        .await
        .expect_err("invalid storage_tier must fail CHECK constraint");
    assert_eq!(err.code(), Some(&SqlState::CHECK_VIOLATION));

    // H1: NUL bytes inside prompt/tool result must NOT abort Postgres JSONB insert, and raw bytes
    // must remain byte-for-byte exact (including the NUL).
    let nul_req = b"{\"model\":\"claude-sonnet-4-5\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\\u0000world\"}]}".to_vec();
    let nul_resp = b"{\"id\":\"msg_nul\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"ok\\u0000done\"}],\"stop_reason\":\"end_turn\"}".to_vec();
    let nul_out = recorder
        .record_now(RawCapture {
            source_record_id: Some("turn-nul-h1".to_string()),
            usage_ledger_v2_id: Some(9001),
            recorded_at: now + chrono::Duration::seconds(5),
            completed_at: Some(now + chrono::Duration::seconds(5)),
            app_id: "app-alpha".to_string(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "anthropic".to_string(),
            account_id: None,
            model: "claude-sonnet-4-5".to_string(),
            requested_model: None,
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::AnthropicMessages,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/messages".to_string()),
            request_query: None,
            status_code: Some(200),
            latency_ms: Some(10),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(nul_req.clone()),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(nul_resp.clone()),
            raw_response_content_type: Some("application/json".to_string()),
        })
        .await
        .expect("H1: NUL characters in prompt/response must succeed in Postgres");
    assert!(nul_out.inserted);
    let (nul_raw_back, _) = store
        .get_raw_payload(&nul_out.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(nul_raw_back, nul_req);

    // M4: Conflicting (source_gateway, source_record_id) with different payload returns Conflict.
    let conflict_err = recorder
        .record_now(RawCapture {
            source_record_id: Some("turn-1".to_string()),
            usage_ledger_v2_id: None,
            recorded_at: now,
            completed_at: Some(now),
            app_id: "app-alpha".to_string(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "anthropic".to_string(),
            account_id: None,
            model: "claude-sonnet-4-5".to_string(),
            requested_model: None,
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::AnthropicMessages,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/messages".to_string()),
            request_query: None,
            status_code: Some(200),
            latency_ms: Some(1),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(b"{\"different\":true}".to_vec()),
            raw_request_content_type: Some("application/json".to_string()),
            raw_response_body: Some(b"{\"different\":true}".to_vec()),
            raw_response_content_type: Some("application/json".to_string()),
        })
        .await
        .expect_err("M4: conflicting content for existing source_record_id must fail");
    assert!(
        matches!(
            conflict_err,
            gateway_transcripts::TranscriptError::Conflict(_)
        ),
        "expected Conflict, got {conflict_err:?}"
    );

    // L2: Identical raw bytes stored under two records with different content-types keep each
    // record's own content-type.
    let shared_bytes = b"identical-payload-bytes-for-l2".to_vec();
    let l2_a = recorder
        .record_now(RawCapture {
            source_record_id: Some("turn-l2-a".to_string()),
            usage_ledger_v2_id: None,
            recorded_at: now + chrono::Duration::seconds(6),
            completed_at: Some(now + chrono::Duration::seconds(6)),
            app_id: "app-alpha".to_string(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "openai".to_string(),
            account_id: None,
            model: "gpt-5".to_string(),
            requested_model: None,
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::Unknown,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/test".to_string()),
            request_query: None,
            status_code: Some(200),
            latency_ms: Some(1),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(shared_bytes.clone()),
            raw_request_content_type: Some("text/plain".to_string()),
            raw_response_body: None,
            raw_response_content_type: None,
        })
        .await
        .unwrap();
    let l2_b = recorder
        .record_now(RawCapture {
            source_record_id: Some("turn-l2-b".to_string()),
            usage_ledger_v2_id: None,
            recorded_at: now + chrono::Duration::seconds(7),
            completed_at: Some(now + chrono::Duration::seconds(7)),
            app_id: "app-alpha".to_string(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "openai".to_string(),
            account_id: None,
            model: "gpt-5".to_string(),
            requested_model: None,
            modality: TranscriptModality::Text,
            track: "direct_http".to_string(),
            dialect: TranscriptDialect::Unknown,
            http_method: Some("POST".to_string()),
            request_path: Some("/v1/test".to_string()),
            request_query: None,
            status_code: Some(200),
            latency_ms: Some(1),
            streaming: false,
            usage: TranscriptUsage::default(),
            raw_request_headers: BTreeMap::new(),
            raw_response_headers: BTreeMap::new(),
            raw_request_body: Some(shared_bytes.clone()),
            raw_request_content_type: Some("application/x-custom".to_string()),
            raw_response_body: None,
            raw_response_content_type: None,
        })
        .await
        .unwrap();
    let (_, ct_a) = store
        .get_raw_payload(&l2_a.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .unwrap();
    let (_, ct_b) = store
        .get_raw_payload(&l2_b.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ct_a.as_deref(), Some("text/plain"));
    assert_eq!(ct_b.as_deref(), Some("application/x-custom"));

    // H2: Concurrent inserts of overlapping chunks in opposite order must not deadlock.
    let block_a: Vec<u8> = (0..40_000).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let block_b: Vec<u8> = (0..40_000).map(|i| ((i * 53 + 13) % 241) as u8).collect();
    let mut ab = Vec::with_capacity(block_a.len() + block_b.len());
    ab.extend_from_slice(&block_a);
    ab.extend_from_slice(&block_b);
    let mut ba = Vec::with_capacity(block_a.len() + block_b.len());
    ba.extend_from_slice(&block_b);
    ba.extend_from_slice(&block_a);

    let mut handles = Vec::new();
    for i in 0..8usize {
        let rec = recorder.clone();
        let req_bytes = if i % 2 == 0 { ab.clone() } else { ba.clone() };
        let resp_bytes = if i % 2 == 0 { ba.clone() } else { ab.clone() };
        handles.push(tokio::spawn(async move {
            rec.record_now(RawCapture {
                source_record_id: Some(format!("concurrent-h2-{i}")),
                usage_ledger_v2_id: None,
                recorded_at: now + chrono::Duration::seconds(10 + i as i64),
                completed_at: Some(now + chrono::Duration::seconds(10 + i as i64)),
                app_id: "app-concurrent".to_string(),
                project: None,
                issue_id: None,
                agent_id: None,
                session_id: None,
                provider: "openai".to_string(),
                account_id: None,
                model: "gpt-5".to_string(),
                requested_model: None,
                modality: TranscriptModality::Text,
                track: "direct_http".to_string(),
                dialect: TranscriptDialect::Unknown,
                http_method: Some("POST".to_string()),
                request_path: Some("/v1/concurrent".to_string()),
                request_query: None,
                status_code: Some(200),
                latency_ms: Some(1),
                streaming: false,
                usage: TranscriptUsage::default(),
                raw_request_headers: BTreeMap::new(),
                raw_response_headers: BTreeMap::new(),
                raw_request_body: Some(req_bytes),
                raw_request_content_type: Some("application/octet-stream".to_string()),
                raw_response_body: Some(resp_bytes),
                raw_response_content_type: Some("application/octet-stream".to_string()),
            })
            .await
        }));
    }
    for h in handles {
        let res = h
            .await
            .unwrap()
            .expect("H2: concurrent insert must not deadlock");
        assert!(res.inserted);
    }

    // H6: Keyset cursor pagination returns every record once in strict descending order.
    let mut seen_ids = std::collections::HashSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let (cursor_before_at, cursor_before_id) = match cursor.as_deref() {
            Some(c) => {
                let (at, id) = gateway_transcripts::decode_cursor(c).unwrap();
                (Some(at), Some(id))
            }
            None => (None, None),
        };
        let page = store
            .list(&TranscriptFilter {
                limit: 3,
                cursor_before_at,
                cursor_before_id,
                ..TranscriptFilter::default()
            })
            .await
            .unwrap();
        for item in &page.items {
            assert!(
                seen_ids.insert(item.id.clone()),
                "cursor pagination must not repeat ID {}",
                item.id
            );
        }
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    assert_eq!(seen_ids.len(), 14);

    recorder.drain(Duration::from_secs(2)).await;
}
