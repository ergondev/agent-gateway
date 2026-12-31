use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arrow_array::{BooleanArray, Int32Array, Int64Array, StringArray};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::any;
use axum::Router;
use chrono::{DateTime, Utc};
use gateway_transcripts::{
    transcript_parquet_schema, usage_parquet_schema, InMemoryTranscriptStore, ParquetBufferConfig,
    RawCapture, RawPayloadDirection, S3Client, S3Config, S3TranscriptStore, TranscriptDialect,
    TranscriptModality, TranscriptRecorder, TranscriptRecorderConfig, TranscriptStore,
    TranscriptStoreMode, TranscriptUsage, UsageParquetRecord,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use tokio::net::TcpListener;

#[derive(Default)]
struct MockS3State {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    auth_headers: Mutex<Vec<String>>,
    put_count: AtomicU64,
    head_count: AtomicU64,
    get_count: AtomicU64,
    fail_puts: std::sync::atomic::AtomicBool,
    head_forbidden: std::sync::atomic::AtomicBool,
    get_forbidden_no_such_key: std::sync::atomic::AtomicBool,
    get_forbidden_access_denied: std::sync::atomic::AtomicBool,
    redirect_to: Mutex<Option<String>>,
    delay_put_ms: AtomicU64,
    fail_records_once: std::sync::atomic::AtomicBool,
    commit_then_fail_records_once: std::sync::atomic::AtomicBool,
    delay_parquet_ms: AtomicU64,
}

async fn mock_s3_handler(
    State(state): State<Arc<MockS3State>>,
    req: axum::http::Request<axum::body::Body>,
) -> (StatusCode, HeaderMap, Bytes) {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let key = path
        .trim_start_matches('/')
        .replace("%3D", "=")
        .replace("%3d", "=");
    if let Some(auth) = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
    {
        state.auth_headers.lock().unwrap().push(auth.to_string());
    }

    match method.as_str() {
        "PUT" => {
            if let Some(target) = state.redirect_to.lock().unwrap().clone() {
                let mut headers = HeaderMap::new();
                headers.insert("location", target.parse().unwrap());
                return (StatusCode::TEMPORARY_REDIRECT, headers, Bytes::new());
            }
            let delay = state.delay_put_ms.load(Ordering::Relaxed);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if key.contains("/records/") && state.fail_records_once.swap(false, Ordering::SeqCst) {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    HeaderMap::new(),
                    Bytes::new(),
                );
            }
            let pd = state.delay_parquet_ms.load(Ordering::Relaxed);
            if pd > 0 && key.ends_with(".parquet") {
                tokio::time::sleep(Duration::from_millis(pd)).await;
            }
            if state.fail_puts.load(Ordering::Relaxed) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    HeaderMap::new(),
                    Bytes::new(),
                );
            }
            let if_none_match_star = req
                .headers()
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "*");
            let body = axum::body::to_bytes(req.into_body(), 64 * 1024 * 1024)
                .await
                .unwrap();
            let mut objects = state.objects.lock().unwrap();
            if if_none_match_star && objects.contains_key(&key) {
                return (
                    StatusCode::PRECONDITION_FAILED,
                    HeaderMap::new(),
                    Bytes::new(),
                );
            }
            let ambiguous = key.contains("/records/")
                && state
                    .commit_then_fail_records_once
                    .swap(false, Ordering::SeqCst);
            objects.insert(key, body.to_vec());
            drop(objects);
            if ambiguous {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    HeaderMap::new(),
                    Bytes::new(),
                );
            }
            state.put_count.fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, HeaderMap::new(), Bytes::new())
        }
        "HEAD" => {
            state.head_count.fetch_add(1, Ordering::Relaxed);
            if state.head_forbidden.load(Ordering::Relaxed) {
                return (StatusCode::FORBIDDEN, HeaderMap::new(), Bytes::new());
            }
            let exists = state.objects.lock().unwrap().contains_key(&key);
            let status = if exists {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            (status, HeaderMap::new(), Bytes::new())
        }
        "GET" => {
            state.get_count.fetch_add(1, Ordering::Relaxed);
            if state.get_forbidden_no_such_key.load(Ordering::Relaxed) {
                return (
                    StatusCode::FORBIDDEN,
                    HeaderMap::new(),
                    Bytes::from_static(b"<Error><Code>NoSuchKey</Code></Error>"),
                );
            }
            if state.get_forbidden_access_denied.load(Ordering::Relaxed) {
                return (
                    StatusCode::FORBIDDEN,
                    HeaderMap::new(),
                    Bytes::from_static(b"<Error><Code>AccessDenied</Code></Error>"),
                );
            }
            let maybe = state.objects.lock().unwrap().get(&key).cloned();
            match maybe {
                Some(bytes) => (StatusCode::OK, HeaderMap::new(), Bytes::from(bytes)),
                None => (StatusCode::NOT_FOUND, HeaderMap::new(), Bytes::new()),
            }
        }
        "DELETE" => {
            state.objects.lock().unwrap().remove(&key);
            (StatusCode::NO_CONTENT, HeaderMap::new(), Bytes::new())
        }
        _ => (
            StatusCode::METHOD_NOT_ALLOWED,
            HeaderMap::new(),
            Bytes::new(),
        ),
    }
}

async fn spawn_mock_s3() -> (String, Arc<MockS3State>) {
    let state = Arc::new(MockS3State::default());
    let app = Router::new()
        .route("/{*path}", any(mock_s3_handler))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

fn test_s3_config(endpoint: String) -> S3Config {
    S3Config {
        endpoint,
        region: "us-east-1".to_string(),
        bucket: "gw-test-bucket".to_string(),
        prefix: "agent-gateway".to_string(),
        force_path_style: true,
        access_key_id: "TESTACCESSKEY".to_string(),
        secret_access_key: "TESTSECRETKEY".to_string(),
        session_token: None,
        head_check_enabled: true,
        request_timeout: Duration::from_secs(10),
    }
}

fn make_capture(
    app_id: &str,
    session_id: &str,
    req_body: Vec<u8>,
    resp_body: Vec<u8>,
) -> RawCapture {
    let recorded_at = DateTime::parse_from_rfc3339("2026-12-31T08:15:30Z")
        .unwrap()
        .with_timezone(&Utc);
    RawCapture {
        source_record_id: Some(format!("rec-{}-{}", app_id, session_id)),
        usage_ledger_v2_id: Some(42),
        recorded_at,
        completed_at: Some(recorded_at),
        app_id: app_id.to_string(),
        project: Some("core-platform".to_string()),
        issue_id: Some("mo-yrood0".to_string()),
        agent_id: Some("worker-1".to_string()),
        session_id: Some(session_id.to_string()),
        provider: "anthropic".to_string(),
        account_id: Some("acct-primary".to_string()),
        model: "claude-sonnet-4".to_string(),
        requested_model: Some("claude-sonnet-4".to_string()),
        modality: TranscriptModality::Text,
        track: "direct_http".to_string(),
        dialect: TranscriptDialect::AnthropicMessages,
        http_method: Some("POST".to_string()),
        request_path: Some("/v1/messages".to_string()),
        request_query: None,
        status_code: Some(200),
        latency_ms: Some(1234),
        streaming: false,
        usage: TranscriptUsage {
            input_tokens: 150,
            output_tokens: 75,
            cache_read_tokens: 50,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            tts_characters: 0,
            audio_input_ms: 0,
            audio_output_ms: 0,
            cost_usd_micros: Some(2500),
        },
        raw_request_headers: Default::default(),
        raw_response_headers: Default::default(),
        raw_request_body: Some(req_body),
        raw_request_content_type: Some("application/json".to_string()),
        raw_response_body: Some(resp_body),
        raw_response_content_type: Some("application/json".to_string()),
    }
}

#[tokio::test]
async fn s3_store_deduplicates_chunks_reconstructs_payloads_and_writes_valid_parquet() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let client = S3Client::new(test_s3_config(endpoint)).unwrap();
    let store = Arc::new(S3TranscriptStore::new(
        client,
        ParquetBufferConfig {
            max_buffer_rows: 100,
            max_buffer_bytes: 16 * 1024 * 1024,
            flush_interval: Duration::from_secs(60),
            chunk_cache_capacity: 1024,
            recent_records_capacity: 100,
            spool_dir: None,
            ..ParquetBufferConfig::default()
        },
    ));
    let recorder = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());

    let shared_system: String = (0..350)
        .map(|i| {
            format!("System rule {i}: preserve exact audit payloads and deterministic chunking. ")
        })
        .collect();
    let req1 = format!(
        r#"{{"model":"claude-sonnet-4","system":"{shared_system}","messages":[{{"role":"user","content":"turn one"}}]}}"#
    )
    .into_bytes();
    let req2 = format!(
        r#"{{"model":"claude-sonnet-4","system":"{shared_system}","messages":[{{"role":"user","content":"turn one"}},{{"role":"assistant","content":"ok"}},{{"role":"user","content":"turn two"}}]}}"#
    )
    .into_bytes();
    let resp1 = br#"{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":150,"output_tokens":75}}"#.to_vec();
    let resp2 = br#"{"id":"msg_2","type":"message","role":"assistant","content":[{"type":"text","text":"done"}],"stop_reason":"end_turn","usage":{"input_tokens":200,"output_tokens":80}}"#.to_vec();

    // Use an app_id with traversal characters to verify Hive partition sanitization.
    let out1 = recorder
        .record_now(make_capture(
            "../evil/app=name",
            "sess-1",
            req1.clone(),
            resp1.clone(),
        ))
        .await
        .unwrap();
    let out2 = recorder
        .record_now(make_capture(
            "../evil/app=name",
            "sess-2",
            req2.clone(),
            resp2.clone(),
        ))
        .await
        .unwrap();

    // Record a usage ledger row as well.
    let recorded_at = DateTime::parse_from_rfc3339("2026-12-31T08:15:30Z")
        .unwrap()
        .with_timezone(&Utc);
    store
        .record_usage(UsageParquetRecord {
            recorded_at,
            admitted_at: Some(recorded_at),
            ledger_id: 42,
            app_id: "../evil/app=name".to_string(),
            project: Some("core-platform".to_string()),
            issue_id: Some("mo-yrood0".to_string()),
            agent_id: Some("worker-1".to_string()),
            session_id: Some("sess-1".to_string()),
            provider: "anthropic".to_string(),
            account_id: Some("acct-primary".to_string()),
            model: "claude-sonnet-4".to_string(),
            modality: "text".to_string(),
            track: "direct_http".to_string(),
            status_code: Some(200),
            input_tokens: 150,
            output_tokens: 75,
            cache_read_tokens: 50,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            tts_characters: 0,
            audio_input_ms: 0,
            audio_output_ms: 0,
            cost_usd_micros: Some(2500),
            charged_tokens: 225,
            unpriced: false,
            estimated: false,
        })
        .await
        .unwrap();

    // Verify SigV4 authorization headers were sent on every request.
    let auths = mock.auth_headers.lock().unwrap().clone();
    assert!(!auths.is_empty());
    for auth in &auths {
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/"),
            "unexpected auth header: {auth}"
        );
    }

    // Verify chunk deduplication happened across turn 1 and turn 2.
    let sm = store.s3_metrics();
    assert!(sm.chunks_uploaded_total > 0);
    assert!(
        sm.chunks_deduped_total > 0,
        "expected repeated system prompt chunks to deduplicate: {sm:?}"
    );

    // Reconstruct raw payloads bit-for-bit directly from S3 chunks.
    let (got_req1, ct1) = store
        .get_raw_payload(&out1.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_req1, req1);
    assert_eq!(ct1.as_deref(), Some("application/json"));

    let (got_req2, _) = store
        .get_raw_payload(&out2.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_req2, req2);

    let (got_resp1, _) = store
        .get_raw_payload(&out1.id, RawPayloadDirection::Response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_resp1, resp1);

    // Flush via graceful shutdown drain().
    let unfinished = recorder.drain(Duration::from_secs(5)).await;
    assert_eq!(unfinished, 0);

    let sm_after = store.s3_metrics();
    assert_eq!(sm_after.parquet_flushes_total, 2); // 1 transcript part + 1 usage part
    assert_eq!(sm_after.parquet_flush_errors_total, 0);

    let objects = mock.objects.lock().unwrap().clone();
    let transcript_key = objects
        .keys()
        .find(|k| {
            k.contains("/transcripts/dt=2026-12-31/app=evil_app_name-")
                && k.contains("/part-")
                && k.ends_with(".parquet")
        })
        .expect("missing Hive-partitioned transcript parquet object");
    let usage_key = objects
        .keys()
        .find(|k| {
            k.contains("/usage/dt=2026-12-31/app=evil_app_name-")
                && k.contains("/part-")
                && k.ends_with(".parquet")
        })
        .expect("missing Hive-partitioned usage parquet object");

    // Ensure no traversal segments leaked into any S3 key.
    for key in objects.keys() {
        assert!(!key.contains(".."), "path traversal found in S3 key: {key}");
    }

    // Verify chunk objects follow <prefix>/chunks/<sha256[0..2]>/<sha256>.gz
    let chunk_keys: Vec<&String> = objects
        .keys()
        .filter(|k| k.starts_with("gw-test-bucket/agent-gateway/chunks/"))
        .collect();
    assert!(!chunk_keys.is_empty());
    for ck in chunk_keys {
        assert!(ck.ends_with(".gz"), "expected .gz chunk key: {ck}");
    }

    // Read back transcript Parquet and verify exact schema and values.
    let transcript_bytes = Bytes::from(objects.get(transcript_key).unwrap().clone());
    let mut reader = ParquetRecordBatchReaderBuilder::try_new(transcript_bytes)
        .unwrap()
        .build()
        .unwrap();
    let batch = reader.next().unwrap().unwrap();
    assert_eq!(batch.schema(), transcript_parquet_schema());
    assert_eq!(batch.num_rows(), 2);

    let providers = batch
        .column_by_name("provider")
        .unwrap()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(providers.value(0), "anthropic");
    let statuses = batch
        .column_by_name("status_code")
        .unwrap()
        .as_any()
        .downcast_ref::<Int32Array>()
        .unwrap();
    assert_eq!(statuses.value(0), 200);
    let streaming_col = batch
        .column_by_name("streaming")
        .unwrap()
        .as_any()
        .downcast_ref::<BooleanArray>()
        .unwrap();
    assert!(!streaming_col.value(0));

    // Read back usage Parquet and verify exact schema and values.
    let usage_bytes = Bytes::from(objects.get(usage_key).unwrap().clone());
    let mut usage_reader = ParquetRecordBatchReaderBuilder::try_new(usage_bytes)
        .unwrap()
        .build()
        .unwrap();
    let ubatch = usage_reader.next().unwrap().unwrap();
    assert_eq!(ubatch.schema(), usage_parquet_schema());
    assert_eq!(ubatch.num_rows(), 1);
    let charged = ubatch
        .column_by_name("charged_tokens")
        .unwrap()
        .as_any()
        .downcast_ref::<Int64Array>()
        .unwrap();
    assert_eq!(charged.value(0), 225);
    let cost = ubatch
        .column_by_name("cost_usd_micros")
        .unwrap()
        .as_any()
        .downcast_ref::<Int64Array>()
        .unwrap();
    assert_eq!(cost.value(0), 2500);
}

#[tokio::test]
async fn s3_store_spills_parquet_to_local_dir_when_s3_fails() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let spool = tempfile::tempdir().unwrap();
    let client = S3Client::new(test_s3_config(endpoint)).unwrap();
    let store = Arc::new(S3TranscriptStore::new(
        client,
        ParquetBufferConfig {
            max_buffer_rows: 100,
            max_buffer_bytes: 16 * 1024 * 1024,
            flush_interval: Duration::from_secs(60),
            chunk_cache_capacity: 1024,
            recent_records_capacity: 100,
            spool_dir: Some(spool.path().to_path_buf()),
            ..ParquetBufferConfig::default()
        },
    ));

    let recorded_at = DateTime::parse_from_rfc3339("2026-12-31T08:15:30Z")
        .unwrap()
        .with_timezone(&Utc);
    mock.fail_puts.store(true, Ordering::Relaxed);
    store
        .record_usage(UsageParquetRecord {
            recorded_at,
            admitted_at: None,
            ledger_id: 99,
            app_id: "demo-app".to_string(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: None,
            provider: "openai".to_string(),
            account_id: None,
            model: "gpt-4o".to_string(),
            modality: "text".to_string(),
            track: "direct_http".to_string(),
            status_code: Some(200),
            input_tokens: 10,
            output_tokens: 5,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            tts_characters: 0,
            audio_input_ms: 0,
            audio_output_ms: 0,
            cost_usd_micros: Some(100),
            charged_tokens: 15,
            unpriced: false,
            estimated: false,
        })
        .await
        .unwrap();

    let err = store.flush_usage().await;
    assert!(err.is_err());
    assert_eq!(store.s3_metrics().parquet_flush_errors_total, 1);

    let spill_dir = spool
        .path()
        .join("parquet")
        .join("usage")
        .join("dt=2026-12-31")
        .join("app=demo-app");
    let entries: Vec<_> = std::fs::read_dir(&spill_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1);
    assert!(entries[0]
        .file_name()
        .to_string_lossy()
        .ends_with(".parquet"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = entries[0].metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "expected 0600 spill file permissions");
        let dir_mode = std::fs::metadata(&spill_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "expected 0700 spill dir permissions");
    }
}

fn sample_usage_record(ledger_id: i64) -> UsageParquetRecord {
    let recorded_at = DateTime::parse_from_rfc3339("2026-12-31T08:15:30Z")
        .unwrap()
        .with_timezone(&Utc);
    UsageParquetRecord {
        recorded_at,
        admitted_at: None,
        ledger_id,
        app_id: "retry-app".to_string(),
        project: None,
        issue_id: None,
        agent_id: None,
        session_id: None,
        provider: "openai".to_string(),
        account_id: None,
        model: "gpt-4o".to_string(),
        modality: "text".to_string(),
        track: "direct_http".to_string(),
        status_code: Some(200),
        input_tokens: 10,
        output_tokens: 5,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        reasoning_tokens: 0,
        tts_characters: 0,
        audio_input_ms: 0,
        audio_output_ms: 0,
        cost_usd_micros: Some(100),
        charged_tokens: 15,
        unpriced: false,
        estimated: false,
    }
}

#[tokio::test]
async fn s3_500_without_spool_retains_rows_and_succeeds_on_retry_flush() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let client = S3Client::new(test_s3_config(endpoint)).unwrap();
    let store = S3TranscriptStore::new(
        client,
        ParquetBufferConfig {
            spool_dir: None,
            ..ParquetBufferConfig::default()
        },
    );

    mock.fail_puts.store(true, Ordering::Relaxed);
    store.record_usage(sample_usage_record(101)).await.unwrap();
    assert!(store.flush_usage().await.is_err());
    assert_eq!(store.s3_metrics().parquet_flush_errors_total, 1);
    assert_eq!(store.s3_metrics().parquet_dropped_rows_total, 0);

    // Next flush after S3 recovers must write the retained row.
    mock.fail_puts.store(false, Ordering::Relaxed);
    store.flush_usage().await.unwrap();
    assert_eq!(store.s3_metrics().parquet_flushes_total, 1);
    assert!(mock
        .objects
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.contains("/usage/dt=2026-12-31/app=retry-app/part-")));
}

#[tokio::test]
async fn cancelled_caller_does_not_lose_in_flight_parquet_flush() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let client = S3Client::new(test_s3_config(endpoint)).unwrap();
    let store = Arc::new(S3TranscriptStore::new(
        client,
        ParquetBufferConfig::default(),
    ));

    mock.delay_put_ms.store(150, Ordering::Relaxed);
    store.record_usage(sample_usage_record(202)).await.unwrap();

    // Cancel caller well before S3 PUT finishes.
    let res = tokio::time::timeout(Duration::from_millis(30), store.flush_usage()).await;
    assert!(res.is_err(), "expected caller timeout");

    // Wait for detached flush task to complete.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(store.s3_metrics().parquet_flushes_total, 1);
    assert!(mock
        .objects
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.contains("/usage/dt=2026-12-31/app=retry-app/part-")));
}

#[tokio::test]
async fn s3_client_rejects_307_redirect_without_following() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let (target_endpoint, target_mock) = spawn_mock_s3().await;
    *mock.redirect_to.lock().unwrap() = Some(format!("{target_endpoint}/stolen-key"));

    let client = S3Client::new(test_s3_config(endpoint)).unwrap();
    let err = client
        .put_object(
            "agent-gateway/chunks/ab/ab.gz",
            b"secret-body".to_vec(),
            "application/octet-stream",
            &[],
        )
        .await;
    assert!(err.is_err(), "expected 307 redirect to fail");
    assert_eq!(target_mock.put_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn s3_client_treats_head_403_as_unknown_and_proceeds_to_put() {
    let (endpoint, mock) = spawn_mock_s3().await;
    mock.head_forbidden.store(true, Ordering::Relaxed);

    let client = S3Client::new(test_s3_config(endpoint)).unwrap();
    let store = Arc::new(S3TranscriptStore::new(
        client,
        ParquetBufferConfig::default(),
    ));
    let recorder = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());

    let out = recorder
        .record_now(make_capture(
            "least-priv",
            "sess-403",
            br#"{"hello":"world"}"#.to_vec(),
            br#"{"reply":"ok"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert!(out.inserted);
    assert!(mock.head_count.load(Ordering::Relaxed) >= 1);
    assert!(mock.put_count.load(Ordering::Relaxed) >= 1);
}

#[tokio::test]
async fn s3_store_detects_conflict_and_reads_survive_restart() {
    let (endpoint, _mock) = spawn_mock_s3().await;
    let client = S3Client::new(test_s3_config(endpoint.clone())).unwrap();
    let store = Arc::new(S3TranscriptStore::new(
        client,
        ParquetBufferConfig::default(),
    ));
    let recorder = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());

    let req =
        br#"{"model":"claude-sonnet-4","messages":[{"role":"user","content":"ping"}]}"#.to_vec();
    let resp = br#"{"id":"msg_1","content":[{"type":"text","text":"pong"}]}"#.to_vec();
    let out = recorder
        .record_now(make_capture(
            "restart-app",
            "sess-r1",
            req.clone(),
            resp.clone(),
        ))
        .await
        .unwrap();
    assert!(out.inserted);
    store.flush().await.unwrap();

    // Same (source_gateway, source_record_id) with identical content -> idempotent hit.
    let dup = recorder
        .record_now(make_capture(
            "restart-app",
            "sess-r1",
            req.clone(),
            resp.clone(),
        ))
        .await
        .unwrap();
    assert!(!dup.inserted);
    assert_eq!(dup.id, out.id);

    // Same (source_gateway, source_record_id) with different content -> Conflict.
    let conflict_err = recorder
        .record_now(make_capture(
            "restart-app",
            "sess-r1",
            br#"{"model":"claude-sonnet-4","messages":[{"role":"user","content":"tampered"}]}"#
                .to_vec(),
            resp.clone(),
        ))
        .await;
    assert!(
        matches!(
            conflict_err,
            Err(gateway_transcripts::TranscriptError::Conflict(_))
        ),
        "expected Conflict error, got {conflict_err:?}"
    );

    // Fresh S3TranscriptStore instance (simulating process restart) can read record and raw payloads.
    let restarted = S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig::default(),
    );
    let rec = restarted
        .get(&out.id)
        .await
        .unwrap()
        .expect("record missing after restart");
    assert_eq!(rec.id, out.id);
    assert_eq!(rec.app_id, "restart-app");

    let (got_req, _) = restarted
        .get_raw_payload(&out.id, RawPayloadDirection::Request)
        .await
        .unwrap()
        .expect("request payload missing after restart");
    assert_eq!(got_req, req);
    let (got_resp, _) = restarted
        .get_raw_payload(&out.id, RawPayloadDirection::Response)
        .await
        .unwrap()
        .expect("response payload missing after restart");
    assert_eq!(got_resp, resp);
}

#[test]
fn transcript_store_mode_parsing() {
    assert_eq!(
        TranscriptStoreMode::parse("postgres").unwrap(),
        TranscriptStoreMode::Postgres
    );
    assert_eq!(
        TranscriptStoreMode::parse("s3").unwrap(),
        TranscriptStoreMode::S3
    );
    assert_eq!(
        TranscriptStoreMode::parse("dual").unwrap(),
        TranscriptStoreMode::Dual
    );
    assert!(TranscriptStoreMode::parse("invalid").is_err());
    let _ = InMemoryTranscriptStore::new();
}

#[tokio::test]
async fn dual_mirror_byte_budget_bounds_memory_and_counts_drops() {
    let (endpoint, mock) = spawn_mock_s3().await;
    // Stall S3 PUTs so mirror items stay in-flight / queued.
    mock.delay_put_ms.store(200, Ordering::Relaxed);
    let s3 = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig {
            max_mirror_queued_bytes: 2048,
            ..ParquetBufferConfig::default()
        },
    ));
    let primary: Arc<dyn TranscriptStore> = Arc::new(InMemoryTranscriptStore::new());
    let dual = Arc::new(gateway_transcripts::DualTranscriptStore::new(
        primary.clone(),
        s3.clone(),
    ));
    let recorder = TranscriptRecorder::new(dual.clone(), TranscriptRecorderConfig::default());

    let big_body = vec![b'a'; 1500];
    for i in 0..8 {
        let out = recorder
            .record_now(make_capture(
                "mirror-app",
                &format!("sess-m-{i}"),
                big_body.clone(),
                big_body.clone(),
            ))
            .await
            .unwrap();
        assert!(out.inserted);
    }

    assert!(
        dual.mirror_queued_bytes() <= 2048,
        "mirror memory exceeded byte budget: {}",
        dual.mirror_queued_bytes()
    );
    assert!(
        s3.s3_metrics().mirror_dropped_total > 0,
        "expected dropped mirror items when byte budget is exceeded"
    );
    // Primary Postgres/in-memory store must have received every item.
    let page = primary
        .list(&gateway_transcripts::TranscriptFilter::default())
        .await
        .unwrap();
    assert_eq!(page.total, 8);
}

#[tokio::test]
async fn shutdown_spills_slow_s3_rows_and_counts_drops_without_spool() {
    // 1. With spool_dir configured: slow S3 triggers spill, 0 rows dropped.
    let (endpoint, mock) = spawn_mock_s3().await;
    mock.delay_put_ms.store(500, Ordering::Relaxed);
    let spool = tempfile::tempdir().unwrap();
    let store_with_spool = S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint.clone())).unwrap(),
        ParquetBufferConfig {
            spool_dir: Some(spool.path().to_path_buf()),
            ..ParquetBufferConfig::default()
        },
    );
    store_with_spool
        .record_usage(sample_usage_record(301))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(80);
    let _ = store_with_spool.flush_with_deadline(deadline).await;
    assert_eq!(store_with_spool.s3_metrics().parquet_dropped_rows_total, 0);
    let mut found_spool_file = false;
    let mut stack = vec![spool.path().to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|s| s.to_str()) == Some("parquet") {
                    found_spool_file = true;
                }
            }
        }
    }
    assert!(
        found_spool_file,
        "expected Parquet spill file on slow S3 shutdown"
    );

    // 2. Without spool_dir configured: slow S3 counts dropped rows accurately.
    let store_no_spool = S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig {
            spool_dir: None,
            ..ParquetBufferConfig::default()
        },
    );
    store_no_spool
        .record_usage(sample_usage_record(302))
        .await
        .unwrap();
    let deadline2 = tokio::time::Instant::now() + Duration::from_millis(80);
    let _ = store_no_spool.flush_with_deadline(deadline2).await;
    assert_eq!(store_no_spool.s3_metrics().parquet_dropped_rows_total, 1);
}

#[tokio::test]
async fn pre_flush_dedup_conflict_and_retry_no_duplicate_parquet_rows() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let client = S3Client::new(test_s3_config(endpoint)).unwrap();
    let store = Arc::new(S3TranscriptStore::new(
        client,
        ParquetBufferConfig {
            max_buffer_rows: 100,
            ..ParquetBufferConfig::default()
        },
    ));
    let recorder = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());

    let req = br#"{"messages":[{"role":"user","content":"same"}]}"#.to_vec();
    let resp = br#"{"content":[{"type":"text","text":"reply"}]}"#.to_vec();

    // First insert stays buffered (not flushed yet).
    let first = recorder
        .record_now(make_capture(
            "dedup-app",
            "sess-pre",
            req.clone(),
            resp.clone(),
        ))
        .await
        .unwrap();
    assert!(first.inserted);

    // Identical retry before flush -> inserted: false, no duplicate row buffered.
    let dup = recorder
        .record_now(make_capture(
            "dedup-app",
            "sess-pre",
            req.clone(),
            resp.clone(),
        ))
        .await
        .unwrap();
    assert!(!dup.inserted);
    assert_eq!(dup.id, first.id);

    // Conflicting content before flush -> Conflict.
    let conflict = recorder
        .record_now(make_capture(
            "dedup-app",
            "sess-pre",
            br#"{"messages":[{"role":"user","content":"different"}]}"#.to_vec(),
            resp.clone(),
        ))
        .await;
    assert!(matches!(
        conflict,
        Err(gateway_transcripts::TranscriptError::Conflict(_))
    ));

    // Simulate failed Parquet upload, then retry flush -> exactly 1 Parquet row.
    mock.fail_puts.store(true, Ordering::Relaxed);
    assert!(store.flush_transcripts().await.is_err());
    assert_eq!(store.s3_metrics().parquet_dropped_rows_total, 0);

    mock.fail_puts.store(false, Ordering::Relaxed);
    store.flush_transcripts().await.unwrap();

    let parquet_bytes = mock
        .objects
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| k.contains("/transcripts/dt=2026-12-31/app=dedup-app/part-"))
        .map(|(_, v)| v.clone())
        .expect("expected transcript parquet object");
    let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(parquet_bytes))
        .unwrap()
        .build()
        .unwrap();
    let total_rows: usize = reader.map(|b| b.unwrap().num_rows()).sum();
    assert_eq!(total_rows, 1, "expected exactly 1 Parquet row after retry");
}

#[tokio::test]
async fn cross_replica_conditional_put_enforces_conflict_and_idempotency() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let replica_a = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint.clone())).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let replica_b = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let rec_a = TranscriptRecorder::new(replica_a.clone(), TranscriptRecorderConfig::default());
    let rec_b = TranscriptRecorder::new(replica_b.clone(), TranscriptRecorderConfig::default());

    let req = br#"{"messages":[{"role":"user","content":"cross"}]}"#.to_vec();
    let resp = br#"{"content":[{"type":"text","text":"ok"}]}"#.to_vec();

    let out_a = rec_a
        .record_now(make_capture(
            "m4-app",
            "sess-cross",
            req.clone(),
            resp.clone(),
        ))
        .await
        .unwrap();
    assert!(out_a.inserted);
    replica_a.flush().await.unwrap();

    // Separate replica with empty local cache sees identical content -> inserted: false,
    // reuses replica A's `id`, and writes an at-least-once Parquet row under the same `id`
    // (because `records/<id>.json` alone does not prove replica A flushed Parquet;
    // `transcript_records_deduped` deduplicates by `id`).
    let out_b_dup = rec_b
        .record_now(make_capture(
            "m4-app",
            "sess-cross",
            req.clone(),
            resp.clone(),
        ))
        .await
        .unwrap();
    assert!(!out_b_dup.inserted);
    assert_eq!(out_b_dup.id, out_a.id);
    replica_b.flush().await.unwrap();

    let ids = s3_parquet_ids(&mock);
    assert!(
        !ids.is_empty() && ids.iter().all(|id| id == &out_a.id),
        "all Parquet rows from replica A and replica B replay must share id {}, got {ids:?}",
        out_a.id
    );

    // Separate replica sees different content for same (app_id, source_key) -> Conflict.
    let conflict = rec_b
        .record_now(make_capture(
            "m4-app",
            "sess-cross",
            br#"{"messages":[{"role":"user","content":"tampered"}]}"#.to_vec(),
            resp,
        ))
        .await;
    assert!(matches!(
        conflict,
        Err(gateway_transcripts::TranscriptError::Conflict(_))
    ));
}

#[tokio::test]
async fn dual_shutdown_drains_queued_items_and_flushes() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let s3 = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig {
            max_buffer_rows: 100,
            ..ParquetBufferConfig::default()
        },
    ));
    let primary: Arc<dyn TranscriptStore> = Arc::new(InMemoryTranscriptStore::new());
    let dual = Arc::new(gateway_transcripts::DualTranscriptStore::new(
        primary,
        s3.clone(),
    ));
    let recorder = TranscriptRecorder::new(dual.clone(), TranscriptRecorderConfig::default());

    for i in 0..3 {
        let out = recorder
            .record_now(make_capture(
                "drain-app",
                &format!("sess-d-{i}"),
                br#"{"p":"hi"}"#.to_vec(),
                br#"{"r":"ok"}"#.to_vec(),
            ))
            .await
            .unwrap();
        assert!(out.inserted);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    dual.drain_and_flush(deadline).await.unwrap();
    assert_eq!(s3.s3_metrics().mirror_dropped_total, 0);

    let parquet_bytes = mock
        .objects
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| k.contains("/transcripts/dt=2026-12-31/app=drain-app/part-"))
        .map(|(_, v)| v.clone())
        .expect("expected flushed parquet after dual shutdown drain");
    let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(parquet_bytes))
        .unwrap()
        .build()
        .unwrap();
    let total_rows: usize = reader.map(|b| b.unwrap().num_rows()).sum();
    assert_eq!(total_rows, 3);
}

#[tokio::test]
async fn s3_get_403_nosuchkey_returns_none_while_access_denied_fails() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let client = S3Client::new(test_s3_config(endpoint)).unwrap();

    mock.get_forbidden_no_such_key
        .store(true, Ordering::Relaxed);
    let res = client
        .get_object("agent-gateway/records/missing.json")
        .await
        .unwrap();
    assert!(res.is_none(), "expected 403 NoSuchKey to map to Ok(None)");

    mock.get_forbidden_no_such_key
        .store(false, Ordering::Relaxed);
    mock.get_forbidden_access_denied
        .store(true, Ordering::Relaxed);
    let err = client.get_object("agent-gateway/records/denied.json").await;
    assert!(err.is_err(), "expected 403 AccessDenied to return Err");
}

#[tokio::test]
async fn r3_marker_before_record_preserves_transcript_on_transient_503() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let store = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let rec = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());
    mock.fail_records_once.store(true, Ordering::SeqCst);
    rec.record_background(make_capture(
        "a",
        "s",
        b"{\"q\":1}".to_vec(),
        b"{\"r\":1}".to_vec(),
    ));
    rec.drain(Duration::from_secs(10)).await;
    store.flush().await.unwrap();
    let keys: Vec<String> = mock.objects.lock().unwrap().keys().cloned().collect();
    assert!(
        keys.iter().any(|k| k.contains("/records/")),
        "record metadata JSON should be written on retry"
    );
    assert!(
        keys.iter().any(|k| k.ends_with(".parquet")),
        "transcript Parquet row should not be lost after transient 503"
    );
}

fn spilled_rows(root: &std::path::Path) -> usize {
    let mut n = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|s| s.to_str()) == Some("parquet") {
                let b = Bytes::from(std::fs::read(p).unwrap());
                n += ParquetRecordBatchReaderBuilder::try_new(b)
                    .unwrap()
                    .build()
                    .unwrap()
                    .map(|b| b.unwrap().num_rows())
                    .sum::<usize>();
            }
        }
    }
    n
}

#[tokio::test]
async fn r3_shutdown_spills_all_partitions_of_inflight_flush() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let spool = tempfile::tempdir().unwrap();
    let store = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig {
            spool_dir: Some(spool.path().to_path_buf()),
            ..ParquetBufferConfig::default()
        },
    ));
    let rec = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());
    for app in ["a", "b", "c", "d", "e"] {
        rec.record_now(make_capture(
            app,
            "s",
            b"{\"q\":1}".to_vec(),
            b"{\"r\":1}".to_vec(),
        ))
        .await
        .unwrap();
    }
    mock.delay_parquet_ms.store(5_000, Ordering::Relaxed);
    // Same path as main: recorder.drain() starts a detached flush, then the final deadline flush.
    rec.drain(Duration::from_millis(200)).await;
    let _ = store
        .flush_with_deadline(tokio::time::Instant::now() + Duration::from_millis(200))
        .await;
    let spilled = spilled_rows(spool.path());
    let dropped = store.s3_metrics().parquet_dropped_rows_total;
    assert_eq!(
        spilled as u64 + dropped,
        5,
        "all 5 partition rows must be spilled or explicitly counted as dropped"
    );
}

fn s3_parquet_ids(mock: &MockS3State) -> Vec<String> {
    use arrow_array::Array;
    let mut out = Vec::new();
    for (k, v) in mock.objects.lock().unwrap().iter() {
        if !k.ends_with(".parquet") {
            continue;
        }
        let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(v.clone()))
            .unwrap()
            .build()
            .unwrap();
        for batch in reader {
            let batch = batch.unwrap();
            let ids = batch
                .column_by_name("id")
                .unwrap()
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            for i in 0..ids.len() {
                out.push(ids.value(i).to_string());
            }
        }
    }
    out
}

#[tokio::test]
async fn r4_ambiguous_record_put_repairs_parquet_row_on_retry() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let store = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let rec = TranscriptRecorder::new(store.clone(), TranscriptRecorderConfig::default());
    mock.commit_then_fail_records_once
        .store(true, Ordering::SeqCst);

    let cap = make_capture("a", "s", b"{\"q\":1}".to_vec(), b"{\"r\":1}".to_vec());
    let first = rec.record_now(cap.clone()).await;
    assert!(
        first.is_err(),
        "expected first call to fail with simulated 503"
    );

    let second = rec.record_now(cap).await.unwrap();
    assert!(
        !second.inserted,
        "retry seeing existing marker + record JSON must return inserted=false"
    );
    store.flush().await.unwrap();

    let ids = s3_parquet_ids(&mock);
    assert_eq!(
        ids,
        vec![second.id],
        "retry must repair the missing Parquet row under the marker's existing transcript id"
    );
}

#[tokio::test]
async fn r4_crash_replay_on_second_replica_repairs_parquet_row() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let s1 = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint.clone())).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let r1 = TranscriptRecorder::new(s1.clone(), TranscriptRecorderConfig::default());
    let s2 = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let r2 = TranscriptRecorder::new(s2.clone(), TranscriptRecorderConfig::default());

    let cap = make_capture("a", "s", b"{\"q\":1}".to_vec(), b"{\"r\":1}".to_vec());
    let first = r1.record_now(cap.clone()).await.unwrap();
    assert!(first.inserted);
    // Simulate replica 1 crashing after acknowledging but before flushing Parquet.
    drop((s1, r1));

    let second = r2.record_now(cap).await.unwrap();
    assert!(!second.inserted);
    assert_eq!(second.id, first.id);
    s2.flush().await.unwrap();

    let ids = s3_parquet_ids(&mock);
    assert_eq!(
        ids,
        vec![first.id],
        "replica 2 replay must buffer the Parquet row under the original transcript id"
    );
}

#[tokio::test]
async fn r5_replay_repair_row_preserves_original_metadata() {
    use arrow_array::Array;
    let (endpoint, mock) = spawn_mock_s3().await;
    let s1 = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint.clone())).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let r1 = TranscriptRecorder::new(s1.clone(), TranscriptRecorderConfig::default());
    let s2 = Arc::new(S3TranscriptStore::new(
        S3Client::new(test_s3_config(endpoint)).unwrap(),
        ParquetBufferConfig::default(),
    ));
    let r2 = TranscriptRecorder::new(s2.clone(), TranscriptRecorderConfig::default());

    let orig_ts = DateTime::parse_from_rfc3339("2026-12-30T08:15:30Z")
        .unwrap()
        .with_timezone(&Utc);
    let mut cap1 = make_capture("a", "s", b"{\"q\":1}".to_vec(), b"{\"r\":1}".to_vec());
    cap1.project = Some("orig-project".to_string());
    cap1.recorded_at = orig_ts;
    let first = r1.record_now(cap1.clone()).await.unwrap();
    assert!(first.inserted);
    // Simulate replica 1 crashing before flushing Parquet.
    drop((s1, r1));

    // Replay with the same source key and raw payload digest, but altered project and recorded_at.
    let mut cap2 = cap1;
    cap2.project = Some("tampered-project".to_string());
    cap2.recorded_at = DateTime::parse_from_rfc3339("2026-12-31T23:59:59Z")
        .unwrap()
        .with_timezone(&Utc);
    let second = r2.record_now(cap2).await.unwrap();
    assert!(!second.inserted);
    assert_eq!(second.id, first.id);
    s2.flush().await.unwrap();

    let mut found_rows = 0usize;
    for (k, v) in mock.objects.lock().unwrap().iter() {
        if !k.ends_with(".parquet") {
            continue;
        }
        assert!(
            k.contains("dt=2026-12-30/"),
            "repair row must partition under original recorded_at dt, got key {k}"
        );
        let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(v.clone()))
            .unwrap()
            .build()
            .unwrap();
        for batch in reader {
            let batch = batch.unwrap();
            let ids = batch
                .column_by_name("id")
                .unwrap()
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let projects = batch
                .column_by_name("project")
                .unwrap()
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let recorded_ats = batch
                .column_by_name("recorded_at")
                .unwrap()
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            for i in 0..batch.num_rows() {
                assert_eq!(ids.value(i), first.id);
                assert_eq!(projects.value(i), "orig-project");
                assert_eq!(
                    recorded_ats.value(i),
                    orig_ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
                );
                found_rows += 1;
            }
        }
    }
    assert_eq!(found_rows, 1);
}
