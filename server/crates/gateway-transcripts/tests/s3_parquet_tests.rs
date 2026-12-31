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
            if state.fail_puts.load(Ordering::Relaxed) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    HeaderMap::new(),
                    Bytes::new(),
                );
            }
            let body = axum::body::to_bytes(req.into_body(), 64 * 1024 * 1024)
                .await
                .unwrap();
            state.objects.lock().unwrap().insert(key, body.to_vec());
            state.put_count.fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, HeaderMap::new(), Bytes::new())
        }
        "HEAD" => {
            state.head_count.fetch_add(1, Ordering::Relaxed);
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
            k.contains("/transcripts/dt=2026-12-31/app=evil_app_name/part-")
                && k.ends_with(".parquet")
        })
        .expect("missing Hive-partitioned transcript parquet object");
    let usage_key = objects
        .keys()
        .find(|k| {
            k.contains("/usage/dt=2026-12-31/app=evil_app_name/part-") && k.ends_with(".parquet")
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
