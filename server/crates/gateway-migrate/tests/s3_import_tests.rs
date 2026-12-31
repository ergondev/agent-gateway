//! Integration tests for historical `gateway_usage` and transcript import to mock S3 Parquet
//! and deterministic parity verification (`usage_ledger_deduped` semantics).

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arrow_array::RecordBatchReader;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::any;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use gateway_migrate::s3_import::{
    deterministic_ledger_id, ict_day, import_usage_to_s3, verify_usage_s3_parity,
};
use gateway_migrate::source::DirSource;
use gateway_migrate::transcripts::import_transcripts_ndjson_with_s3;
use gateway_transcripts::{
    encode_usage_parquet, usage_parquet_schema, ExternalTranscriptIngest, S3Config,
    TranscriptModality, TranscriptUsage, UsageParquetRecord,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use tokio::net::TcpListener;

#[derive(Default)]
struct MockS3State {
    objects: Mutex<HashMap<String, Vec<u8>>>,
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn mock_s3_handler(
    State(state): State<Arc<MockS3State>>,
    Query(query): Query<HashMap<String, String>>,
    req: axum::http::Request<axum::body::Body>,
) -> (StatusCode, HeaderMap, Bytes) {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let key = path
        .trim_start_matches('/')
        .replace("%3D", "=")
        .replace("%3d", "=");

    match method.as_str() {
        "PUT" => {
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
            objects.insert(key, body.to_vec());
            (StatusCode::OK, HeaderMap::new(), Bytes::new())
        }
        "HEAD" => {
            let objects = state.objects.lock().unwrap();
            if objects.contains_key(&key) {
                (StatusCode::OK, HeaderMap::new(), Bytes::new())
            } else {
                (StatusCode::NOT_FOUND, HeaderMap::new(), Bytes::new())
            }
        }
        "GET" => {
            if query.get("list-type").map(String::as_str) == Some("2") {
                let prefix = query.get("prefix").map(String::as_str).unwrap_or("");
                let bucket_prefix = path.trim_start_matches('/');
                let bucket_prefix = bucket_prefix.trim_end_matches('/');
                let full_prefix = if prefix.is_empty() {
                    format!("{bucket_prefix}/")
                } else {
                    format!("{bucket_prefix}/{prefix}")
                };
                let objects = state.objects.lock().unwrap();
                let mut matched: Vec<String> = objects
                    .keys()
                    .filter(|k| k.starts_with(&full_prefix))
                    .map(|k| {
                        k.strip_prefix(&format!("{bucket_prefix}/"))
                            .unwrap_or(k)
                            .to_string()
                    })
                    .collect();
                matched.sort();
                let mut xml = String::from(
                    r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
                );
                for k in matched {
                    xml.push_str("<Contents><Key>");
                    xml.push_str(&escape_xml(&k));
                    xml.push_str("</Key></Contents>");
                }
                xml.push_str("</ListBucketResult>");
                let mut headers = HeaderMap::new();
                headers.insert("content-type", "application/xml".parse().unwrap());
                return (StatusCode::OK, headers, Bytes::from(xml));
            }
            let objects = state.objects.lock().unwrap();
            match objects.get(&key) {
                Some(data) => (StatusCode::OK, HeaderMap::new(), Bytes::from(data.clone())),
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
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

fn test_s3_config(endpoint: String) -> S3Config {
    S3Config {
        endpoint,
        region: "us-east-1".to_string(),
        bucket: "test-bucket".to_string(),
        prefix: "gw-test".to_string(),
        force_path_style: true,
        access_key_id: "test-ak".to_string(),
        secret_access_key: "test-sk".to_string(),
        session_token: None,
        head_check_enabled: true,
        request_timeout: Duration::from_secs(10),
    }
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("legacy-export")
}

#[test]
fn deterministic_ledger_id_is_stable_positive_and_occurrence_distinct() {
    let id_a0 = deterministic_ledger_id("abc123", 0);
    let id_a0_again = deterministic_ledger_id("abc123", 0);
    let id_a1 = deterministic_ledger_id("abc123", 1);
    let id_b0 = deterministic_ledger_id("def456", 0);

    assert_eq!(id_a0, id_a0_again);
    assert_ne!(id_a0, id_a1);
    assert_ne!(id_a0, id_b0);
    assert!(id_a0 > 0);
    assert!(id_a1 > 0);
    assert!(id_b0 > 0);
}

#[test]
fn ict_day_shifts_utc_boundary_by_plus_seven_hours() {
    let ts = DateTime::parse_from_rfc3339("2026-06-01T18:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(ict_day(ts), "2026-06-02");
}

#[tokio::test]
async fn usage_s3_import_matches_schema_is_idempotent_and_passes_parity() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let cfg = test_s3_config(endpoint);
    let export = fixture_dir();

    // Dry run writes nothing to S3.
    let mut src_dry = DirSource::open(&export).unwrap();
    let dry = import_usage_to_s3(&mut src_dry, cfg.clone(), false, false)
        .await
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.source_rows, 10);
    assert_eq!(dry.active_rows, 9);
    assert_eq!(dry.superseded_rows, 1);
    assert_eq!(dry.rejected_rows, 0);
    assert!(mock.objects.lock().unwrap().is_empty());

    // First apply uploads partitioned Parquet files.
    let mut src1 = DirSource::open(&export).unwrap();
    let first = import_usage_to_s3(&mut src1, cfg.clone(), true, false)
        .await
        .unwrap();
    assert!(!first.dry_run);
    assert_eq!(first.active_rows, 9);
    assert_eq!(first.superseded_rows, 1);
    assert_eq!(first.parts_skipped_existing, 0);
    assert!(first.parts_written > 0);
    assert_eq!(first.totals.requests, 9);
    assert_eq!(first.totals.cost_usd_micros, 1_812_301);
    // Uncached input (1123) + cache_write (400) + answer output (547) + reasoning (30) = 2100 charged tokens.
    // Cache reads (3030) are excluded from `charged_tokens`, matching `Usage::capped_tokens()`.
    assert_eq!(first.totals.input_tokens, 1123);
    assert_eq!(first.totals.cache_write_tokens, 400);
    assert_eq!(first.totals.output_tokens, 547);
    assert_eq!(first.totals.cache_read_tokens, 3030);
    assert_eq!(first.totals.reasoning_tokens, 30);
    assert_eq!(first.totals.charged_tokens, 2100);
    assert_eq!(first.totals.unpriced_count, 1);

    // Every uploaded Parquet file matches `usage_parquet_schema()` exactly.
    let expected_schema = usage_parquet_schema();
    for (k, v) in mock.objects.lock().unwrap().iter() {
        assert!(k.ends_with(".parquet"), "unexpected key {k}");
        assert!(
            k.contains("/usage/dt="),
            "expected Hive dt partition in {k}"
        );
        let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(v.clone()))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            reader.schema().fields().len(),
            expected_schema.fields().len()
        );
        for (actual_field, expected_field) in reader
            .schema()
            .fields()
            .iter()
            .zip(expected_schema.fields().iter())
        {
            assert_eq!(actual_field.name(), expected_field.name());
            assert_eq!(actual_field.data_type(), expected_field.data_type());
            assert_eq!(actual_field.is_nullable(), expected_field.is_nullable());
        }
    }

    // Second apply is fully idempotent: skips every existing part.
    let mut src2 = DirSource::open(&export).unwrap();
    let second = import_usage_to_s3(&mut src2, cfg.clone(), true, false)
        .await
        .unwrap();
    assert_eq!(second.parts_written, 0);
    assert_eq!(second.parts_skipped_existing, first.parts_written);
    assert_eq!(second.totals, first.totals);

    // Parity verifier passes against the imported Parquet dataset.
    let parity = verify_usage_s3_parity(&export, cfg.clone()).await.unwrap();
    assert!(parity.passed, "expected parity pass, got: {parity}");
    assert_eq!(parity.raw_parquet_rows, 9);
    assert_eq!(parity.deduped_parquet_rows, 9);
    assert_eq!(parity.duplicate_parquet_rows_ignored, 0);
    assert!(parity.mismatches.is_empty());

    // Inject an `estimated = true` duplicate row with an existing ledger_id and altered tokens.
    // Parity must ignore it because `estimated = false` wins in `usage_ledger_deduped`.
    let dup_key = {
        let mut src_dup = DirSource::open(&export).unwrap();
        let (rows, ..) =
            gateway_migrate::s3_import::load_legacy_usage_as_parquet(&mut src_dup, false)
                .await
                .unwrap();
        let mut est_dup = rows[0].clone();
        est_dup.estimated = true;
        est_dup.input_tokens += 999_999;
        let bytes = encode_usage_parquet(&[est_dup]).unwrap();
        let k = "test-bucket/gw-test/usage/dt=2026-06-01/app=shop/part-dup-est.parquet".to_string();
        mock.objects.lock().unwrap().insert(k.clone(), bytes);
        k
    };
    let parity_with_est_dup = verify_usage_s3_parity(&export, cfg.clone()).await.unwrap();
    assert!(
        parity_with_est_dup.passed,
        "estimated duplicate should lose to authoritative row: {parity_with_est_dup}"
    );
    assert_eq!(parity_with_est_dup.raw_parquet_rows, 10);
    assert_eq!(parity_with_est_dup.deduped_parquet_rows, 9);
    assert_eq!(parity_with_est_dup.duplicate_parquet_rows_ignored, 1);
    mock.objects.lock().unwrap().remove(&dup_key);

    // Inject a genuine discrepancy (extra unexpected row) and verify parity fails clearly.
    let rogue = UsageParquetRecord {
        recorded_at: DateTime::parse_from_rfc3339("2026-06-01T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc),
        admitted_at: None,
        ledger_id: 999_999,
        app_id: "shop".to_string(),
        project: Some("acme/shop".to_string()),
        issue_id: None,
        agent_id: None,
        session_id: None,
        provider: "anthropic".to_string(),
        account_id: None,
        model: "model-a".to_string(),
        modality: "text".to_string(),
        track: "oauth_official_sdk_cli".to_string(),
        status_code: Some(200),
        input_tokens: 42,
        output_tokens: 7,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        reasoning_tokens: 0,
        tts_characters: 0,
        audio_input_ms: 0,
        audio_output_ms: 0,
        cost_usd_micros: Some(123),
        charged_tokens: 49,
        unpriced: false,
        estimated: false,
    };
    mock.objects.lock().unwrap().insert(
        "test-bucket/gw-test/usage/dt=2026-06-01/app=shop/part-rogue.parquet".to_string(),
        encode_usage_parquet(&[rogue]).unwrap(),
    );
    let parity_fail = verify_usage_s3_parity(&export, cfg).await.unwrap();
    assert!(!parity_fail.passed, "expected parity failure on rogue row");
    assert_eq!(parity_fail.mismatches.len(), 1);
    assert_eq!(
        parity_fail.actual_totals.requests,
        parity_fail.expected_totals.requests + 1
    );
    assert_eq!(
        parity_fail.actual_totals.cost_usd_micros,
        parity_fail.expected_totals.cost_usd_micros + 123
    );
}

#[tokio::test]
async fn utc_partition_and_ict_day_grouping_diverge_across_17z_boundary() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let cfg = test_s3_config(endpoint);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("gateway_apps.jsonl"), "").unwrap();
    let usage_path = dir.path().join("gateway_usage.jsonl");
    let mut f = std::fs::File::create(&usage_path).unwrap();
    writeln!(
        f,
        r#"{{"ts":"2026-06-01T18:30:00Z","app":"shop","provider":"claude","identity":"alpha","model":"model-a","input_tokens":100,"output_tokens":50,"cache_read_tokens":20,"cache_write_tokens":10,"reasoning_tokens":15,"est_cost_usd":0.25,"status":"ok","http_status":200,"latency_ms":100,"streamed":false,"project":"acme/shop"}}"#
    )
    .unwrap();

    let mut src = DirSource::open(dir.path()).unwrap();
    let report = import_usage_to_s3(&mut src, cfg.clone(), true, false)
        .await
        .unwrap();
    assert_eq!(report.active_rows, 1);
    assert_eq!(report.totals.input_tokens, 100);
    assert_eq!(report.totals.cache_write_tokens, 10);
    assert_eq!(report.totals.output_tokens, 35); // 50 - 15 reasoning
    assert_eq!(report.totals.reasoning_tokens, 15);
    assert_eq!(report.totals.cache_read_tokens, 20);
    assert_eq!(report.totals.charged_tokens, 160); // 100 + 10 + 35 + 15

    // S3 Hive partition key uses UTC day (2026-06-01).
    {
        let objects = mock.objects.lock().unwrap();
        assert!(
            objects.keys().any(|k| k.contains("/usage/dt=2026-06-01/")),
            "expected UTC partition dt=2026-06-01, got {:?}",
            objects.keys().collect::<Vec<_>>()
        );
    }

    // Expected parity buckets group by ICT day (2026-06-02).
    let mut src2 = DirSource::open(dir.path()).unwrap();
    let (rows, ..) = gateway_migrate::s3_import::load_legacy_usage_as_parquet(&mut src2, false)
        .await
        .unwrap();
    let (buckets, _) = gateway_migrate::s3_import::aggregate_expected_buckets(&rows);
    assert_eq!(buckets.len(), 1);
    let bucket_key = buckets.keys().next().unwrap();
    assert_eq!(bucket_key.dt, "2026-06-02");

    let parity = verify_usage_s3_parity(dir.path(), cfg).await.unwrap();
    assert!(parity.passed, "expected parity pass: {parity}");
    assert_eq!(parity.actual_totals.charged_tokens, 160);
    assert_eq!(parity.actual_totals.output_tokens, 35);
}

#[tokio::test]
async fn transcripts_s3_import_writes_parquet_chunks_and_deduplicates_on_rerun() {
    let (endpoint, mock) = spawn_mock_s3().await;
    let cfg = test_s3_config(endpoint);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy_transcripts.ndjson");
    let now = Utc::now();

    let rec = ExternalTranscriptIngest {
        source_gateway: "legacy-gw".to_string(),
        source_record_id: "leg-s3-1".to_string(),
        usage_ledger_v2_id: None,
        recorded_at: now,
        completed_at: Some(now),
        app_id: "demo-app".to_string(),
        project: Some("proj-a".to_string()),
        issue_id: None,
        agent_id: None,
        session_id: Some("sess-1".to_string()),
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
        latency_ms: Some(15),
        streaming: false,
        finish_reason: Some("stop".to_string()),
        usage: TranscriptUsage::default(),
        normalised: None,
        raw_request_headers: BTreeMap::new(),
        raw_response_headers: BTreeMap::new(),
        raw_request_base64: Some(STANDARD.encode(b"{\"hello\":\"world\"}")),
        raw_request_content_type: Some("application/json".to_string()),
        raw_response_base64: Some(STANDARD.encode(b"{\"reply\":\"ok\"}")),
        raw_response_content_type: Some("application/json".to_string()),
    };

    let mut file = std::fs::File::create(&path).unwrap();
    writeln!(file, "{}", serde_json::to_string(&rec).unwrap()).unwrap();

    let first =
        import_transcripts_ndjson_with_s3(&path, None, None, Some(cfg.clone()), true, false)
            .await
            .unwrap();
    assert!(!first.dry_run);
    assert_eq!(first.inserted, 1);
    assert_eq!(first.deduplicated, 0);
    assert_eq!(first.rejected, 0);

    {
        let objects = mock.objects.lock().unwrap();
        assert!(objects.keys().any(|k| k.contains("/chunks/")));
        assert!(objects.keys().any(|k| k.contains("/records/")));
        assert!(objects.keys().any(|k| k.contains("/keys/")));
        assert!(objects
            .keys()
            .any(|k| k.contains("/transcripts/dt=") && k.ends_with(".parquet")));
    }

    // Re-running imports 0 new records and deduplicates against the S3 marker.
    let second = import_transcripts_ndjson_with_s3(&path, None, None, Some(cfg), true, false)
        .await
        .unwrap();
    assert_eq!(second.inserted, 0);
    assert_eq!(second.deduplicated, 1);
    assert_eq!(second.rejected, 0);
}

#[tokio::test]
async fn usage_s3_import_clamps_output_tokens_when_reasoning_exceeds_output() {
    let (endpoint, _mock) = spawn_mock_s3().await;
    let cfg = test_s3_config(endpoint);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("gateway_apps.jsonl"), "").unwrap();
    let usage_path = dir.path().join("gateway_usage.jsonl");
    let mut f = std::fs::File::create(&usage_path).unwrap();
    writeln!(
        f,
        r#"{{"ts":"2026-06-01T12:00:00Z","app":"demo-app","provider":"openai","identity":"alpha","model":"o3","input_tokens":100,"output_tokens":10,"cache_read_tokens":0,"cache_write_tokens":0,"reasoning_tokens":30,"est_cost_usd":0.001,"status":"ok","http_status":200,"latency_ms":100,"streamed":false,"project":"proj-clamp"}}"#
    )
    .unwrap();

    let mut src = DirSource::open(dir.path()).unwrap();
    let report = import_usage_to_s3(&mut src, cfg.clone(), true, false)
        .await
        .unwrap();
    assert_eq!(report.active_rows, 1);

    let parity = verify_usage_s3_parity(dir.path(), cfg).await.unwrap();
    assert!(
        parity.passed,
        "expected parity pass, got {:?}",
        parity.mismatches
    );
    assert_eq!(parity.actual_totals.input_tokens, 100);
    assert_eq!(parity.actual_totals.output_tokens, 0);
    assert_eq!(parity.actual_totals.reasoning_tokens, 30);
    assert_eq!(parity.actual_totals.charged_tokens, 130);
}
