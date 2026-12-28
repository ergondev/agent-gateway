//! Tests for idempotent NDJSON transcript import (`gateway-migrate transcripts`).

use std::collections::BTreeMap;
use std::io::Write;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gateway_migrate::transcripts::import_transcripts_ndjson;
use gateway_transcripts::{ExternalTranscriptIngest, TranscriptModality, TranscriptUsage};

#[tokio::test]
async fn dry_run_import_deduplicates_and_handles_skip_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy_transcripts.ndjson");
    let now = Utc::now();

    let rec1 = ExternalTranscriptIngest {
        source_gateway: String::new(), // should receive default_source_gateway
        source_record_id: "leg-1".to_string(),
        recorded_at: now,
        completed_at: Some(now),
        app_id: "app-a".to_string(),
        project: Some("proj-x".to_string()),
        issue_id: None,
        agent_id: None,
        session_id: None,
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
        latency_ms: Some(42),
        streaming: false,
        finish_reason: Some("stop".to_string()),
        usage: TranscriptUsage::default(),
        normalised: None,
        raw_request_headers: BTreeMap::new(),
        raw_response_headers: BTreeMap::new(),
        raw_request_base64: Some(STANDARD.encode(b"{}")),
        raw_request_content_type: Some("application/json".to_string()),
        raw_response_base64: Some(STANDARD.encode(b"{}")),
        raw_response_content_type: Some("application/json".to_string()),
    };

    let mut file = std::fs::File::create(&path).unwrap();
    let line1 = serde_json::to_string(&rec1).unwrap();
    writeln!(file, "{line1}").unwrap();
    writeln!(file).unwrap(); // blank line ignored
    writeln!(file, "{line1}").unwrap(); // duplicate -> deduplicated
    writeln!(file, "{{not valid json").unwrap(); // invalid line

    // With skip_rejected = true, processes all lines and counts 1 inserted, 1 dedup, 1 rejected.
    let report = import_transcripts_ndjson(&path, Some("ergon-gateway-legacy"), None, false, true)
        .await
        .unwrap();
    assert!(report.dry_run);
    assert_eq!(report.total_lines, 3);
    assert_eq!(report.inserted, 1);
    assert_eq!(report.deduplicated, 1);
    assert_eq!(report.rejected, 1);
    assert_eq!(report.errors.len(), 1);
}
