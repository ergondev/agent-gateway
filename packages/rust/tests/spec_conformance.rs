use std::collections::BTreeMap;
use std::path::PathBuf;

use agent_gateway::{
    assert_direct_http_allowed, classify_http_status, collect_inference_response,
    normalize_error_message, system_clock, ErrorContext, EventStream, GatewayClientError,
    GatewayErrorCode, InferenceRequest, InferenceResponse, OAuthGuardInput, ProviderId,
    StreamEvent,
};
use serde::Deserialize;

fn spec_vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors")
        .join(name)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamingVectors {
    cases: Vec<StreamingCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamingCase {
    id: String,
    request: InferenceRequest,
    events: Vec<StreamEvent>,
    expected_response: InferenceResponse,
}

#[tokio::test]
async fn conforms_to_streaming_events_golden_vectors() {
    let raw = std::fs::read_to_string(spec_vector_path("streaming-events.json"))
        .expect("read streaming-events.json");
    let vectors: StreamingVectors =
        serde_json::from_str(&raw).expect("parse streaming-events.json");
    let clock = system_clock();

    assert!(!vectors.cases.is_empty());
    for case in vectors.cases {
        // Verify round-trip serialization matches wire format
        for ev in &case.events {
            let serialized = serde_json::to_string(ev).expect("serialize StreamEvent");
            let roundtrip: StreamEvent =
                serde_json::from_str(&serialized).expect("deserialize StreamEvent");
            assert_eq!(&roundtrip, ev, "roundtrip mismatch in case {}", case.id);
        }

        let stream = EventStream::from_events(case.events);
        let actual = collect_inference_response(&case.request, stream, &clock)
            .await
            .unwrap_or_else(|e| panic!("case {} unexpectedly failed: {e}", case.id));
        assert_eq!(
            actual, case.expected_response,
            "response mismatch in case {}",
            case.id
        );
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ErrorTaxonomyVectors {
    retryable_defaults: BTreeMap<GatewayErrorCode, bool>,
    http_status_mappings: Vec<HttpStatusMapping>,
    error_payload_samples: Vec<GatewayClientError>,
    oauth_guard_cases: Vec<OAuthGuardVectorCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpStatusMapping {
    status: u16,
    code: GatewayErrorCode,
    retryable: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OAuthGuardVectorCase {
    id: String,
    input: OAuthGuardInput,
    expected: String,
    expected_code: Option<GatewayErrorCode>,
    expected_retryable: Option<bool>,
}

#[test]
fn conforms_to_error_taxonomy_golden_vectors() {
    let raw = std::fs::read_to_string(spec_vector_path("error-taxonomy.json"))
        .expect("read error-taxonomy.json");
    let vectors: ErrorTaxonomyVectors =
        serde_json::from_str(&raw).expect("parse error-taxonomy.json");

    for (code, expected_retryable) in &vectors.retryable_defaults {
        assert_eq!(
            code.default_retryable(),
            *expected_retryable,
            "default_retryable mismatch for {code}"
        );
        let err = GatewayClientError::new(*code, "test");
        assert_eq!(err.retryable, *expected_retryable);
    }

    for mapping in &vectors.http_status_mappings {
        let code = classify_http_status(mapping.status);
        assert_eq!(code, mapping.code, "HTTP {} code mismatch", mapping.status);
        assert_eq!(
            code.default_retryable(),
            mapping.retryable,
            "HTTP {} retryable mismatch",
            mapping.status
        );
    }

    for sample in &vectors.error_payload_samples {
        let json = serde_json::to_string(sample).expect("serialize error sample");
        let parsed: GatewayClientError =
            serde_json::from_str(&json).expect("deserialize error sample");
        assert_eq!(&parsed, sample);
    }

    for case in &vectors.oauth_guard_cases {
        let res = assert_direct_http_allowed(&case.input);
        match case.expected.as_str() {
            "allow" => {
                assert!(
                    res.is_ok(),
                    "oauth guard case {} should allow, got {:?}",
                    case.id,
                    res
                );
            }
            "reject" => {
                let err = res.expect_err(&format!("oauth guard case {} should reject", case.id));
                if let Some(expected_code) = case.expected_code {
                    assert_eq!(err.code, expected_code, "case {} code mismatch", case.id);
                }
                if let Some(expected_retryable) = case.expected_retryable {
                    assert_eq!(
                        err.retryable, expected_retryable,
                        "case {} retryable mismatch",
                        case.id
                    );
                }
            }
            other => panic!("unexpected expected outcome {other} in case {}", case.id),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancellationVectors {
    cases: Vec<CancellationCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeErrorSample {
    name: String,
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancellationContext {
    provider: String,
    model: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExpectedErrorSummary {
    code: GatewayErrorCode,
    retryable: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancellationCase {
    id: String,
    request: Option<InferenceRequest>,
    events: Option<Vec<StreamEvent>>,
    native_error: Option<NativeErrorSample>,
    context: Option<CancellationContext>,
    expected_outcome: String,
    expected_error: Option<ExpectedErrorSummary>,
    expected_response: Option<InferenceResponse>,
}

#[tokio::test]
async fn conforms_to_cancellation_golden_vectors() {
    let raw = std::fs::read_to_string(spec_vector_path("cancellation.json"))
        .expect("read cancellation.json");
    let vectors: CancellationVectors =
        serde_json::from_str(&raw).expect("parse cancellation.json");
    let clock = system_clock();

    for case in vectors.cases {
        if let (Some(req), Some(events)) = (case.request, case.events) {
            let stream = EventStream::from_events(events);
            let result = collect_inference_response(&req, stream, &clock).await;
            match case.expected_outcome.as_str() {
                "error" => {
                    let err = result.expect_err(&format!("case {} should error", case.id));
                    let expected = case.expected_error.expect("expectedError");
                    assert_eq!(err.code, expected.code, "case {} code", case.id);
                    assert_eq!(
                        err.retryable, expected.retryable,
                        "case {} retryable",
                        case.id
                    );
                }
                "response" => {
                    let resp = result.unwrap_or_else(|e| {
                        panic!("case {} should succeed, got {e}", case.id)
                    });
                    let expected = case.expected_response.expect("expectedResponse");
                    assert_eq!(resp, expected, "case {} response", case.id);
                }
                other => panic!("unexpected outcome {other}"),
            }
        } else if let Some(native) = case.native_error {
            let ctx_data = case.context.expect("context");
            let ctx = ErrorContext {
                provider: Some(&ctx_data.provider),
                model: Some(&ctx_data.model),
                fallback_code: None,
                secrets: &[],
            };
            let err = normalize_error_message(Some(&native.name), &native.message, &ctx);
            let expected = case.expected_error.expect("expectedError");
            assert_eq!(err.code, expected.code, "case {} code", case.id);
            assert_eq!(
                err.retryable, expected.retryable,
                "case {} retryable",
                case.id
            );
        }
    }
}

#[test]
fn rejects_retired_kimi_providers() {
    for retired in ["kimi", "Kimi", "kimi-k2", "moonshot", "moonshotai"] {
        let err = ProviderId::parse(retired).expect_err("retired provider must be rejected");
        assert_eq!(err.code, GatewayErrorCode::InvalidRequest);
        assert!(!err.retryable);
    }
}
