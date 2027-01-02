use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use axum::response::Redirect;
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use gateway_core::{CredentialKind, GatewayConfig, ProviderKind, Track, UpstreamConfig};
use gateway_proxy::{
    check_translation_allowed, format_amz_datetime, sign_bedrock_request, translate_request,
    translate_response, validate_upstream_url, ApiDialect, BedrockCredentials,
    CloudflareAiGatewayAuth, CloudflareProviderAuthHeader, CooldownPolicy, CooldownTracker,
    DirectHttpProxy, ProxyError, ProxyRequest, SseInspector, StaticVertexTokenProvider,
    VertexTokenProvider,
};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

fn sample_upstream(
    name: &str,
    provider: ProviderKind,
    track: Track,
    credential_kind: CredentialKind,
) -> UpstreamConfig {
    UpstreamConfig {
        name: name.to_string(),
        provider,
        track,
        credential_kind,
        auth_mode: Some(credential_kind.as_str().to_string()),
        api_key: Some("sk-proj-test-key-1234567890".to_string()),
        base_url: Some("https://api.example.com".to_string()),
        headers: BTreeMap::new(),
        enabled: true,
    }
}

#[test]
fn ssrf_blocks_metadata_hosts_ips_and_obfuscated_ipv4() {
    let blocked_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.170.23/v2/credentials",
        "http://100.100.100.200/latest/meta-data/",
        "http://192.0.0.192/opc/v2/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.goog/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
        "http://169.254.43518/latest/meta-data/",
    ];

    for raw in blocked_urls {
        let err =
            validate_upstream_url(raw, true).expect_err(&format!("expected SSRF block for {raw}"));
        assert!(
            matches!(err, ProxyError::SsrfBlocked { .. }),
            "expected SsrfBlocked for {raw}, got {err:?}"
        );
    }

    // Remote HTTP must be rejected when allow_http_local is false.
    let err = validate_upstream_url("http://api.openai.com/v1/chat/completions", false)
        .expect_err("expected insecure scheme rejection");
    assert!(matches!(err, ProxyError::InsecureScheme(_)));

    // Retired hosts rejected.
    let err = validate_upstream_url("https://api.moonshot.cn/v1/chat/completions", false)
        .expect_err("expected retired host rejection");
    assert!(matches!(err, ProxyError::Guard(_)));

    // Remote upstreams use HTTPS. Only local upstreams can use a loopback address, with HTTP or HTTPS.
    assert!(validate_upstream_url("https://api.openai.com/v1/chat/completions", false).is_ok());
    for loopback in ["127.0.0.1:8081", "[::1]:8081", "localhost:11434"] {
        for scheme in ["http", "https"] {
            let url = format!("{scheme}://{loopback}/v1/chat/completions");
            assert!(validate_upstream_url(&url, true).is_ok(), "{url}");
            assert!(validate_upstream_url(&url, false).is_err(), "{url}");
        }
    }
}

#[test]
fn sse_inspector_detects_mid_stream_errors_and_extracts_usage_across_chunks() {
    let mut inspector = SseInspector::new();

    // Split right in the middle of an SSE error event and usage payload.
    let (e1, _) = inspector.push_chunk(b"event: err");
    assert_eq!(e1, 0);
    let (e2, _) = inspector.push_chunk(b"or\ndata: {\"message\":\"overloaded\"}\n\n");
    assert_eq!(e2, 1);

    // JSON `type: error` inside HTTP 200 stream
    let (e3, _) = inspector
        .push_chunk(b"data: {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\"}}\n\n");
    assert_eq!(e3, 1);

    // OpenAI usage
    let (e4, u4) = inspector.push_chunk(
        b"data: {\"id\":\"c1\",\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":34,\"total_tokens\":46}}\n\n",
    );
    assert_eq!(e4, 0);
    let u4 = u4.expect("usage extracted");
    assert_eq!(u4.input_tokens, Some(12));
    assert_eq!(u4.output_tokens, Some(34));
    assert_eq!(u4.total_tokens, Some(46));

    // Anthropic message_start + message_delta usage
    let mut anth = SseInspector::new();
    anth.push_chunk(
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":1}}}\n\n",
    );
    anth.push_chunk(
        b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":55}}\n\n",
    );
    assert_eq!(anth.stats().usage.input_tokens, Some(100));
    assert_eq!(anth.stats().usage.output_tokens, Some(55));
    assert_eq!(anth.stats().error_events, 0);

    // Gemini usageMetadata
    let mut gem = SseInspector::new();
    gem.push_chunk(
        b"data: {\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":30,\"totalTokenCount\":50}}\n\n",
    );
    assert_eq!(gem.stats().usage.input_tokens, Some(20));
    assert_eq!(gem.stats().usage.output_tokens, Some(30));
    assert_eq!(gem.stats().usage.total_tokens, Some(50));
}

#[test]
fn failover_cooldown_respects_retry_after_bounds_and_clears_on_success() {
    let policy = CooldownPolicy {
        rate_limit_cooldown: Duration::from_secs(30),
        server_error_cooldown: Duration::from_secs(15),
        min_retry_after: Duration::from_secs(2),
        max_retry_after: Duration::from_secs(60),
        server_error_threshold: 1,
        server_error_window: Duration::from_secs(60),
    };
    let tracker = CooldownTracker::new(policy);
    let t0 = Instant::now();

    // Bounded Retry-After (clamped up to min)
    let d1 = tracker.record_failure("u1", 429, Some("0"), t0);
    assert_eq!(d1, Duration::from_secs(2));
    assert!(tracker.is_model_cooling_down("u1", None, t0 + Duration::from_secs(1)));
    assert!(!tracker.is_model_cooling_down("u1", None, t0 + Duration::from_secs(3)));

    // Bounded Retry-After (clamped down to max)
    let d2 = tracker.record_failure("u2", 429, Some("9999"), t0);
    assert_eq!(d2, Duration::from_secs(60));
    assert!(tracker.is_model_cooling_down("u2", None, t0 + Duration::from_secs(59)));

    // 529 uses rate_limit_cooldown when no Retry-After
    let d3 = tracker.record_failure("u3", 529, None, t0);
    assert_eq!(d3, Duration::from_secs(30));

    // 503 uses server_error_cooldown
    let d4 = tracker.record_failure("u4", 503, None, t0);
    assert_eq!(d4, Duration::from_secs(15));

    // Success clears cooldown
    tracker.record_success("u4");
    assert!(!tracker.is_cooling_down("u4", t0));
}

#[test]
fn aws_bedrock_sigv4_matches_reference_derivation() {
    let timestamp = UNIX_EPOCH + Duration::from_secs(1_735_099_200); // 2024-12-25T04:00:00Z
    let (amz_date, date_stamp) = format_amz_datetime(timestamp);
    assert_eq!(amz_date, "20241225T040000Z");
    assert_eq!(date_stamp, "20241225");

    let creds = BedrockCredentials::new(
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "us-east-1",
    )
    .with_session_token("session-tok-abc");

    let url = url::Url::parse(
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-5-sonnet/invoke",
    )
    .unwrap();
    let body = br#"{"anthropic_version":"bedrock-2023-05-31","max_tokens":64}"#;
    let mut extra = BTreeMap::new();
    extra.insert("content-type".to_string(), "application/json".to_string());

    let signed = sign_bedrock_request(&creds, "POST", &url, &extra, body, timestamp).unwrap();
    let header_map: BTreeMap<String, String> = signed.into_iter().collect();

    assert_eq!(header_map.get("x-amz-date").unwrap(), "20241225T040000Z");
    assert_eq!(
        header_map.get("x-amz-security-token").unwrap(),
        "session-tok-abc"
    );

    // Independently derive expected SigV4 signature
    let sha_hex = |data: &[u8]| hex::encode(Sha256::digest(data));
    let hmac = |key: &[u8], data: &[u8]| -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    };
    let payload_hash = sha_hex(body);
    assert_eq!(
        header_map.get("x-amz-content-sha256").unwrap(),
        &payload_hash
    );

    let canonical_headers = format!(
        "content-type:application/json\nhost:bedrock-runtime.us-east-1.amazonaws.com\nx-amz-content-sha256:{payload_hash}\nx-amz-date:20241225T040000Z\nx-amz-security-token:session-tok-abc\n"
    );
    let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
    let canonical_request = format!(
        "POST\n/model/anthropic.claude-3-5-sonnet/invoke\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = "20241225/us-east-1/bedrock/aws4_request";
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n20241225T040000Z\n{scope}\n{}",
        sha_hex(canonical_request.as_bytes())
    );
    let k_date = hmac(b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", b"20241225");
    let k_region = hmac(&k_date, b"us-east-1");
    let k_service = hmac(&k_region, b"bedrock");
    let k_signing = hmac(&k_service, b"aws4_request");
    let expected_sig = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));

    let expected_auth = format!(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/{scope}, SignedHeaders={signed_headers}, Signature={expected_sig}"
    );
    assert_eq!(header_map.get("authorization").unwrap(), &expected_auth);

    // Ensure Debug redacts all secrets
    let dbg = format!("{creds:?}");
    assert!(!dbg.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!dbg.contains("wJalrXUtnFEMI"));
    assert!(!dbg.contains("session-tok-abc"));
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn cloudflare_ai_gateway_and_vertex_auth_helpers() {
    let cf = CloudflareAiGatewayAuth::new("cf-gw-secret-token").with_provider_key(
        "sk-proj-provider-secret",
        CloudflareProviderAuthHeader::XApiKey,
    );
    let (headers, secrets) = cf.build_headers().unwrap();
    let map: BTreeMap<String, String> = headers.into_iter().collect();
    assert_eq!(
        map.get("cf-aig-authorization").unwrap(),
        "Bearer cf-gw-secret-token"
    );
    assert_eq!(map.get("x-api-key").unwrap(), "sk-proj-provider-secret");
    assert_eq!(secrets.len(), 2);

    let dbg = format!("{cf:?}");
    assert!(!dbg.contains("cf-gw-secret-token"));
    assert!(!dbg.contains("sk-proj-provider-secret"));

    let vertex = StaticVertexTokenProvider::new("ya29-vertex-scoped-token");
    assert_eq!(
        vertex.access_token().await.unwrap(),
        "ya29-vertex-scoped-token"
    );
    let empty_vertex = StaticVertexTokenProvider::new("   ");
    assert!(empty_vertex.access_token().await.is_err());

    // Silence unused import warning on SystemTime
    let _ = SystemTime::now();
}

#[test]
fn translation_conversions_and_oauth_hard_rejection() {
    // OpenAI -> Anthropic request
    let openai_req = json!({
        "model": "claude-sonnet-4",
        "messages": [
            { "role": "system", "content": "Be brief." },
            { "role": "user", "content": "Hello" }
        ],
        "temperature": 0.2,
        "max_tokens": 256,
        "stop": ["DONE"]
    });
    let anth_req = translate_request(
        ApiDialect::OpenAiChat,
        ApiDialect::AnthropicMessages,
        &openai_req,
        None,
    )
    .unwrap();
    assert_eq!(anth_req["system"], "Be brief.");
    assert_eq!(anth_req["messages"][0]["role"], "user");
    assert_eq!(anth_req["messages"][0]["content"], "Hello");
    assert_eq!(anth_req["max_tokens"], 256);
    assert_eq!(anth_req["stop_sequences"], json!(["DONE"]));

    // Anthropic -> OpenAI response
    let anth_resp = json!({
        "id": "msg_1",
        "model": "claude-sonnet-4",
        "content": [{ "type": "text", "text": "Hi there!" }],
        "stop_reason": "end_turn",
        "usage": { "input_tokens": 10, "output_tokens": 5 }
    });
    let openai_resp = translate_response(
        ApiDialect::AnthropicMessages,
        ApiDialect::OpenAiChat,
        &anth_resp,
        None,
    )
    .unwrap();
    assert_eq!(openai_resp["choices"][0]["message"]["content"], "Hi there!");
    assert_eq!(openai_resp["choices"][0]["finish_reason"], "stop");
    assert_eq!(openai_resp["usage"]["prompt_tokens"], 10);
    assert_eq!(openai_resp["usage"]["completion_tokens"], 5);
    assert_eq!(openai_resp["usage"]["total_tokens"], 15);

    // OpenAI -> Gemini request
    let gem_req = translate_request(
        ApiDialect::OpenAiChat,
        ApiDialect::GeminiGenerateContent,
        &openai_req,
        None,
    )
    .unwrap();
    assert_eq!(
        gem_req["systemInstruction"]["parts"][0]["text"],
        "Be brief."
    );
    assert_eq!(gem_req["contents"][0]["role"], "user");
    assert_eq!(gem_req["contents"][0]["parts"][0]["text"], "Hello");
    assert_eq!(gem_req["generationConfig"]["maxOutputTokens"], 256);

    // Gemini -> OpenAI response
    let gem_resp = json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "Gemini reply" }] },
            "finishReason": "MAX_TOKENS"
        }],
        "usageMetadata": { "promptTokenCount": 8, "candidatesTokenCount": 16, "totalTokenCount": 24 }
    });
    let back_to_openai = translate_response(
        ApiDialect::GeminiGenerateContent,
        ApiDialect::OpenAiChat,
        &gem_resp,
        Some("gemini-2.0-flash"),
    )
    .unwrap();
    assert_eq!(
        back_to_openai["choices"][0]["message"]["content"],
        "Gemini reply"
    );
    assert_eq!(back_to_openai["choices"][0]["finish_reason"], "length");
    assert_eq!(back_to_openai["usage"]["total_tokens"], 24);

    // Guard: opt_in must be true
    let track_a = sample_upstream(
        "openai-key",
        ProviderKind::OpenAi,
        Track::DirectHttp,
        CredentialKind::ApiKey,
    );
    assert!(check_translation_allowed(&track_a, true).is_ok());
    assert!(matches!(
        check_translation_allowed(&track_a, false),
        Err(ProxyError::TranslationRejected { .. })
    ));

    // Guard: Track B / OAuth target MUST be hard-rejected
    let track_b = sample_upstream(
        "openai-oauth",
        ProviderKind::OpenAi,
        Track::OAuthOfficialSdkCli,
        CredentialKind::OAuth,
    );
    assert!(matches!(
        check_translation_allowed(&track_b, true),
        Err(ProxyError::TranslationRejected { .. })
    ));

    // Guard: DirectHttp with AiCloudSso target rejected for translation
    let sso = sample_upstream(
        "bedrock-sso",
        ProviderKind::Bedrock,
        Track::DirectHttp,
        CredentialKind::AiCloudSso,
    );
    assert!(matches!(
        check_translation_allowed(&sso, true),
        Err(ProxyError::TranslationRejected { .. })
    ));
}

#[tokio::test]
async fn proxy_disables_http_redirects() {
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|| async { Redirect::temporary("http://169.254.169.254/latest/meta-data/") }),
        )
        .route("/should-not-hit", post(|| async { StatusCode::OK }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let cfg = GatewayConfig {
        upstreams: vec![UpstreamConfig {
            name: "redirect-mock".to_string(),
            provider: ProviderKind::OpenAi,
            track: Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            auth_mode: Some("api_key".to_string()),
            api_key: Some("sk-proj-redirect-test-key".to_string()),
            base_url: Some(format!("http://{addr}")),
            headers: BTreeMap::new(),
            enabled: true,
        }],
        allow_local_upstreams_for_tests: true,
        ..Default::default()
    };

    let proxy = DirectHttpProxy::new(Arc::new(cfg), None).unwrap();
    let resp = proxy
        .forward(ProxyRequest {
            method: axum::http::Method::POST,
            path: "/v1/chat/completions".to_string(),
            query: None,
            headers: axum::http::HeaderMap::new(),
            body: Bytes::from(serde_json::to_vec(&json!({"model": "gpt-4o-mini"})).unwrap()),
            source_dialect: Some(ApiDialect::OpenAiChat),
            preferred_providers: vec![ProviderKind::OpenAi],
            translate_opt_in: false,
        })
        .await
        .unwrap();

    // Returned the 307 redirect status instead of following it
    assert_eq!(resp.status, StatusCode::TEMPORARY_REDIRECT);
    let _ = Value::Null;
    server.abort();
}

#[test]
fn h1_gemini_path_and_model_validation_blocks_traversal_and_injection() {
    use gateway_proxy::{build_upstream_url, validate_gemini_model_id, validate_gemini_model_path};

    assert!(validate_gemini_model_id("gemini-2.0-flash").is_ok());
    assert!(validate_gemini_model_path("gemini-2.0-flash:generateContent").is_ok());
    assert!(validate_gemini_model_path("gemini-2.5-pro_exp:streamGenerateContent").is_ok());
    assert!(validate_gemini_model_path("gemini-2.0-flash:countTokens").is_ok());

    for bad in [
        "gemini-2.0-flash:unknownAction",
        "../admin:generateContent",
        "gemini-2.0-flash%2f..:generateContent",
        "gemini-2.0-flash\\evil:generateContent",
        "gemini-2.0-flash?key=abc:generateContent",
        "gemini-2.0-flash#frag:generateContent",
        "models/gemini-2.0-flash:generateContent",
        "gemini 2.0:generateContent",
        "gemini-2.0-flash",
    ] {
        assert!(
            validate_gemini_model_path(bad).is_err(),
            "expected rejection for Gemini path {bad}"
        );
    }

    let upstream = sample_upstream(
        "gem",
        ProviderKind::Gemini,
        Track::DirectHttp,
        CredentialKind::ApiKey,
    );
    assert!(build_upstream_url(
        &upstream,
        "/v1beta/models/gemini-2.0-flash:generateContent",
        Some("alt=sse&ignored=1")
    )
    .is_ok());
    let built = build_upstream_url(
        &upstream,
        "/v1beta/models/gemini-2.0-flash:generateContent",
        Some("alt=sse&ignored=1"),
    )
    .unwrap();
    assert_eq!(built.query(), Some("alt=sse"));
}

#[test]
fn h2_query_string_rejects_oauth_and_api_keys_even_encoded() {
    use gateway_proxy::build_upstream_url;

    let upstream = sample_upstream(
        "gem",
        ProviderKind::Gemini,
        Track::DirectHttp,
        CredentialKind::ApiKey,
    );
    for bad_q in [
        "key=AIzaSy1234567890",
        "api_key=sk-proj-1234",
        "alt=sk-ant-oat01-abcdef",
        "alt=aisg_secret_token",
        "alt=ya29.a0AfH6SM",
        "access_token=foo",
    ] {
        let err = build_upstream_url(
            &upstream,
            "/v1beta/models/gemini-2.0-flash:generateContent",
            Some(bad_q),
        )
        .expect_err(&format!("expected rejection for query {bad_q}"));
        assert!(
            matches!(err, ProxyError::Guard(_)),
            "expected Guard error for {bad_q}, got {err:?}"
        );
    }
}

#[test]
fn m1_body_inspection_rejects_bom_duplicates_nesting_and_extracts_models_array() {
    use gateway_proxy::inspect_request_body_json;

    // BOM rejected
    let bom = b"\xEF\xBB\xBF{\"model\":\"gpt-4o-mini\"}";
    assert!(inspect_request_body_json(bom).is_err());

    // Duplicate `model` key rejected
    let dup = br#"{"model":"gpt-4o-mini","model":"moonshot-v1-8k"}"#;
    assert!(inspect_request_body_json(dup).is_err());

    // Excessive nesting rejected
    let nested = format!("{}{}", "{".repeat(80), "}".repeat(80));
    assert!(inspect_request_body_json(nested.as_bytes()).is_err());

    // Valid body extracts both `model` and `models[]`
    let ok = br#"{"model":"gpt-4o-mini","models":["a","kimi-k2"]}"#;
    let info = inspect_request_body_json(ok).unwrap();
    assert_eq!(info.model.as_deref(), Some("gpt-4o-mini"));
    assert_eq!(info.models, vec!["a", "kimi-k2"]);
}

#[tokio::test]
async fn m2_cloud_auth_rejects_non_google_vertex_tokens_and_oauth_cf_keys() {
    for token in [
        "sk-ant-oat01-wrong-vendor",
        "x sk-ant-oat01-abc",
        "Bearer aisg_pool_token",
    ] {
        let bad_vertex = StaticVertexTokenProvider::new(token);
        assert!(bad_vertex.access_token().await.is_err(), "{token}");
    }
    for token in ["aisg_pool_token", "Bearer ya29.abc", "aisg%5Fpool"] {
        let bad_cf = CloudflareAiGatewayAuth::new(token);
        assert!(bad_cf.build_headers().is_err(), "{token}");
    }

    let bad_cf = CloudflareAiGatewayAuth::new("cf-gw-token").with_provider_key(
        "aisg_should_be_rejected",
        CloudflareProviderAuthHeader::AuthorizationBearer,
    );
    assert!(bad_cf.build_headers().is_err());
}

#[test]
fn m3_ssrf_blocks_link_local_metadata_nat64_6to4_teredo_and_public_http_local() {
    use gateway_proxy::is_blocked_ip;
    use std::net::IpAddr;

    for ip_str in [
        "169.254.1.1",
        "168.63.129.16",
        "169.254.170.2",
        "fe80::1",
        "fd00:ec2::23",
        "fd20:ce::254",
        "64:ff9b::169.254.169.254",
        "2002:a9fe:a9fe::1",
        "2001:0000:a9fe:a9fe:0000:0000:0000:0000",
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_blocked_ip(ip), "expected blocked IP {ip_str}");
    }

    assert!(validate_upstream_url("http://instance-data.ec2.internal/", true).is_err());
    // LocalLlm/Basalt plain http:// only allowed for loopback/RFC1918/ULA, NOT public hosts.
    assert!(validate_upstream_url("http://8.8.8.8:8080/v1/chat/completions", true).is_err());
    assert!(validate_upstream_url("http://10.0.0.5:8080/v1/chat/completions", true).is_ok());
    assert!(validate_upstream_url("http://192.168.1.2:8080/v1/chat/completions", true).is_ok());
    assert!(validate_upstream_url("http://[fd00::1]:8080/v1/chat/completions", true).is_ok());
}

#[test]
fn m5_failover_requires_multiple_5xx_never_empties_pool_and_scopes_429_by_model() {
    let tracker = CooldownTracker::new(CooldownPolicy {
        rate_limit_cooldown: Duration::from_secs(30),
        server_error_cooldown: Duration::from_secs(15),
        min_retry_after: Duration::from_secs(1),
        max_retry_after: Duration::from_secs(60),
        server_error_threshold: 3,
        server_error_window: Duration::from_secs(60),
    });
    let t0 = Instant::now();

    // First two 503s do NOT cool down the upstream.
    assert_eq!(tracker.record_failure("u1", 503, None, t0), Duration::ZERO);
    assert!(!tracker.is_cooling_down("u1", t0));
    assert_eq!(tracker.record_failure("u1", 503, None, t0), Duration::ZERO);
    assert!(!tracker.is_cooling_down("u1", t0));
    // Third 503 within window cools it down.
    assert_eq!(
        tracker.record_failure("u1", 503, None, t0),
        Duration::from_secs(15)
    );
    assert!(tracker.is_cooling_down("u1", t0));

    // 429 is scoped per (upstream, model).
    tracker.record_failure_for_model("u2", Some("model-a"), 429, Some("20"), t0);
    assert!(tracker.is_model_cooling_down("u2", Some("model-a"), t0));
    assert!(!tracker.is_model_cooling_down("u2", Some("model-b"), t0));

    // Never cools down the last remaining upstream in a candidate set.
    let single = sample_upstream(
        "u1",
        ProviderKind::OpenAi,
        Track::DirectHttp,
        CredentialKind::ApiKey,
    );
    let refs = [&single];
    let selected = tracker.select_candidates_for_model(&refs, Some("model-a"), t0);
    assert_eq!(selected.len(), 1);
}

#[test]
fn m7_l3_l5_headers_force_identity_strip_org_project_and_mark_auth_sensitive() {
    use gateway_proxy::build_upstream_headers;

    let mut caller = axum::http::HeaderMap::new();
    caller.insert("accept-encoding", "gzip, br".parse().unwrap());
    caller.insert("openai-organization", "org-spoof".parse().unwrap());
    caller.insert("openai-project", "proj-spoof".parse().unwrap());

    let upstream = sample_upstream(
        "oai",
        ProviderKind::OpenAi,
        Track::DirectHttp,
        CredentialKind::ApiKey,
    );
    let headers = build_upstream_headers(&caller, &upstream).unwrap();
    assert_eq!(headers.get("accept-encoding").unwrap(), "identity");
    assert!(headers.get("openai-organization").is_none());
    assert!(headers.get("openai-project").is_none());
    assert!(headers.get("authorization").unwrap().is_sensitive());

    // Invalid API key HeaderValue MUST return Err rather than silently omitting auth header.
    let mut bad_upstream = upstream.clone();
    bad_upstream.api_key = Some("sk-proj-bad\r\nheader".to_string());
    assert!(build_upstream_headers(&caller, &bad_upstream).is_err());
}

#[test]
fn m8_sse_inspector_handles_response_failed_string_error_cr_only_and_oversized() {
    let mut insp = SseInspector::new();

    // CR-only framing with response.failed
    let (e1, _) =
        insp.push_chunk(b"event: response.failed\rdata: {\"type\":\"response.failed\"}\r\r");
    assert_eq!(e1, 1);

    // String-typed error payload
    let (e2, _) = insp.push_chunk(b"data: {\"error\":\"something broke\"}\n\n");
    assert_eq!(e2, 1);

    // Oversized error event (> 64 KiB)
    let big = format!("data: {{\"error\":\"{}\"}}\n\n", "x".repeat(70 * 1024));
    let (e3, _) = insp.push_chunk(big.as_bytes());
    assert_eq!(e3, 1);
}

#[test]
fn l2_translation_rejects_stream_tools_images_and_safety_settings() {
    for payload in [
        json!({"model": "claude-sonnet-4", "stream": true, "messages": [{"role": "user", "content": "hi"}]}),
        json!({"model": "claude-sonnet-4", "tools": [{"name": "fn"}], "messages": [{"role": "user", "content": "hi"}]}),
        json!({"model": "claude-sonnet-4", "safetySettings": [], "messages": [{"role": "user", "content": "hi"}]}),
        json!({"model": "claude-sonnet-4", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}]}]}),
    ] {
        let err = translate_request(
            ApiDialect::OpenAiChat,
            ApiDialect::AnthropicMessages,
            &payload,
            None,
        )
        .expect_err("expected unsupported translation field rejection");
        assert!(matches!(err, ProxyError::TranslationFailed(_)));
    }
}

#[tokio::test]
async fn r2_cloud_sign_in_reaches_the_upstream_but_not_the_client() {
    use std::sync::Mutex;

    use axum::http::{HeaderMap, Method};
    use futures_util::StreamExt;
    use gateway_proxy::{CloudAuthHook, ProxyResponseBody, HEADER_GATEWAY_UPSTREAM};

    const BODY: &str = r#"{"model":"m"}"#;

    // The upstream repeats all headers that it gets.
    let seen = Arc::new(Mutex::new(Vec::<HeaderMap>::new()));
    let log = Arc::clone(&seen);
    let app = Router::new().fallback(move |headers: HeaderMap| {
        log.lock().unwrap().push(headers.clone());
        async move { format!("{headers:?}") }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let aws = BedrockCredentials::new("AKIAIOSFODNN7EXAMPLE", "aws-secret-key", "us-east-1")
        .with_session_token("session-token-0123456789");
    let cloudflare = CloudflareAiGatewayAuth::new("cf-gateway-token-0123456789").with_provider_key(
        "provider-key-0123456789",
        CloudflareProviderAuthHeader::XApiKey,
    );
    let vertex = Arc::new(StaticVertexTokenProvider::new(
        "ya29.vertex-token-0123456789",
    ));
    let hooks = BTreeMap::from([
        ("aws".to_string(), CloudAuthHook::Bedrock(aws.clone())),
        ("vertex".to_string(), CloudAuthHook::VertexAi(vertex)),
        (
            "cf".to_string(),
            CloudAuthHook::CloudflareAiGateway(cloudflare.clone()),
        ),
        // This hook is for another provider than its upstream.
        (
            "wrong".to_string(),
            CloudAuthHook::CloudflareAiGateway(cloudflare),
        ),
    ]);
    let upstreams = [
        ("aws", ProviderKind::Bedrock),
        ("vertex", ProviderKind::VertexAi),
        ("cf", ProviderKind::CloudflareAiGateway),
        ("wrong", ProviderKind::VertexAi),
    ]
    .map(|(name, provider)| UpstreamConfig {
        api_key: None,
        base_url: Some(base_url.clone()),
        ..sample_upstream(
            name,
            provider,
            Track::DirectHttp,
            CredentialKind::AiCloudSso,
        )
    });
    let config = GatewayConfig {
        upstreams: upstreams.to_vec(),
        allow_upstream_pinning: true,
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    };
    let proxy = DirectHttpProxy::new(Arc::new(config), None)
        .unwrap()
        .with_cloud_auth(hooks);
    let send = |name: &'static str| {
        proxy.forward(ProxyRequest {
            method: Method::POST,
            path: "/v1/chat/completions".to_string(),
            query: None,
            headers: HeaderMap::from_iter([(
                HEADER_GATEWAY_UPSTREAM.parse().unwrap(),
                name.parse().unwrap(),
            )]),
            body: Bytes::from(BODY),
            source_dialect: Some(ApiDialect::OpenAiChat),
            preferred_providers: vec![ProviderKind::OpenAi],
            translate_opt_in: false,
        })
    };

    let start = SystemTime::now();
    for (name, header, secrets) in [
        (
            "aws",
            "x-amz-security-token",
            &["AKIAIOSFODNN7EXAMPLE", "session-token-0123456789"][..],
        ),
        ("vertex", "authorization", &["ya29.vertex-token-0123456789"]),
        (
            "cf",
            "cf-aig-authorization",
            &["cf-gateway-token-0123456789", "provider-key-0123456789"],
        ),
    ] {
        let response = send(name).await.unwrap();
        assert_eq!(response.status, StatusCode::OK, "{name}");
        let ProxyResponseBody::Streaming(mut stream) = response.body else {
            panic!("{name} must stream");
        };
        let mut body = Vec::new();
        while let Some(part) = stream.next().await {
            body.extend_from_slice(&part.unwrap());
        }
        let body = String::from_utf8(body).unwrap();
        let sent = format!("{:?}", seen.lock().unwrap().last().unwrap());
        assert!(sent.contains(header), "{name}: {sent}");
        assert!(body.contains("[REDACTED]"), "{name}: {body}");
        for secret in secrets {
            assert!(sent.contains(secret), "{name}: {sent}");
            assert!(!body.contains(secret), "{name}: {body}");
        }
    }

    // The signature covers the request as the upstream got it.
    let got = seen.lock().unwrap()[0]["authorization"].clone();
    let url = url::Url::parse(&format!("{base_url}/v1/chat/completions")).unwrap();
    let content_type =
        BTreeMap::from([("content-type".to_string(), "application/json".to_string())]);
    let is_valid = (0..60).any(|seconds| {
        let time = start + Duration::from_secs(seconds);
        sign_bedrock_request(&aws, "POST", &url, &content_type, BODY.as_bytes(), time)
            .unwrap()
            .iter()
            .any(|(name, value)| name == "authorization" && got == value.as_str())
    });
    assert!(is_valid, "{got:?}");

    let error = send("wrong").await.err().unwrap();
    assert!(matches!(error, ProxyError::CloudAuth(_)), "{error}");
    assert_eq!(error.status_code(), StatusCode::BAD_GATEWAY);
    assert_eq!(seen.lock().unwrap().len(), 3);
}

/// The order of the keys in a JSON object has no meaning. A step before the gateway can change it, for
/// example one that shortens long chats and writes the keys in alphabetical order.
#[tokio::test]
async fn key_order_of_a_request_has_no_meaning() {
    use std::sync::Mutex;

    use axum::http::header::CONTENT_TYPE;
    use axum::http::{HeaderMap, Method};

    // One answer that is valid in each dialect.
    const ANSWER: &str = r#"{"id":"r","model":"m",
        "choices":[{"index":0,"message":{"role":"assistant","content":"a"},"finish_reason":"stop"}],
        "content":[{"type":"text","text":"a"}],"stop_reason":"end_turn",
        "candidates":[{"content":{"parts":[{"text":"a"}]},"finishReason":"STOP"}]}"#;

    // The upstream keeps each body that it gets.
    let seen = Arc::new(Mutex::new(Vec::<Bytes>::new()));
    let log = Arc::clone(&seen);
    let app = Router::new().fallback(move |body: Bytes| {
        log.lock().unwrap().push(body);
        async { ([(CONTENT_TYPE, "application/json")], ANSWER) }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let upstreams = [
        ("openai", ProviderKind::OpenAi),
        ("anthropic", ProviderKind::Anthropic),
        ("gemini", ProviderKind::Gemini),
    ]
    .map(|(name, provider)| UpstreamConfig {
        api_key: Some("opaque-gateway-key-1234567890".to_string()),
        base_url: Some(base_url.clone()),
        ..sample_upstream(name, provider, Track::DirectHttp, CredentialKind::ApiKey)
    });
    let config = GatewayConfig {
        upstreams: upstreams.to_vec(),
        allow_local_upstreams_for_tests: true,
        ..GatewayConfig::default()
    };
    let proxy = DirectHttpProxy::new(Arc::new(config), None).unwrap();

    // So long that `model` is far from the start of the body in one of the orders.
    let text = "a".repeat(64 * 1024);
    let messages = format!(r#"[{{"role":"user","content":"{text}"}}]"#);
    let chat = [
        ("model", r#""gemini-x""#),
        ("messages", messages.as_str()),
        ("max_tokens", "16"),
        ("temperature", "0.5"),
    ];
    let contents = format!(r#"[{{"role":"user","parts":[{{"text":"{text}"}}]}}]"#);
    let gemini = [
        ("project", r#""p""#),
        ("contents", contents.as_str()),
        ("generationConfig", r#"{"maxOutputTokens":16}"#),
    ];
    let generate = "/v1beta/models/gemini-x:generateContent";
    use ApiDialect::{AnthropicMessages, GeminiGenerateContent, OpenAiChat};
    use ProviderKind::{Anthropic, Gemini, OpenAi};
    for (path, fields, dialect, provider, is_translated) in [
        ("/v1/chat/completions", &chat[..], OpenAiChat, OpenAi, false),
        (
            "/v1/messages",
            &chat[..],
            AnthropicMessages,
            Anthropic,
            false,
        ),
        (generate, &gemini[..], GeminiGenerateContent, Gemini, false),
        (
            "/v1/chat/completions",
            &chat[..],
            OpenAiChat,
            Anthropic,
            true,
        ),
        ("/v1/chat/completions", &chat[..], OpenAiChat, Gemini, true),
    ] {
        let mut reversed = fields.to_vec();
        reversed.reverse();
        let mut sorted = fields.to_vec();
        sorted.sort_unstable();
        let mut first_translation = None;
        for fields in [fields.to_vec(), reversed, sorted] {
            let fields: Vec<_> = fields
                .iter()
                .map(|(key, value)| format!(r#""{key}":{value}"#))
                .collect();
            let body = Bytes::from(format!("{{{}}}", fields.join(",")));
            let response = proxy
                .forward(ProxyRequest {
                    method: Method::POST,
                    path: path.to_string(),
                    query: None,
                    headers: HeaderMap::new(),
                    body: body.clone(),
                    source_dialect: Some(dialect),
                    preferred_providers: vec![provider],
                    translate_opt_in: is_translated,
                })
                .await
                .unwrap();
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.model.as_deref(), Some("gemini-x"));
            let sent = seen.lock().unwrap().pop().unwrap();
            if is_translated {
                assert_ne!(sent, body);
                assert_eq!(&sent, first_translation.get_or_insert(sent.clone()));
            } else {
                // Each byte stays, and so does the order.
                assert_eq!(sent, body);
            }
        }
    }
}
