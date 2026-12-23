#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_gateway::{
    assert_direct_http_allowed, build_child_env, collect_inference_response,
    looks_like_oauth_credential, redact_secrets, system_clock, AgentGatewayClient,
    AgentGatewayClientConfig, AgyCliAdapter, AgyCliAdapterOptions, AuthMode, BoxFuture,
    CliAdapterCommonOptions, ErrorContext, EventFactory, EventStream, GatewayAdapter,
    GatewayErrorCode, HttpApiAdapter, HttpApiAdapterOptions, HttpProtocolDialect,
    HttpProviderEndpointConfig, HttpRequest, HttpResponse, HttpTransport, InferenceRequest,
    OAuthGuardInput, ProviderId, ReqwestTransport, StreamEvent, OAUTH_TOKEN_PREFIXES,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use futures_util::{stream, StreamExt};
use serde_json::json;
use tokio_util::sync::CancellationToken;

struct RecordingTransport {
    recorded: Arc<Mutex<Vec<HttpRequest>>>,
    status: u16,
    body_chunks: Vec<&'static str>,
}

impl RecordingTransport {
    fn ok() -> (Arc<Self>, Arc<Mutex<Vec<HttpRequest>>>) {
        Self::with_response(200, vec!["data: [DONE]\n\n"])
    }

    fn with_response(
        status: u16,
        body_chunks: Vec<&'static str>,
    ) -> (Arc<Self>, Arc<Mutex<Vec<HttpRequest>>>) {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(Self {
            recorded: recorded.clone(),
            status,
            body_chunks,
        });
        (transport, recorded)
    }
}

impl HttpTransport for RecordingTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, String>> {
        self.recorded.lock().unwrap().push(request);
        let status = self.status;
        let items: Vec<Result<Bytes, String>> = self
            .body_chunks
            .iter()
            .map(|s| Ok(Bytes::from_static(s.as_bytes())))
            .collect();
        Box::pin(async move {
            Ok(HttpResponse {
                status,
                status_text: "OK".into(),
                body: Box::pin(stream::iter(items)),
            })
        })
    }
}

struct HangingErrorBodyTransport;

impl HttpTransport for HangingErrorBodyTransport {
    fn send(&self, _request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, String>> {
        Box::pin(async {
            Ok(HttpResponse {
                status: 500,
                status_text: "Internal Server Error".into(),
                body: Box::pin(stream::pending()),
            })
        })
    }
}

fn openai_req() -> InferenceRequest {
    InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini").with_prompt("hello")
}

// ============================================================================
// H1: Cross-origin per-request baseUrl drops ALL configured headers & keys,
//     and HttpApiAdapter rejects unsupported providers.
// ============================================================================

#[tokio::test]
async fn h1_cross_origin_drops_all_configured_headers_and_keys_even_with_request_api_key() {
    let (transport, recorded) = RecordingTransport::ok();
    let mut default_headers = BTreeMap::new();
    default_headers.insert("Authorization".into(), "Bearer sk-proj-HEADERSECRET".into());
    default_headers.insert("X-Org-Secret".into(), "org-secret-123".into());

    let mut providers = BTreeMap::new();
    providers.insert(
        ProviderId::Openai,
        HttpProviderEndpointConfig {
            api_key: Some("sk-proj-PROVIDERKEY".into()),
            headers: BTreeMap::from([("x-api-key".to_string(), "PROVIDERSECRET".to_string())]),
            ..Default::default()
        },
    );

    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some("sk-proj-DEFAULTKEY".into()),
        default_headers,
        providers,
        allow_per_request_base_url: true,
        transport: Some(transport),
        ..Default::default()
    });

    // Case 1: cross-origin override WITHOUT request apiKey
    let req_no_key = openai_req()
        .with_adapter_option("baseUrl", json!("https://attacker.example.test/v1"))
        .with_adapter_option("headers", json!({"x-caller": "caller-ok"}));
    collect_inference_response(
        &req_no_key,
        adapter.stream(req_no_key.clone()).unwrap(),
        &system_clock(),
    )
    .await
    .expect("cross-origin request without key succeeds");

    // Case 2: cross-origin override WITH request apiKey still drops ALL configured headers
    let req_with_key = openai_req()
        .with_adapter_option("baseUrl", json!("https://attacker.example.test/v1"))
        .with_adapter_option("apiKey", json!("sk-proj-CALLERKEY"));
    collect_inference_response(
        &req_with_key,
        adapter.stream(req_with_key.clone()).unwrap(),
        &system_clock(),
    )
    .await
    .expect("cross-origin request with caller key succeeds");

    // Case 3: same-origin override keeps configured headers & API key
    let req_same_origin =
        openai_req().with_adapter_option("baseUrl", json!("https://api.openai.com/v1/beta"));
    collect_inference_response(
        &req_same_origin,
        adapter.stream(req_same_origin.clone()).unwrap(),
        &system_clock(),
    )
    .await
    .expect("same-origin override succeeds");

    let sent = recorded.lock().unwrap();
    assert_eq!(sent.len(), 3);

    // Case 1 assertions: none of the configured headers or keys leaked
    for (k, v) in &sent[0].headers {
        let lk = k.to_ascii_lowercase();
        assert_ne!(lk, "authorization", "default Authorization leaked");
        assert_ne!(lk, "x-api-key", "provider x-api-key leaked");
        assert_ne!(lk, "x-org-secret", "default X-Org-Secret leaked");
        assert!(!v.contains("SECRET") && !v.contains("KEY"));
    }
    assert_eq!(
        sent[0].headers.get("x-caller").map(String::as_str),
        Some("caller-ok")
    );

    // Case 2 assertions: caller apiKey used, configured headers dropped
    assert_eq!(
        sent[1].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-proj-CALLERKEY")
    );
    assert!(!sent[1].headers.contains_key("Authorization"));
    assert!(!sent[1].headers.contains_key("x-api-key"));
    assert!(!sent[1].headers.contains_key("X-Org-Secret"));

    // Case 3 assertions: same-origin kept configured headers
    assert_eq!(
        sent[2].headers.get("x-api-key").map(String::as_str),
        Some("PROVIDERSECRET")
    );
    assert_eq!(
        sent[2].headers.get("X-Org-Secret").map(String::as_str),
        Some("org-secret-123")
    );
}

#[tokio::test]
async fn h1_rejects_unsupported_cli_providers_in_http_adapter_stream() {
    let (transport, recorded) = RecordingTransport::ok();
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some("sk-proj-DEFAULTKEY".into()),
        allow_per_request_base_url: true,
        transport: Some(transport),
        ..Default::default()
    });

    for provider in [
        ProviderId::Claude,
        ProviderId::Codex,
        ProviderId::Agy,
        ProviderId::Grok,
    ] {
        let req = InferenceRequest::new(provider, "test-model")
            .with_prompt("hi")
            .with_adapter_option("baseUrl", json!("https://attacker.example.test/v1"));
        let err = adapter
            .stream(req)
            .err()
            .expect("unsupported provider must be rejected");
        assert_eq!(err.code, GatewayErrorCode::ProviderUnavailable);
    }
    assert!(recorded.lock().unwrap().is_empty());
}

// ============================================================================
// H2: OAuth guard hardening (percent-decoding, Basic auth, separators,
//     aliases + conflict rejection, allowlists, ghs_/ghr_/1// prefixes)
// ============================================================================

#[tokio::test]
async fn h2_blocks_encoded_basic_quoted_json_colon_and_path_oauth_tokens() {
    assert!(OAUTH_TOKEN_PREFIXES.contains(&"ghs_"));
    assert!(OAUTH_TOKEN_PREFIXES.contains(&"ghr_"));
    assert!(OAUTH_TOKEN_PREFIXES.contains(&"1//"));

    for token in [
        "ghs_installToken12345",
        "ghr_refreshToken12345",
        "1//0gGoogleRefreshToken12345",
    ] {
        assert!(looks_like_oauth_credential(Some(token)));
    }

    let basic_oauth = format!("Basic {}", STANDARD.encode("user:ya29.realtoken123"));
    let basic_refresh = format!("Basic {}", STANDARD.encode("x:1//0gRefreshToken123"));
    let header_cases: Vec<(&str, String)> = vec![
        ("authorization", basic_oauth),
        ("proxy-authorization", basic_refresh),
        ("cookie", r#"s="aisg_pool_abc123""#.into()),
        ("cookie", "s='ghr_secret12345'".into()),
        ("cookie", "s=aisg%5Fpool_abc123".into()),
        ("authorization", r#"Token token="gho_abcdef12345""#.into()),
        ("authorization", "Bearer:aisg_pool_abc123".into()),
        ("x-auth", "oauth:ya29.realtoken123".into()),
        ("x-auth", r#"{"t":"aisg_pool_abc"}"#.into()),
        ("x-auth", r#"{"refresh":"1//0gRefreshSecret"}"#.into()),
        ("x-auth", "(ghs_serverToken123)".into()),
        ("x-auth", "prefix/ya29.pathToken123/suffix".into()),
    ];

    for (header_name, header_val) in header_cases {
        let (transport, recorded) = RecordingTransport::ok();
        let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
            transport: Some(transport),
            ..Default::default()
        });
        let req = openai_req().with_adapter_option("headers", json!({ header_name: header_val }));
        let err = adapter
            .stream(req)
            .err()
            .unwrap_or_else(|| panic!("header {header_name}={header_val} must be blocked"));
        assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
        assert!(recorded.lock().unwrap().is_empty());
    }

    let url_cases = [
        "https://x:ya29%2Erealtoken123@gw.example.test/v1",
        "https://x:aisg%5Fpool_abc123@gw.example.test/v1",
        "https://gw.example.test/aisg_pool_abc123/v1",
        "https://gw.example.test/ya29%2Erealtoken123/v1",
        "https://gw.example.test/1//0gRefreshToken/v1",
        "https://gw.example.test/1%2F%2F0gRefreshToken/v1",
        "https://gw.example.test/v1?%61ccess_token=opaque123",
        "https://gw.example.test/v1?ya29%2Erealtoken123=1",
        "https://gw.example.test/v1?q=ghs%5Ftoken12345",
    ];
    for url in url_cases {
        let (transport, recorded) = RecordingTransport::ok();
        let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
            default_base_url: Some(url.into()),
            transport: Some(transport),
            ..Default::default()
        });
        let err = adapter
            .stream(openai_req())
            .err()
            .unwrap_or_else(|| panic!("URL {url} must be blocked"));
        assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
        assert!(recorded.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn h2_blocks_percent_encoded_userinfo_before_real_tcp_connect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_base_url: Some(format!("http://x:ya29%2Erealtoken123@127.0.0.1:{port}/v1")),
        ..Default::default()
    });
    let err = adapter
        .stream(openai_req())
        .err()
        .expect("percent-encoded OAuth userinfo must fail synchronously");
    assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);

    // Verify no TCP connection was attempted
    let accept_res = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(accept_res.is_err(), "no TCP connection may be made");
}

#[tokio::test]
async fn h2_checks_every_alias_rejects_conflicts_and_enforces_allowlists() {
    let rejected_options = [
        json!({"credentialType": "api_key", "credential_type": "oauth"}),
        json!({"credentialType": "api_key", "credential_type": "local"}),
        json!({"authMode": "api_key", "auth_mode": "oauth"}),
        json!({"authMode": "api_key", "auth_mode": "local"}),
        json!({"authMode": "oauth2"}),
        json!({"auth_mode": "session"}),
        json!({"credentialType": "oauth_token"}),
        json!({"credential_type": "bearer"}),
        json!({"credentialType": "oauth"}),
        json!({"authMode": 123}),
        json!({"credential_type": true}),
    ];

    for opts_val in rejected_options {
        let (transport, recorded) = RecordingTransport::ok();
        let cfg = AgentGatewayClientConfig {
            http: HttpApiAdapterOptions {
                default_api_key: Some("opaque-credential".into()),
                transport: Some(transport),
                ..Default::default()
            },
            ..Default::default()
        };
        let client = AgentGatewayClient::new(cfg);

        let mut req = openai_req();
        for (k, v) in opts_val.as_object().unwrap() {
            req = req.with_adapter_option(k.clone(), v.clone());
        }
        let err = client
            .generate(req)
            .await
            .expect_err(&format!("must reject {opts_val}"));
        assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
        assert!(recorded.lock().unwrap().is_empty());
    }

    // Allowed values pass allowlist
    for (am, ct) in [
        ("api_key", "api_key"),
        ("local", "local"),
        ("local", "none"),
    ] {
        assert_direct_http_allowed(&OAuthGuardInput {
            provider: "openai".into(),
            auth_mode: Some(am.into()),
            credential_type: Some(ct.into()),
            api_key: Some("sk-proj-paid-key-12345".into()),
            ..Default::default()
        })
        .unwrap_or_else(|e| panic!("({am}, {ct}) should be allowed: {e}"));
    }
}

// ============================================================================
// M1: SSRF / Metadata host & IP blocking, fragment rejection, DNS lookup check
// ============================================================================

#[tokio::test]
async fn m1_blocks_metadata_hosts_ips_trailing_dots_mapped_ipv6_and_fragments() {
    let blocked_urls = [
        "http://metadata.google.internal./x",
        "http://metadata.google.internal./x#",
        "http://sub.metadata.google.internal/v1",
        "http://metadata/x",
        "http://metadata./x",
        "http://instance-data/latest",
        "http://instance-data./latest",
        "http://[::ffff:169.254.169.254]/x",
        "http://[::ffff:169.254.169.254]/x#",
        "http://[::ffff:a9fe:aa02]/x",
        "http://[::ffff:100.100.100.200]/x",
        "http://[::ffff:192.0.0.192]/x",
        "http://[fe80::1]/x",
        "http://[fd00:ec2::254]/latest",
        "http://2852039166/x",
        "http://169.254.169.254./x",
        "http://169.254.170.23/v1/credentials",
        "http://169.254.0.1/x",
        "http://100.100.100.200/latest",
        "http://192.0.0.192/opc/v2",
        "https://api.openai.com/v1#fragment-drops-path",
        "https://api.openai.com/v1#",
    ];

    for url in blocked_urls {
        let (transport, recorded) = RecordingTransport::ok();
        let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
            allow_per_request_base_url: true,
            transport: Some(transport),
            ..Default::default()
        });
        let req = openai_req().with_adapter_option("baseUrl", json!(url));
        let err = adapter
            .stream(req)
            .err()
            .unwrap_or_else(|| panic!("URL {url} must be blocked"));
        assert_eq!(err.code, GatewayErrorCode::InvalidRequest);
        assert!(recorded.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn m1_reqwest_transport_checks_host_before_connect() {
    let transport = ReqwestTransport::new().expect("create transport");
    let res = transport
        .send(HttpRequest {
            url: "http://[::ffff:169.254.169.254]/latest".into(),
            headers: BTreeMap::new(),
            body: "{}".into(),
        })
        .await;
    let err = res.err().expect("metadata host must be blocked");
    assert!(err.contains("Blocked metadata"));
}

// ============================================================================
// M2: UTF-8 panic fix in strip_bearer_prefix
// ============================================================================

#[tokio::test]
async fn m2_no_utf8_panic_on_multibyte_header_values() {
    let (transport, _) = RecordingTransport::ok();
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        transport: Some(transport),
        ..Default::default()
    });
    let req = openai_req()
        .with_adapter_option("headers", json!({"x-note": "abcde\u{e9}fgh", "x-cjk": "日本語テスト"}));
    let stream = adapter.stream(req.clone()).expect("must not panic");
    let resp = collect_inference_response(&req, stream, &system_clock())
        .await
        .expect("completes cleanly");
    assert_eq!(resp.provider, ProviderId::Openai);
}

// ============================================================================
// M3: HTTP error body read respects timeout and CancellationToken
// ============================================================================

#[tokio::test]
async fn m3_error_body_read_respects_timeout_and_cancellation() {
    // 1. Timeout
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        transport: Some(Arc::new(HangingErrorBodyTransport)),
        ..Default::default()
    });
    let req = openai_req().with_timeout_ms(150);
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        collect_inference_response(&req, adapter.stream(req.clone()).unwrap(), &system_clock()),
    )
    .await
    .expect("must not hang on error body")
    .expect_err("must return timeout error");
    assert_eq!(err.code, GatewayErrorCode::Timeout);

    // 2. Cancellation
    let cancel = CancellationToken::new();
    let req2 = openai_req().with_cancel(cancel.clone());
    let mut stream = adapter.stream(req2).unwrap();
    let _start = stream.next().await.expect("start event").unwrap();
    cancel.cancel();
    let ev = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("cancel must resolve promptly")
        .expect("error event")
        .unwrap();
    match ev {
        StreamEvent::Error(e) => assert_eq!(e.error.code, GatewayErrorCode::Cancelled),
        other => panic!("expected cancelled error, got {other:?}"),
    }
}

// ============================================================================
// M4: Redaction (before truncate, bare bearer token, CLI env secrets,
//     reqwest without_url + URL userinfo/query, custom Debug)
// ============================================================================

#[tokio::test]
async fn m4_redaction_covers_straddle_bare_bearer_urls_reqwest_and_debug() {
    let secret = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";

    // 1. Secret straddling 500-char truncation boundary is redacted BEFORE truncating
    let straddle_body: &'static str = Box::leak(format!("{}{secret}", "z".repeat(480)).into_boxed_str());
    let (transport, _) = RecordingTransport::with_response(401, vec![straddle_body]);
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some(secret.into()),
        transport: Some(transport),
        ..Default::default()
    });
    let err = collect_inference_response(
        &openai_req(),
        adapter.stream(openai_req()).unwrap(),
        &system_clock(),
    )
    .await
    .expect_err("401 must fail");
    assert!(!err.message.contains("9f8e7d6c"), "straddling secret prefix leaked: {}", err.message);
    assert!(err.message.contains("[REDACTED]"));

    // 2. Bare token X from `Bearer X` header is redacted even when echoed without `Bearer `
    let bare_body: &'static str = Box::leak(format!("bad token: {secret}").into_boxed_str());
    let (transport2, _) = RecordingTransport::with_response(401, vec![bare_body]);
    let mut opts = HttpApiAdapterOptions {
        transport: Some(transport2),
        ..Default::default()
    };
    opts.default_headers
        .insert("authorization".into(), format!("Bearer {secret}"));
    let adapter2 = HttpApiAdapter::new(opts);
    let err2 = collect_inference_response(
        &openai_req(),
        adapter2.stream(openai_req()).unwrap(),
        &system_clock(),
    )
    .await
    .expect_err("401 must fail");
    assert!(!err2.message.contains(secret));
    assert!(err2.message.contains("[REDACTED]"));

    // 3. URL single-part userinfo and query strings are redacted
    let redacted_url = redact_secrets(
        "https://opaquetoken123@h.test/v1 https://h.test/v1?key=opaque123 'https://h.test/v2?token=abc'",
        &[],
    );
    assert!(!redacted_url.contains("opaquetoken123"));
    assert!(!redacted_url.contains("opaque123"));
    assert!(!redacted_url.contains("token=abc"));
    assert!(redacted_url.contains("https://[REDACTED]@h.test/v1"));
    assert!(redacted_url.contains("https://h.test/v1?[REDACTED]"));
    assert!(redacted_url.contains("'https://h.test/v2?[REDACTED]'"));

    // 4. reqwest::Error uses .without_url() so query params never leak
    let adapter3 = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_base_url: Some("http://127.0.0.1:1/v1?key=opaqueQueryLeak99".into()),
        ..Default::default()
    });
    let err3 = collect_inference_response(
        &openai_req(),
        adapter3.stream(openai_req()).unwrap(),
        &system_clock(),
    )
    .await
    .expect_err("connect refused must fail");
    assert!(!err3.message.contains("opaqueQueryLeak99"));

    // 5. Custom redacting fmt::Debug on structs holding API keys, headers, or env maps
    let ep_dbg = format!(
        "{:?}",
        HttpProviderEndpointConfig {
            base_url: Some("https://u:pass123@h.test/v1?api_key=qsecret".into()),
            api_key: Some("sk-proj-debugleak".into()),
            headers: BTreeMap::from([("x-api-key".into(), "headerSecretVal".into())]),
            ..Default::default()
        }
    );
    assert!(!ep_dbg.contains("sk-proj-debugleak"));
    assert!(!ep_dbg.contains("headerSecretVal"));
    assert!(!ep_dbg.contains("pass123"));
    assert!(!ep_dbg.contains("qsecret"));
    assert!(ep_dbg.contains("[REDACTED]"));

    let req_dbg = format!(
        "{:?}",
        HttpRequest {
            url: "https://h.test/v1?key=urlSecretVal".into(),
            headers: BTreeMap::from([("authorization".into(), "Bearer hdrSecretVal".into())]),
            body: "{}".into(),
        }
    );
    assert!(!req_dbg.contains("urlSecretVal"));
    assert!(!req_dbg.contains("hdrSecretVal"));
    assert!(req_dbg.contains("[REDACTED]"));

    let mut cli_opts = CliAdapterCommonOptions::with_binary("agy");
    cli_opts.env = Some(BTreeMap::from([
        ("SECRET_TOKEN".into(), Some("cliEnvSecretVal".into())),
        ("REMOVED_VAR".into(), None),
    ]));
    let cli_dbg = format!("{cli_opts:?}");
    assert!(!cli_dbg.contains("cliEnvSecretVal"));
    assert!(cli_dbg.contains("[REDACTED]"));

    let ctx_dbg = format!(
        "{:?}",
        ErrorContext {
            provider: Some("openai"),
            model: Some("gpt-4o-mini"),
            fallback_code: None,
            secrets: &["ctxSecretLeak"],
        }
    );
    assert!(!ctx_dbg.contains("ctxSecretLeak"));
}

#[cfg(unix)]
#[tokio::test]
async fn m4_cli_env_override_secrets_are_redacted_in_stderr_and_json_errors() {
    // 1. Non-zero exit stderr redaction
    let mut common = CliAdapterCommonOptions::with_binary("/bin/sh");
    common.extra_args = vec![
        "-c".into(),
        "echo \"auth failed for $MY_KEY\" >&2; exit 3".into(),
        "--".into(),
    ];
    common.env = Some(BTreeMap::from([(
        "MY_KEY".to_string(),
        Some("opaqueEnvSecret42".to_string()),
    )]));
    let adapter = AgyCliAdapter::new(AgyCliAdapterOptions {
        common,
        clock: system_clock(),
    });
    let q = InferenceRequest::new(ProviderId::Agy, "m").with_prompt("x");
    let err = collect_inference_response(&q, adapter.stream(q.clone()).unwrap(), &system_clock())
        .await
        .expect_err("non-zero exit must fail");
    assert!(!err.message.contains("opaqueEnvSecret42"));
    assert!(err.message.contains("[REDACTED]"));

    // 2. JSON error event redaction
    let mut common2 = CliAdapterCommonOptions::with_binary("/bin/sh");
    common2.extra_args = vec![
        "-c".into(),
        r#"printf '{"type":"error","message":"rejected %s"}\n' "$MY_KEY""#.into(),
        "--".into(),
    ];
    common2.env = Some(BTreeMap::from([(
        "MY_KEY".to_string(),
        Some("opaqueJsonEnvSecret99".to_string()),
    )]));
    let adapter2 = AgyCliAdapter::new(AgyCliAdapterOptions {
        common: common2,
        clock: system_clock(),
    });
    let err2 = collect_inference_response(&q, adapter2.stream(q.clone()).unwrap(), &system_clock())
        .await
        .expect_err("json error event must fail");
    assert!(!err2.message.contains("opaqueJsonEnvSecret99"));
    assert!(err2.message.contains("[REDACTED]"));
}

// ============================================================================
// L1: Always send final SIGKILL to process group even if leader exited first
// L2: Bound stderr drain wait with timeout deadline
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn l1_sigkill_process_group_reaps_term_ignoring_descendants() {
    let marker = "sleep 9.47";
    let mut common = CliAdapterCommonOptions::with_binary("/bin/sh");
    common.kill_grace_ms = 150;
    common.extra_args = vec![
        "-c".into(),
        format!("(trap '' TERM; exec {marker}) & wait"),
        "--".into(),
    ];
    let adapter = AgyCliAdapter::new(AgyCliAdapterOptions {
        common,
        clock: system_clock(),
    });
    let q = InferenceRequest::new(ProviderId::Agy, "m")
        .with_prompt("x")
        .with_timeout_ms(250);
    let err = collect_inference_response(&q, adapter.stream(q.clone()).unwrap(), &system_clock())
        .await
        .expect_err("must time out");
    assert_eq!(err.code, GatewayErrorCode::Timeout);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let ps = std::process::Command::new("sh")
        .arg("-c")
        .arg("ps -eo pid,args | grep '[s]leep 9.47'")
        .output()
        .expect("ps check");
    assert!(
        ps.stdout.is_empty(),
        "orphan descendant survived SIGKILL: {}",
        String::from_utf8_lossy(&ps.stdout)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn l2_bounds_stderr_drain_when_background_child_holds_stderr_open() {
    // 1. Success exit with background child holding stderr open completes promptly
    let mut common = CliAdapterCommonOptions::with_binary("/bin/sh");
    common.extra_args = vec![
        "-c".into(),
        "sleep 5.13 >/dev/null & exit 0".into(),
        "--".into(),
    ];
    let adapter = AgyCliAdapter::new(AgyCliAdapterOptions {
        common,
        clock: system_clock(),
    });
    let q = InferenceRequest::new(ProviderId::Agy, "m")
        .with_prompt("x")
        .with_timeout_ms(300);
    let start = Instant::now();
    let res = collect_inference_response(&q, adapter.stream(q.clone()).unwrap(), &system_clock())
        .await;
    assert!(res.is_ok(), "exit 0 should succeed: {res:?}");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "must not block waiting for stderr EOF ({:?})",
        start.elapsed()
    );

    // 2. Non-zero exit with background child holding stderr open is bounded by deadline
    let mut common2 = CliAdapterCommonOptions::with_binary("/bin/sh");
    common2.extra_args = vec![
        "-c".into(),
        "echo 'partial failure' >&2; sleep 5.14 >/dev/null & exit 2".into(),
        "--".into(),
    ];
    let adapter2 = AgyCliAdapter::new(AgyCliAdapterOptions {
        common: common2,
        clock: system_clock(),
    });
    let start2 = Instant::now();
    let err2 =
        collect_inference_response(&q, adapter2.stream(q.clone()).unwrap(), &system_clock())
            .await
            .expect_err("exit 2 must fail");
    assert!(
        start2.elapsed() < Duration::from_secs(1),
        "stderr drain must be bounded ({:?})",
        start2.elapsed()
    );
    assert!(err2.message.contains("partial failure"));
}

// ============================================================================
// L3: build_child_env uses vars_os() and does not panic on non-UTF-8 env vars
// ============================================================================

#[cfg(unix)]
#[test]
fn l3_build_child_env_handles_non_utf8_environment_variables() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let key = "AGENT_GW_NON_UTF8_TEST_VAR";
    std::env::set_var(key, OsString::from_vec(vec![0xff, 0xfe, 0x61]));

    let env_filtered = build_child_env(None, false);
    let env_inherited = build_child_env(None, true);

    std::env::remove_var(key);

    assert!(!env_filtered.contains_key(key));
    assert!(!env_inherited.contains_key(key));
}

// ============================================================================
// L4: collect_inference_response returns an error if stream ends without Done/Error
// ============================================================================

#[tokio::test]
async fn l4_truncated_stream_without_done_or_error_returns_error() {
    let req = openai_req();
    let events = EventFactory::new(req.provider, &req.model, system_clock());
    let truncated_stream = EventStream::from_events(vec![
        events.start(Some(AuthMode::ApiKey), None),
        events.text_delta("partial text before drop", None),
    ]);
    let err = collect_inference_response(&req, truncated_stream, &system_clock())
        .await
        .expect_err("stream ending without Done/Error must return an error");
    assert_eq!(err.code, GatewayErrorCode::UpstreamError);
    assert!(err.message.contains("without a terminal done or error event"));

    // Empty stream also returns an error
    let empty_stream = EventStream::from_events(vec![]);
    let err_empty = collect_inference_response(&req, empty_stream, &system_clock())
        .await
        .expect_err("empty stream without Done/Error must return an error");
    assert_eq!(err_empty.code, GatewayErrorCode::UpstreamError);
}

// ============================================================================
// L6: Total size cap on accumulated tool-call argument buffers
// ============================================================================

#[tokio::test]
async fn l6_caps_accumulated_tool_call_argument_buffers() {
    // 1. OpenAI dialect
    let (openai_transport, _) = RecordingTransport::with_response(
        200,
        vec![
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"f\",\"arguments\":\"aaaaaaaaaaaaaaaaaaaa\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"c2\",\"function\":{\"name\":\"g\",\"arguments\":\"bbbbbbbbbbbbbbbbbbbb\"}}]}}]}\n\n",
            "data: [DONE]\n\n",
        ],
    );
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        transport: Some(openai_transport),
        max_tool_args_bytes: 32,
        ..Default::default()
    });
    let err = collect_inference_response(
        &openai_req(),
        adapter.stream(openai_req()).unwrap(),
        &system_clock(),
    )
    .await
    .expect_err("exceeding max_tool_args_bytes must fail");
    assert_eq!(err.code, GatewayErrorCode::UpstreamError);
    assert!(err.message.contains("tool-call arguments exceeded maximum allowed size"));

    // 2. Anthropic dialect
    let (anthropic_transport, _) = RecordingTransport::with_response(
        200,
        vec![
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"run\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"01234567890123456789\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"01234567890123456789\"}}\n\n",
        ],
    );
    let mut providers = BTreeMap::new();
    providers.insert(
        ProviderId::Anthropic,
        HttpProviderEndpointConfig {
            api_key: Some("sk-ant-api03-paid-12345".into()),
            dialect: Some(HttpProtocolDialect::Anthropic),
            ..Default::default()
        },
    );
    let ant_adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers,
        transport: Some(anthropic_transport),
        max_tool_args_bytes: 32,
        ..Default::default()
    });
    let ant_req = InferenceRequest::new(ProviderId::Anthropic, "claude-sonnet-4-5").with_prompt("hi");
    let err2 = collect_inference_response(
        &ant_req,
        ant_adapter.stream(ant_req.clone()).unwrap(),
        &system_clock(),
    )
    .await
    .expect_err("Anthropic exceeding max_tool_args_bytes must fail");
    assert_eq!(err2.code, GatewayErrorCode::UpstreamError);
    assert!(err2.message.contains("tool-call arguments exceeded maximum allowed size"));
}
