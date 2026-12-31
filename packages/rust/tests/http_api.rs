use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use agent_gateway::{
    collect_inference_response, system_clock, AuthMode, BoxFuture, FinishReason, GatewayAdapter,
    GatewayErrorCode, HttpApiAdapter, HttpApiAdapterOptions, HttpProtocolDialect,
    HttpProviderEndpointConfig, HttpRequest, HttpResponse, HttpTransport, InferenceRequest,
    ModelPricing, ProviderId,
};
use bytes::Bytes;
use futures_util::stream;
use serde_json::json;

type ResponderFn = Arc<dyn Fn(&HttpRequest) -> Result<HttpResponse, String> + Send + Sync>;

struct MockTransport {
    recorded: Arc<Mutex<Vec<HttpRequest>>>,
    responder: ResponderFn,
}

impl MockTransport {
    fn new<F>(f: F) -> (Arc<Self>, Arc<Mutex<Vec<HttpRequest>>>)
    where
        F: Fn(&HttpRequest) -> Result<HttpResponse, String> + Send + Sync + 'static,
    {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(Self {
            recorded: recorded.clone(),
            responder: Arc::new(f),
        });
        (transport, recorded)
    }
}

impl HttpTransport for MockTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, String>> {
        self.recorded.lock().unwrap().push(request.clone());
        let res = (self.responder)(&request);
        Box::pin(async move { res })
    }
}

fn sse_response(status: u16, chunks: Vec<&'static str>) -> Result<HttpResponse, String> {
    let items: Vec<Result<Bytes, String>> = chunks
        .into_iter()
        .map(|s| Ok(Bytes::from_static(s.as_bytes())))
        .collect();
    Ok(HttpResponse {
        status,
        status_text: "OK".into(),
        body: Box::pin(stream::iter(items)),
    })
}

#[tokio::test]
async fn openai_dialect_streams_thinking_text_tools_usage_and_cost() {
    let (transport, recorded) = MockTransport::new(|_| {
        sse_response(
            200,
            vec![
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Thinking...\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"world\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{\\\"q\\\":\"}}]}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"rust\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,\"completion_tokens_details\":{\"reasoning_tokens\":100}}}\n\n",
                "data: [DONE]\n\n",
            ],
        )
    });

    let mut providers = BTreeMap::new();
    providers.insert(
        ProviderId::Openai,
        HttpProviderEndpointConfig {
            base_url: Some("https://api.openai.com/v1".into()),
            api_key: Some("sk-proj-paid-key-12345".into()),
            ..Default::default()
        },
    );
    let mut pricing = BTreeMap::new();
    pricing.insert(
        "gpt-4o-mini".into(),
        ModelPricing {
            input_per_million_usd: 1.0,
            output_per_million_usd: 2.0,
            reasoning_per_million_usd: Some(2.0),
            cache_read_per_million_usd: None,
            cache_write_per_million_usd: None,
        },
    );

    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers,
        pricing,
        transport: Some(transport),
        clock: system_clock(),
        ..Default::default()
    });

    let req = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini")
        .with_prompt("Test")
        .with_auth_mode(AuthMode::ApiKey);
    let stream = adapter.stream(req.clone()).expect("start stream");
    let resp = collect_inference_response(&req, stream, &system_clock())
        .await
        .expect("collect response");

    assert_eq!(resp.thinking, "Thinking...");
    assert_eq!(resp.text, "Hello world");
    assert_eq!(resp.finish_reason, FinishReason::ToolCalls);
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(resp.tool_calls[0].id, "call_1");
    assert_eq!(resp.tool_calls[0].name, "lookup");
    assert_eq!(resp.tool_calls[0].arguments, Some(json!({ "q": "rust" })));
    assert_eq!(resp.usage.input_tokens, 1000);
    assert_eq!(resp.usage.output_tokens, 500);
    assert_eq!(resp.usage.reasoning_tokens, 100);
    // 1000*1 + 500*2 + 100*2 = 2200 micros
    assert_eq!(resp.usage.cost_usd_micros, 2200);

    let sent = recorded.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].url, "https://api.openai.com/v1/chat/completions");
    assert_eq!(
        sent[0].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-proj-paid-key-12345")
    );
}

#[tokio::test]
async fn anthropic_and_gemini_dialects_stream_correctly() {
    // Anthropic
    let (anthropic_transport, _) = MockTransport::new(|_| {
        sse_response(
            200,
            vec![
                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50,\"cache_read_input_tokens\":10}}}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Plan.\"}}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Done.\"}}\n\n",
                "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":12}}\n\n",
            ],
        )
    });

    let mut providers = BTreeMap::new();
    providers.insert(
        ProviderId::Anthropic,
        HttpProviderEndpointConfig {
            api_key: Some("sk-ant-api03-paid-12345".into()),
            dialect: Some(HttpProtocolDialect::Anthropic),
            ..Default::default()
        },
    );
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers,
        transport: Some(anthropic_transport),
        ..Default::default()
    });
    let req = InferenceRequest::new(ProviderId::Anthropic, "claude-sonnet-4-5").with_prompt("hi");
    let resp = collect_inference_response(&req, adapter.stream(req.clone()).unwrap(), &system_clock())
        .await
        .expect("anthropic response");
    assert_eq!(resp.thinking, "Plan.");
    assert_eq!(resp.text, "Done.");
    assert_eq!(resp.finish_reason, FinishReason::Stop);
    assert_eq!(resp.usage.input_tokens, 50);
    assert_eq!(resp.usage.output_tokens, 12);
    assert_eq!(resp.usage.cache_read_tokens, 10);

    // Gemini
    let (gemini_transport, _) = MockTransport::new(|_| {
        sse_response(
            200,
            vec![
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"Checking\"},{\"text\":\"Ready\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":5,\"thoughtsTokenCount\":3}}\n\n",
            ],
        )
    });
    let mut g_providers = BTreeMap::new();
    g_providers.insert(
        ProviderId::Gemini,
        HttpProviderEndpointConfig {
            api_key: Some("AIzaSyPaidGeminiKeyExample12345".into()),
            dialect: Some(HttpProtocolDialect::Gemini),
            ..Default::default()
        },
    );
    let g_adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers: g_providers,
        transport: Some(gemini_transport),
        ..Default::default()
    });
    let g_req = InferenceRequest::new(ProviderId::Gemini, "gemini-2.5-pro").with_prompt("hi");
    let g_resp =
        collect_inference_response(&g_req, g_adapter.stream(g_req.clone()).unwrap(), &system_clock())
            .await
            .expect("gemini response");
    assert_eq!(g_resp.thinking, "Checking");
    assert_eq!(g_resp.text, "Ready");
    assert_eq!(g_resp.usage.input_tokens, 20);
    assert_eq!(g_resp.usage.output_tokens, 5);
    assert_eq!(g_resp.usage.reasoning_tokens, 3);
}

#[tokio::test]
async fn p0_oauth_guard_blocks_aisg_and_oauth_before_network_io() {
    let (transport, recorded) = MockTransport::new(|_| panic!("network I/O must not happen"));

    let mut providers = BTreeMap::new();
    providers.insert(
        ProviderId::Openai,
        HttpProviderEndpointConfig {
            api_key: Some("aisg_pool_token_secret_999".into()),
            ..Default::default()
        },
    );
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers,
        transport: Some(transport),
        ..Default::default()
    });

    let req = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini").with_prompt("hi");
    let err = adapter
        .stream(req)
        .err()
        .expect("aisg_ token must be blocked synchronously before network I/O");
    assert_eq!(err.code, GatewayErrorCode::OauthDirectHttpForbidden);
    assert!(recorded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_redirects_metadata_hosts_per_request_base_url_and_crlf() {
    // 1. 3xx redirect rejected
    let (redirect_transport, _) = MockTransport::new(|_| sse_response(302, vec![]));
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some("sk-proj-paid-key-12345".into()),
        transport: Some(redirect_transport),
        ..Default::default()
    });
    let req = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini").with_prompt("hi");
    let err = collect_inference_response(&req, adapter.stream(req.clone()).unwrap(), &system_clock())
        .await
        .expect_err("302 redirect must be rejected");
    assert_eq!(err.code, GatewayErrorCode::UpstreamError);
    assert!(!err.retryable);
    assert_eq!(err.status_code, Some(302));

    // 2. Per-request baseUrl disabled by default
    let req_override = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini")
        .with_prompt("hi")
        .with_adapter_option("baseUrl", json!("https://other.example.test/v1"));
    let err = adapter
        .stream(req_override)
        .err()
        .expect("per-request baseUrl must be disabled by default");
    assert_eq!(err.code, GatewayErrorCode::InvalidRequest);

    // 3. Cloud metadata host blocked even when allow_per_request_base_url = true
    let (ok_transport, recorded) = MockTransport::new(|_| sse_response(200, vec!["data: [DONE]\n\n"]));
    let adapter_override = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some("sk-proj-paid-key-12345".into()),
        allow_per_request_base_url: true,
        transport: Some(ok_transport),
        ..Default::default()
    });
    for meta_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1",
        "http://[fd00:ec2::254]/latest/meta-data",
    ] {
        let req_meta = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini")
            .with_prompt("hi")
            .with_adapter_option("baseUrl", json!(meta_url));
        let err = adapter_override
            .stream(req_meta)
            .err()
            .expect("metadata host must be blocked");
        assert_eq!(err.code, GatewayErrorCode::InvalidRequest);
    }

    // 4. Cross-origin per-request baseUrl strips configured API key
    let req_cross = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini")
        .with_prompt("hi")
        .with_adapter_option("baseUrl", json!("https://other-origin.example.test/v1"));
    let _ = collect_inference_response(
        &req_cross,
        adapter_override.stream(req_cross.clone()).unwrap(),
        &system_clock(),
    )
    .await
    .expect("cross-origin request succeeds without leaking key");
    let sent = recorded.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert!(!sent[0].headers.contains_key("authorization"));

    // 5. CR/LF in API key or header rejected
    let bad_key_adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some("sk-proj-paid\r\nX-Injected: yes".into()),
        ..Default::default()
    });
    let err = bad_key_adapter
        .stream(InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini").with_prompt("hi"))
        .err()
        .expect("CR/LF in API key must be rejected");
    assert_eq!(err.code, GatewayErrorCode::InvalidRequest);
}

#[tokio::test]
async fn redacts_secrets_and_bounds_error_body_and_sse_line_size() {
    // 1. Error body redacts API key and URL credentials and bounds read size
    let (err_transport, _) = MockTransport::new(|_| {
        sse_response(
            401,
            vec!["Invalid key sk-proj-secret-9999 at https://alice:topsecret@proxy.test/v1"],
        )
    });
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some("sk-proj-secret-9999".into()),
        transport: Some(err_transport),
        max_error_body_bytes: 256,
        ..Default::default()
    });
    let req = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini").with_prompt("hi");
    let err = collect_inference_response(&req, adapter.stream(req.clone()).unwrap(), &system_clock())
        .await
        .expect_err("401 must fail");
    assert_eq!(err.code, GatewayErrorCode::AuthFailed);
    assert!(!err.message.contains("sk-proj-secret-9999"));
    assert!(!err.message.contains("topsecret"));
    assert!(err.message.contains("[REDACTED]"));

    // 2. Oversized SSE line rejected
    let (big_sse_transport, _) = MockTransport::new(|_| {
        let huge: &'static str = Box::leak(format!("data: {}\n\n", "a".repeat(512)).into_boxed_str());
        sse_response(200, vec![huge])
    });
    let bounded_adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        default_api_key: Some("sk-proj-paid-key-12345".into()),
        transport: Some(big_sse_transport),
        max_line_bytes: 128,
        ..Default::default()
    });
    let err = collect_inference_response(
        &req,
        bounded_adapter.stream(req.clone()).unwrap(),
        &system_clock(),
    )
    .await
    .expect_err("oversized SSE line must fail");
    assert_eq!(err.code, GatewayErrorCode::UpstreamError);
    assert!(err.message.contains("SSE line exceeded maximum allowed size"));
}

#[tokio::test]
async fn http_sends_gateway_attribution_headers_only_to_gateways_and_validates() {
    let (transport, recorded) = MockTransport::new(|_| {
        sse_response(
            200,
            vec![
                "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            ],
        )
    });
    let mut providers = BTreeMap::new();
    providers.insert(
        ProviderId::Local,
        HttpProviderEndpointConfig {
            base_url: Some("http://127.0.0.1:8080/v1".into()),
            is_gateway: Some(true),
            ..Default::default()
        },
    );
    let adapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers,
        transport: Some(transport.clone()),
        clock: system_clock(),
        ..Default::default()
    });
    let mut req = InferenceRequest::new(ProviderId::Local, "qwen2.5-coder")
        .with_prompt("hi")
        .with_auth_mode(AuthMode::Local);
    req.metadata = Some(agent_gateway::RequestMetadata {
        project: Some("  ergondev/agent-gateway  ".into()),
        issue: Some("mo-yrood0".into()),
        agent: Some("worker-1".into()),
        session_id: Some("sess-123".into()),
        request_id: None,
        tags: None,
    });
    let resp = collect_inference_response(&req, adapter.stream(req.clone()).unwrap(), &system_clock())
        .await
        .unwrap();
    assert_eq!(resp.text, "ok");
    {
        let captured = recorded.lock().unwrap();
        assert_eq!(
            captured[0].headers.get("x-gateway-project").map(String::as_str),
            Some("ergondev/agent-gateway")
        );
        assert_eq!(
            captured[0].headers.get("x-gateway-issue").map(String::as_str),
            Some("mo-yrood0")
        );
        assert_eq!(
            captured[0].headers.get("x-gateway-agent").map(String::as_str),
            Some("worker-1")
        );
        assert_eq!(
            captured[0].headers.get("x-gateway-session").map(String::as_str),
            Some("sess-123")
        );
    }

    // Invalid attribution values must be rejected on gateway endpoints.
    let too_long = "a".repeat(129);
    for bad_project in ["bad\r\nheader", "bad\x0bheader", "has space", "non-ascii-é", too_long.as_str()] {
        let mut bad_req = req.clone();
        bad_req.metadata.as_mut().unwrap().project = Some(bad_project.into());
        let err = adapter
            .stream(bad_req)
            .err()
            .expect("invalid attribution header must fail");
        assert_eq!(err.code, GatewayErrorCode::InvalidRequest);
    }

    // Default vendor endpoints must NOT receive x-gateway-* headers.
    let (vtransport, vrecorded) = MockTransport::new(|_| {
        sse_response(
            200,
            vec![
                "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            ],
        )
    });
    let mut vproviders = BTreeMap::new();
    vproviders.insert(ProviderId::Openai, HttpProviderEndpointConfig { api_key: Some("sk-test".into()), ..Default::default() });
    vproviders.insert(ProviderId::Anthropic, HttpProviderEndpointConfig { api_key: Some("sk-ant".into()), ..Default::default() });
    vproviders.insert(ProviderId::Gemini, HttpProviderEndpointConfig { api_key: Some("AIza".into()), ..Default::default() });
    let vadapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers: vproviders,
        transport: Some(vtransport),
        clock: system_clock(),
        ..Default::default()
    });
    for provider in [ProviderId::Openai, ProviderId::Anthropic, ProviderId::Gemini] {
        let mut vreq = InferenceRequest::new(provider, "test-model")
            .with_prompt("hi")
            .with_auth_mode(AuthMode::ApiKey);
        vreq.metadata = req.metadata.clone();
        let _ = collect_inference_response(&vreq, vadapter.stream(vreq.clone()).unwrap(), &system_clock()).await;
    }
    for sent in vrecorded.lock().unwrap().iter() {
        for key in ["x-gateway-project", "x-gateway-issue", "x-gateway-agent", "x-gateway-session"] {
            assert!(!sent.headers.contains_key(key), "vendor endpoint leaked {key}");
        }
    }

    // Cross-origin per-request override must NOT receive x-gateway-* headers.
    let (otransport, orecorded) = MockTransport::new(|_| {
        sse_response(
            200,
            vec![
                "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            ],
        )
    });
    let mut oproviders = BTreeMap::new();
    oproviders.insert(
        ProviderId::Local,
        HttpProviderEndpointConfig {
            base_url: Some("http://127.0.0.1:8080/v1".into()),
            is_gateway: Some(true),
            ..Default::default()
        },
    );
    let oadapter = HttpApiAdapter::new(HttpApiAdapterOptions {
        providers: oproviders,
        allow_per_request_base_url: true,
        transport: Some(otransport),
        clock: system_clock(),
        ..Default::default()
    });
    let mut oreq = req;
    let mut opts = BTreeMap::new();
    opts.insert("baseUrl".into(), serde_json::json!("https://other.example.com/v1"));
    oreq.adapter_options = Some(opts);
    let _ = collect_inference_response(&oreq, oadapter.stream(oreq.clone()).unwrap(), &system_clock()).await;
    for key in ["x-gateway-project", "x-gateway-issue", "x-gateway-agent", "x-gateway-session"] {
        assert!(!orecorded.lock().unwrap()[0].headers.contains_key(key), "cross-origin override leaked {key}");
    }
}
