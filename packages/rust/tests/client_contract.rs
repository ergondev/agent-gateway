use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use agent_gateway::{
    system_clock, AgentGatewayClient, AgentGatewayClientConfig, AuthMode, EventFactory,
    EventStream, FinishReason, GatewayAdapter, GatewayClientError, GatewayErrorCode,
    InferenceRequest, ProviderId, RequestMetadata,
};

struct RecordingAdapter {
    captured: Arc<Mutex<Option<InferenceRequest>>>,
}

impl GatewayAdapter for RecordingAdapter {
    fn name(&self) -> &str {
        "custom-recorder"
    }

    fn supported_providers(&self) -> &[ProviderId] {
        &[ProviderId::Openai]
    }

    fn supported_auth_modes(&self) -> &[AuthMode] {
        &[AuthMode::ApiKey]
    }

    fn stream(&self, request: InferenceRequest) -> Result<EventStream, GatewayClientError> {
        *self.captured.lock().unwrap() = Some(request.clone());
        let events = EventFactory::new(request.provider, &request.model, system_clock());
        let req_id = request.metadata.as_ref().and_then(|m| m.request_id.clone());
        Ok(EventStream::from_events(vec![
            events.start(Some(AuthMode::ApiKey), req_id),
            events.text_delta("ok", None),
            events.done(FinishReason::Stop, None, None),
        ]))
    }
}

#[tokio::test]
async fn client_routes_adapters_and_merges_default_metadata() {
    let captured = Arc::new(Mutex::new(None));
    let custom = Arc::new(RecordingAdapter {
        captured: captured.clone(),
    });

    let mut default_tags = BTreeMap::new();
    default_tags.insert("env".into(), "ci".into());
    default_tags.insert("team".into(), "core".into());

    let mut req_tags = BTreeMap::new();
    req_tags.insert("env".into(), "prod".into());

    let client = AgentGatewayClient::new(AgentGatewayClientConfig {
        adapters: vec![custom],
        default_metadata: Some(RequestMetadata {
            project: Some("agent-gateway".into()),
            issue: Some("mo-lgts6x".into()),
            tags: Some(default_tags),
            ..Default::default()
        }),
        ..Default::default()
    });

    let req = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini")
        .with_prompt("hello")
        .with_auth_mode(AuthMode::ApiKey)
        .with_metadata(RequestMetadata {
            request_id: Some("req-42".into()),
            tags: Some(req_tags),
            ..Default::default()
        });

    let resp = client.generate(req).await.expect("generate response");
    assert_eq!(resp.text, "ok");

    let recorded = captured.lock().unwrap().clone().expect("captured request");
    let meta = recorded.metadata.expect("merged metadata");
    assert_eq!(meta.project.as_deref(), Some("agent-gateway"));
    assert_eq!(meta.issue.as_deref(), Some("mo-lgts6x"));
    assert_eq!(meta.request_id.as_deref(), Some("req-42"));
    let tags = meta.tags.expect("merged tags");
    assert_eq!(tags.get("env").map(String::as_str), Some("prod"));
    assert_eq!(tags.get("team").map(String::as_str), Some("core"));
}

#[test]
fn client_resolves_builtin_cli_and_http_adapters() {
    let client = AgentGatewayClient::default();

    for (provider, expected_name) in [
        (ProviderId::Claude, "claude-cli"),
        (ProviderId::Codex, "codex-cli"),
        (ProviderId::Agy, "agy-cli"),
        (ProviderId::Grok, "grok-cli"),
        (ProviderId::Openai, "http-api"),
        (ProviderId::Anthropic, "http-api"),
        (ProviderId::Gemini, "http-api"),
        (ProviderId::Local, "http-api"),
    ] {
        let req = InferenceRequest::new(provider, "test-model").with_prompt("hi");
        let adapter = client.resolve_adapter(&req).expect("resolve adapter");
        assert_eq!(adapter.name(), expected_name);
    }

    // Request with empty prompt/messages fails validation
    let empty_req = InferenceRequest::new(ProviderId::Openai, "gpt-4o-mini");
    let err = client
        .resolve_adapter(&empty_req)
        .err()
        .expect("empty request must fail");
    assert_eq!(err.code, GatewayErrorCode::InvalidRequest);
}
