use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use agent_gateway::{
    build_child_env, collect_inference_response, system_clock, AgyCliAdapter, AgyCliAdapterOptions,
    ClaudeCliAdapter, ClaudeCliAdapterOptions, CliAdapterCommonOptions, CodexCliAdapter,
    CodexCliAdapterOptions, GatewayAdapter, GatewayErrorCode, GrokCliAdapter,
    GrokCliAdapterOptions, InferenceRequest, ProviderId, ReasoningEffort,
};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

#[test]
fn cli_adapters_build_argv_and_reject_leading_dash_models() {
    let agy = AgyCliAdapter::default();
    let req = InferenceRequest::new(ProviderId::Agy, "gemini-3-pro")
        .with_prompt("hello")
        .with_reasoning_effort(ReasoningEffort::High)
        .with_max_tokens(512);
    assert_eq!(
        agy.build_args(&req).unwrap(),
        vec![
            "--model",
            "gemini-3-pro",
            "--output-format",
            "stream-json",
            "--thought-level",
            "high",
            "--max-tokens",
            "512",
        ]
    );

    let grok = GrokCliAdapter::default();
    let grok_req = InferenceRequest::new(ProviderId::Grok, "grok-3")
        .with_prompt("hello")
        .with_reasoning_effort(ReasoningEffort::Medium);
    assert_eq!(
        grok.build_args(&grok_req).unwrap(),
        vec![
            "--model",
            "grok-3",
            "--stream",
            "--output-format",
            "jsonl",
            "--reasoning-effort",
            "medium",
        ]
    );

    let claude = ClaudeCliAdapter::default();
    let claude_req = InferenceRequest::new(ProviderId::Claude, "claude-sonnet-4-5")
        .with_prompt("hello")
        .with_reasoning_effort(ReasoningEffort::High);
    assert_eq!(
        claude.build_args(&claude_req).unwrap(),
        vec![
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--model",
            "claude-sonnet-4-5",
            "--effort",
            "high",
        ]
    );

    let codex = CodexCliAdapter::default();
    let codex_req = InferenceRequest::new(ProviderId::Codex, "gpt-5.3-codex")
        .with_prompt("hello")
        .with_reasoning_effort(ReasoningEffort::Medium);
    assert_eq!(
        codex.build_args(&codex_req).unwrap(),
        vec![
            "exec",
            "--json",
            "--model",
            "gpt-5.3-codex",
            "--config",
            "model_reasoning_effort=medium",
            "-",
        ]
    );

    for bad_model in ["--exec=evil", "-v", "ok\n--evil", "ok\r--evil", "ok\0--evil"] {
        let bad_req = InferenceRequest::new(ProviderId::Agy, bad_model).with_prompt("hi");
        let err = agy.build_args(&bad_req).expect_err("bad model rejected");
        assert_eq!(err.code, GatewayErrorCode::InvalidRequest);
    }
}

#[test]
fn child_env_uses_minimal_safe_allowlist_and_applies_overrides() {
    let mut overrides = BTreeMap::new();
    overrides.insert("CUSTOM_ALLOWED".to_string(), Some("yes".to_string()));
    overrides.insert("PATH".to_string(), None);

    let env = build_child_env(Some(&overrides), false);
    assert_eq!(env.get("CUSTOM_ALLOWED").map(String::as_str), Some("yes"));
    assert!(!env.contains_key("PATH"));
    // Non-allowlisted arbitrary env vars must not leak
    assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!env.contains_key("OPENAI_API_KEY"));
}

#[cfg(unix)]
#[tokio::test]
async fn streams_jsonl_and_handles_usage_thinking_and_tool_calls() {
    let script = r#"
printf '{"type":"thinking_delta","delta":"Step 1. "}\n'
printf '{"type":"text_delta","delta":"Hello from CLI"}\n'
printf '{"type":"tool_call","id":"tc_1","name":"ping","arguments":{"host":"127.0.0.1"}}\n'
printf '{"type":"usage","usage":{"input_tokens":10,"output_tokens":5,"cost_usd":0.001}}\n'
"#;
    let mut common = CliAdapterCommonOptions::with_binary("/bin/sh");
    common.extra_args = vec!["-c".into(), script.into(), "--".into()];
    let adapter = AgyCliAdapter::new(AgyCliAdapterOptions {
        common,
        clock: system_clock(),
    });

    let req = InferenceRequest::new(ProviderId::Agy, "gemini-3-pro").with_prompt("hi");
    let stream = adapter.stream(req.clone()).expect("start stream");
    let resp = collect_inference_response(&req, stream, &system_clock())
        .await
        .expect("collect response");

    assert_eq!(resp.thinking, "Step 1. ");
    assert_eq!(resp.text, "Hello from CLI");
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(resp.tool_calls[0].id, "tc_1");
    assert_eq!(resp.tool_calls[0].name, "ping");
    assert_eq!(resp.usage.input_tokens, 10);
    assert_eq!(resp.usage.output_tokens, 5);
    assert_eq!(resp.usage.cost_usd_micros, 1000);
}

#[cfg(unix)]
#[tokio::test]
async fn epipe_safe_stdin_when_child_exits_early() {
    let mut common = CliAdapterCommonOptions::with_binary("/bin/sh");
    common.extra_args = vec![
        "-c".into(),
        r#"printf '{"type":"text_delta","delta":"fast"}\n'; exit 0"#.into(),
        "--".into(),
    ];
    let adapter = GrokCliAdapter::new(GrokCliAdapterOptions {
        common,
        clock: system_clock(),
    });

    // Large prompt written while child exits immediately without reading stdin
    let huge_prompt = "x".repeat(256 * 1024);
    let req = InferenceRequest::new(ProviderId::Grok, "grok-3").with_prompt(huge_prompt);
    let stream = adapter.stream(req.clone()).expect("start stream");
    let resp = collect_inference_response(&req, stream, &system_clock())
        .await
        .expect("should not fail on EPIPE");
    assert_eq!(resp.text, "fast");
}

#[cfg(unix)]
#[tokio::test]
async fn bounds_stdout_line_size_and_stderr_capture() {
    // 1. Oversized stdout line triggers upstream_error
    let mut common = CliAdapterCommonOptions::with_binary("/bin/sh");
    common.extra_args = vec![
        "-c".into(),
        "head -c 2048 /dev/zero | tr '\\0' 'a'".into(),
        "--".into(),
    ];
    common.max_line_bytes = 256;
    let adapter = ClaudeCliAdapter::new(ClaudeCliAdapterOptions {
        common,
        clock: system_clock(),
    });
    let req = InferenceRequest::new(ProviderId::Claude, "claude-sonnet-4-5").with_prompt("hi");
    let stream = adapter.stream(req.clone()).expect("start stream");
    let err = collect_inference_response(&req, stream, &system_clock())
        .await
        .expect_err("oversized stdout line must fail");
    assert_eq!(err.code, GatewayErrorCode::UpstreamError);
    assert!(err.message.contains("exceeded maximum allowed size"));

    // 2. Oversized stderr is truncated cleanly
    let mut common2 = CliAdapterCommonOptions::with_binary("/bin/sh");
    common2.extra_args = vec![
        "-c".into(),
        "head -c 4096 /dev/zero | tr '\\0' 'e' >&2; exit 1".into(),
        "--".into(),
    ];
    common2.max_stderr_bytes = 128;
    let adapter2 = CodexCliAdapter::new(CodexCliAdapterOptions {
        common: common2,
        clock: system_clock(),
    });
    let req2 = InferenceRequest::new(ProviderId::Codex, "gpt-5.3-codex").with_prompt("hi");
    let stream2 = adapter2.stream(req2.clone()).expect("start stream");
    let err2 = collect_inference_response(&req2, stream2, &system_clock())
        .await
        .expect_err("non-zero exit must fail");
    assert!(err2.message.contains("[truncated]"));
    assert!(err2.message.len() < 256);
}

#[cfg(unix)]
#[tokio::test]
async fn cancellation_kills_process_group_promptly() {
    let mut common = CliAdapterCommonOptions::with_binary("/bin/sh");
    common.extra_args = vec![
        "-c".into(),
        r#"printf '{"type":"text_delta","delta":"ready"}\n'; sleep 30"#.into(),
        "--".into(),
    ];
    common.kill_grace_ms = 100;
    let adapter = AgyCliAdapter::new(AgyCliAdapterOptions {
        common,
        clock: Arc::new(|| 1000),
    });

    let cancel = CancellationToken::new();
    let req = InferenceRequest::new(ProviderId::Agy, "gemini-3-pro")
        .with_prompt("hi")
        .with_cancel(cancel.clone());

    let mut stream = adapter.stream(req).expect("start stream");
    // Read start + first text_delta
    let _start = stream.next().await.expect("start event").unwrap();
    let _delta = stream.next().await.expect("delta event").unwrap();

    cancel.cancel();

    let terminal = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("cancel must terminate promptly")
        .expect("error event")
        .unwrap();

    match terminal {
        agent_gateway::StreamEvent::Error(ev) => {
            assert_eq!(ev.error.code, GatewayErrorCode::Cancelled);
            assert!(!ev.error.retryable);
        }
        other => panic!("expected cancelled error event, got {other:?}"),
    }
}
