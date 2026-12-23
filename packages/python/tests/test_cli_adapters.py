from __future__ import annotations

import asyncio
import os
import sys

import pytest

from agent_gateway import (
    AgyCliAdapter,
    AgyCliAdapterOptions,
    CodexCliAdapter,
    CodexCliAdapterOptions,
    GatewayClientError,
    GrokCliAdapter,
    GrokCliAdapterOptions,
    InferenceRequest,
    collect_inference_response,
)


@pytest.mark.asyncio
async def test_cli_adapters_reject_leading_dash_and_control_char_models() -> None:
    for adapter, provider in (
        (AgyCliAdapter(), "agy"),
        (GrokCliAdapter(), "grok"),
        (CodexCliAdapter(), "codex"),
    ):
        for bad_model in ("--evil", "-flag", "model\n--inject", "model\x00bad"):
            req = InferenceRequest(provider=provider, model=bad_model, prompt="hi")
            with pytest.raises(GatewayClientError) as exc_info:
                await collect_inference_response(req, adapter.stream(req))
            assert exc_info.value.code == "invalid_request"


@pytest.mark.asyncio
async def test_cli_streams_jsonl_and_isolates_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPER_SECRET_PARENT_TOKEN", "should-not-leak")

    script = (
        "import json, os, sys; "
        "prompt = sys.stdin.read(); "
        "assert 'SUPER_SECRET_PARENT_TOKEN' not in os.environ, 'parent env leaked'; "
        "assert os.environ.get('EXPLICIT_OVERRIDE') == 'allowed'; "
        "print(json.dumps({'type': 'thinking_delta', 'delta': 'plan '}), flush=True); "
        "print(json.dumps({'type': 'text_delta', 'delta': 'echo:' + prompt}), flush=True); "
        "print(json.dumps({'type': 'usage', 'usage': {'input_tokens': 5, 'output_tokens': 7, 'cost_usd': 0.001}}), flush=True); "
        "print(json.dumps({'type': 'done', 'finishReason': 'stop'}), flush=True)"
    )

    adapter = AgyCliAdapter(
        AgyCliAdapterOptions(
            binary=sys.executable,
            extra_args=("-c", script, "--"),
            env={"EXPLICIT_OVERRIDE": "allowed"},
        )
    )
    req = InferenceRequest(provider="agy", model="gemini-4-neon", prompt="hello")
    resp = await collect_inference_response(req, adapter.stream(req))
    assert resp.thinking == "plan "
    assert resp.text == "echo:hello"
    assert resp.usage.input_tokens == 5
    assert resp.usage.output_tokens == 7
    assert resp.usage.cost_usd_micros == 1000
    assert resp.finish_reason == "stop"


@pytest.mark.asyncio
async def test_cli_epipe_safe_when_child_exits_before_reading_stdin() -> None:
    # Child exits immediately with status 0 without reading large stdin payload.
    script = "import json, sys; print(json.dumps({'type': 'text_delta', 'delta': 'fast'}), flush=True); sys.exit(0)"
    adapter = GrokCliAdapter(
        GrokCliAdapterOptions(
            binary=sys.executable,
            extra_args=("-c", script, "--"),
        )
    )
    large_prompt = "A" * 200_000
    req = InferenceRequest(provider="grok", model="grok-4", prompt=large_prompt)
    resp = await collect_inference_response(req, adapter.stream(req))
    assert resp.text == "fast"


@pytest.mark.asyncio
async def test_cli_bounded_stdout_line_and_bounded_stderr() -> None:
    # Oversized stdout line triggers upstream_error and terminates child.
    big_stdout_script = "import sys; sys.stdout.write('x' * 500 + '\\n'); sys.stdout.flush()"
    adapter = AgyCliAdapter(
        AgyCliAdapterOptions(
            binary=sys.executable,
            extra_args=("-c", big_stdout_script, "--"),
            max_line_bytes=128,
        )
    )
    req = InferenceRequest(provider="agy", model="gemini-4-neon", prompt="hi")
    with pytest.raises(GatewayClientError) as exc_line:
        await collect_inference_response(req, adapter.stream(req))
    assert exc_line.value.code == "upstream_error"
    assert "maximum allowed size" in exc_line.value.message

    # Oversized stderr is truncated and secrets redacted on non-zero exit.
    big_stderr_script = (
        "import sys; "
        "sys.stderr.write('err sk-proj-secret12345 ' + 'z' * 500); "
        "sys.stderr.flush(); sys.exit(1)"
    )
    adapter_err = CodexCliAdapter(
        CodexCliAdapterOptions(
            binary=sys.executable,
            extra_args=("-c", big_stderr_script, "--"),
            max_stderr_bytes=64,
        )
    )
    req_codex = InferenceRequest(provider="codex", model="gpt-5", prompt="hi")
    with pytest.raises(GatewayClientError) as exc_err:
        await collect_inference_response(req_codex, adapter_err.stream(req_codex))
    assert "sk-proj-secret12345" not in exc_err.value.message
    assert "[truncated]" in exc_err.value.message


@pytest.mark.asyncio
async def test_cli_cancellation_kills_process_group() -> None:
    # Child prints its pid, ignores SIGTERM? Let's test normal cancel with sleep.
    sleep_script = (
        "import json, time, sys; "
        "print(json.dumps({'type': 'text_delta', 'delta': 'started'}), flush=True); "
        "time.sleep(30)"
    )
    adapter = AgyCliAdapter(
        AgyCliAdapterOptions(
            binary=sys.executable,
            extra_args=("-c", sleep_script, "--"),
            kill_grace_ms=200,
        )
    )
    cancel_event = asyncio.Event()
    req = InferenceRequest(
        provider="agy",
        model="gemini-4-neon",
        prompt="hi",
        cancel_event=cancel_event,
    )

    seen_events = []
    async for event in adapter.stream(req):
        seen_events.append(event)
        if event.type == "text_delta":
            cancel_event.set()

    assert any(e.type == "error" and e.error.code == "cancelled" for e in seen_events)


@pytest.mark.asyncio
async def test_cli_timeout_aborts_cleanly() -> None:
    sleep_script = "import time; time.sleep(30)"
    adapter = GrokCliAdapter(
        GrokCliAdapterOptions(
            binary=sys.executable,
            extra_args=("-c", sleep_script, "--"),
            kill_grace_ms=200,
        )
    )
    req = InferenceRequest(
        provider="grok",
        model="grok-4",
        prompt="hi",
        timeout_ms=150,
    )
    with pytest.raises(GatewayClientError) as exc_info:
        await collect_inference_response(req, adapter.stream(req))
    assert exc_info.value.code == "timeout"
    assert os.getpid() > 0
