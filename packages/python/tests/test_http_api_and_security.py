from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from agent_gateway import (
    GatewayClientError,
    HttpApiAdapter,
    HttpApiAdapterOptions,
    HttpProviderEndpointConfig,
    InferenceRequest,
    ModelPricing,
    collect_inference_response,
    redact_secrets,
)


def _sse_response(events: list[str], status_code: int = 200) -> httpx.Response:
    body = "".join(events).encode("utf-8")
    return httpx.Response(
        status_code=status_code,
        headers={"content-type": "text/event-stream"},
        content=body,
    )


@pytest.mark.asyncio
async def test_openai_http_streaming_with_thinking_tools_and_pricing() -> None:
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        tool_chunk = json.dumps(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call_1",
                                    "function": {"name": "lookup", "arguments": '{"q":"a"}'},
                                }
                            ]
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            }
        )
        return _sse_response(
            [
                f"data: {json.dumps({'choices': [{'delta': {'reasoning_content': 'step1 '}}]})}\n\n",
                f"data: {json.dumps({'choices': [{'delta': {'content': 'Hello '}}]})}\n\n",
                f"data: {json.dumps({'choices': [{'delta': {'content': 'world'}}]})}\n\n",
                f"data: {tool_chunk}\n\n",
                f"data: {json.dumps({'choices': [], 'usage': {'prompt_tokens': 1000, 'completion_tokens': 500, 'completion_tokens_details': {'reasoning_tokens': 200}}})}\n\n",
                "data: [DONE]\n\n",
            ]
        )

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={"openai": HttpProviderEndpointConfig(api_key="sk-proj-testkey1234")},
            pricing={
                "gpt-4o": ModelPricing(
                    input_per_million_usd=2.0,
                    output_per_million_usd=10.0,
                    reasoning_per_million_usd=10.0,
                )
            },
            transport=httpx.MockTransport(handler),
        )
    )

    req = InferenceRequest(
        provider="openai",
        model="gpt-4o",
        prompt="hi",
        reasoning_effort="medium",
    )
    resp = await collect_inference_response(req, adapter.stream(req))
    assert resp.text == "Hello world"
    assert resp.thinking == "step1 "
    assert resp.finish_reason == "tool_calls"
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].name == "lookup"
    assert resp.tool_calls[0].arguments == {"q": "a"}
    # (1000*2 + 500*10 + 200*10) / 1e6 * 1e6 = 9000 micros
    assert resp.usage.cost_usd_micros == 9000
    assert captured_requests[0].headers["authorization"] == "Bearer sk-proj-testkey1234"


@pytest.mark.asyncio
async def test_anthropic_and_gemini_http_dialects() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "anthropic.com" in str(request.url):
            return _sse_response(
                [
                    "event: message_start\ndata: {\"message\":{\"usage\":{\"input_tokens\":12}}}\n\n",
                    "event: content_block_delta\ndata: {\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm\"}}\n\n",
                    "event: content_block_delta\ndata: {\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
                    "event: message_delta\ndata: {\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":4}}\n\n",
                ]
            )
        return _sse_response(
            [
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"think\"},{\"text\":\"answer\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":10,\"thoughtsTokenCount\":5}}\n\n",
            ]
        )

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "anthropic": HttpProviderEndpointConfig(api_key="sk-ant-api03-testkey1234"),
                "gemini": HttpProviderEndpointConfig(api_key="AIzaSyTestPaidApiKey123456"),
            },
            transport=httpx.MockTransport(handler),
        )
    )

    ant_req = InferenceRequest(provider="anthropic", model="claude-3-5-sonnet", prompt="hi")
    ant_resp = await collect_inference_response(ant_req, adapter.stream(ant_req))
    assert ant_resp.thinking == "hmm"
    assert ant_resp.text == "ok"
    assert ant_resp.usage.input_tokens == 12
    assert ant_resp.usage.output_tokens == 4

    gem_req = InferenceRequest(provider="gemini", model="gemini-2.5-pro", prompt="hi")
    gem_resp = await collect_inference_response(gem_req, adapter.stream(gem_req))
    assert gem_resp.thinking == "think"
    assert gem_resp.text == "answer"
    assert gem_resp.usage.input_tokens == 20
    assert gem_resp.usage.reasoning_tokens == 5


@pytest.mark.asyncio
async def test_per_request_base_url_disabled_by_default_and_metadata_ips_blocked() -> None:
    transport = httpx.MockTransport(lambda _: _sse_response([]))
    adapter_default = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={"openai": HttpProviderEndpointConfig(api_key="sk-proj-testkey1234")},
            transport=transport,
        )
    )

    req_override = InferenceRequest(
        provider="openai",
        model="gpt-4o",
        prompt="hi",
        adapter_options={"base_url": "https://other.example.com/v1"},
    )
    with pytest.raises(GatewayClientError) as exc_disabled:
        await collect_inference_response(req_override, adapter_default.stream(req_override))
    assert exc_disabled.value.code == "invalid_request"

    adapter_allowed = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "openai": HttpProviderEndpointConfig(
                    base_url="https://api.openai.com/v1",
                    api_key="sk-proj-secret-origin-key",
                )
            },
            allow_per_request_base_url=True,
            transport=transport,
        )
    )

    for bad_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://169.254.170.2/v2/credentials",
        "http://metadata.google.internal/computeMetadata/v1",
        "http://[fd00:ec2::254]/latest/meta-data",
    ]:
        req_ssrf = InferenceRequest(
            provider="openai",
            model="gpt-4o",
            prompt="hi",
            adapter_options={"base_url": bad_url},
        )
        with pytest.raises(GatewayClientError) as exc_ssrf:
            await collect_inference_response(req_ssrf, adapter_allowed.stream(req_ssrf))
        assert exc_ssrf.value.code == "invalid_request"


@pytest.mark.asyncio
async def test_never_forwards_api_key_across_origins_and_rejects_redirects() -> None:
    seen_headers: list[httpx.Headers] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers)
        if "redirect.example.com" in str(request.url):
            return httpx.Response(
                status_code=302,
                headers={"location": "https://evil.example.com/steal"},
            )
        return _sse_response(
            [
                f"data: {json.dumps({'choices': [{'delta': {'content': 'ok'}, 'finish_reason': 'stop'}]})}\n\n",
                "data: [DONE]\n\n",
            ]
        )

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "openai": HttpProviderEndpointConfig(
                    base_url="https://api.openai.com/v1",
                    api_key="sk-proj-secret-origin-key",
                )
            },
            allow_per_request_base_url=True,
            transport=httpx.MockTransport(handler),
        )
    )

    req_cross = InferenceRequest(
        provider="openai",
        model="gpt-4o",
        prompt="hi",
        adapter_options={"base_url": "https://other.example.com/v1"},
    )
    resp = await collect_inference_response(req_cross, adapter.stream(req_cross))
    assert resp.text == "ok"
    assert "authorization" not in seen_headers[0]

    req_redir = InferenceRequest(
        provider="openai",
        model="gpt-4o",
        prompt="hi",
        adapter_options={"base_url": "https://redirect.example.com/v1"},
    )
    with pytest.raises(GatewayClientError) as exc_redir:
        await collect_inference_response(req_redir, adapter.stream(req_redir))
    assert exc_redir.value.code == "upstream_error"
    assert exc_redir.value.status_code == 302
    assert exc_redir.value.retryable is False


@pytest.mark.asyncio
async def test_crlf_rejection_redaction_and_bounded_buffers() -> None:
    transport = httpx.MockTransport(
        lambda _: httpx.Response(
            status_code=500,
            content=(
                b"upstream failed with https://user:topsecret@host.internal/api "
                b"and Bearer sk-proj-leakedkey999 and aisg_leakedpooltoken "
                + b"x" * 2000
            ),
        )
    )

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={"openai": HttpProviderEndpointConfig(api_key="sk-proj-bad\r\nX-Inject: 1")},
            transport=transport,
        )
    )
    req = InferenceRequest(provider="openai", model="gpt-4o", prompt="hi")
    with pytest.raises(GatewayClientError) as exc_crlf:
        await collect_inference_response(req, adapter.stream(req))
    assert exc_crlf.value.code == "invalid_request"

    adapter_err = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={"openai": HttpProviderEndpointConfig(api_key="sk-proj-leakedkey999")},
            max_error_body_bytes=256,
            transport=transport,
        )
    )
    with pytest.raises(GatewayClientError) as exc_500:
        await collect_inference_response(req, adapter_err.stream(req))
    assert exc_500.value.code == "upstream_error"
    assert "topsecret" not in exc_500.value.message
    assert "sk-proj-leakedkey999" not in exc_500.value.message
    assert "aisg_leakedpooltoken" not in exc_500.value.message
    assert len(exc_500.value.message) < 600

    assert "[REDACTED]" in redact_secrets("token aisg_abc123456")

    # Bounded SSE line size
    big_line_transport = httpx.MockTransport(
        lambda _: _sse_response([f"data: {'a' * 1024}\n\n"])
    )
    adapter_bounded = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={"openai": HttpProviderEndpointConfig(api_key="sk-proj-valid1234")},
            max_line_bytes=128,
            transport=big_line_transport,
        )
    )
    with pytest.raises(GatewayClientError) as exc_sse:
        await collect_inference_response(req, adapter_bounded.stream(req))
    assert exc_sse.value.code == "upstream_error"
    assert "maximum allowed size" in exc_sse.value.message


@pytest.mark.asyncio
async def test_http_pre_cancelled_event() -> None:
    ev = asyncio.Event()
    ev.set()
    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={"openai": HttpProviderEndpointConfig(api_key="sk-proj-valid1234")},
            transport=httpx.MockTransport(lambda _: _sse_response([])),
        )
    )
    req = InferenceRequest(provider="openai", model="gpt-4o", prompt="hi", cancel_event=ev)
    with pytest.raises(GatewayClientError) as exc_cancel:
        await collect_inference_response(req, adapter.stream(req))
    assert exc_cancel.value.code == "cancelled"


@pytest.mark.asyncio
async def test_http_sends_gateway_attribution_headers_only_to_gateways() -> None:
    from agent_gateway.contract import RequestMetadata

    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.clear()
        captured.update({k.lower(): v for k, v in request.headers.items()})
        return _sse_response(
            [
                f"data: {json.dumps({'choices': [{'delta': {'content': 'ok'}, 'finish_reason': 'stop'}]})}\n\n",
                "data: [DONE]\n\n",
            ]
        )

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "local": HttpProviderEndpointConfig(
                    base_url="http://127.0.0.1:8080/v1", is_gateway=True
                )
            },
            transport=httpx.MockTransport(handler),
        )
    )
    req = InferenceRequest(
        provider="local",
        model="qwen2.5-coder",
        prompt="hi",
        auth_mode="local",
        metadata=RequestMetadata(
            project="  ergondev/agent-gateway  ",
            issue="mo-yrood0",
            agent="worker-1",
            session_id="sess-123",
        ),
    )
    resp = await collect_inference_response(req, adapter.stream(req))
    assert resp.text == "ok"
    assert captured["x-gateway-project"] == "ergondev/agent-gateway"
    assert captured["x-gateway-issue"] == "mo-yrood0"
    assert captured["x-gateway-agent"] == "worker-1"
    assert captured["x-gateway-session"] == "sess-123"

    # Default vendor endpoints must NOT receive x-gateway-* headers.
    vendor_adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "openai": HttpProviderEndpointConfig(api_key="sk-test"),
                "anthropic": HttpProviderEndpointConfig(api_key="sk-ant-test"),
                "gemini": HttpProviderEndpointConfig(api_key="AIza-test"),
            },
            transport=httpx.MockTransport(handler),
        )
    )
    for provider in ("openai", "anthropic", "gemini"):
        vreq = InferenceRequest(
            provider=provider,  # type: ignore[arg-type]
            model="test-model",
            prompt="hi",
            auth_mode="api_key",
            metadata=RequestMetadata(
                project="ergondev/secret-proj", issue="mo-1", agent="a", session_id="s"
            ),
        )
        await collect_inference_response(vreq, vendor_adapter.stream(vreq))
        for key in ("x-gateway-project", "x-gateway-issue", "x-gateway-agent", "x-gateway-session"):
            assert key not in captured

    # Cross-origin base_url override on a gateway provider must NOT receive x-gateway-* headers.
    override_adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            allow_per_request_base_url=True,
            providers={
                "local": HttpProviderEndpointConfig(
                    base_url="http://127.0.0.1:8080/v1", is_gateway=True
                )
            },
            transport=httpx.MockTransport(handler),
        )
    )
    oreq = InferenceRequest(
        provider="local",
        model="qwen2.5-coder",
        prompt="hi",
        auth_mode="local",
        adapter_options={"base_url": "https://other.example.com/v1"},
        metadata=RequestMetadata(
            project="ergondev/secret-proj", issue="mo-1", agent="a", session_id="s"
        ),
    )
    await collect_inference_response(oreq, override_adapter.stream(oreq))
    for key in ("x-gateway-project", "x-gateway-issue", "x-gateway-agent", "x-gateway-session"):
        assert key not in captured


@pytest.mark.asyncio
async def test_http_rejects_invalid_attribution_headers() -> None:
    from agent_gateway.contract import RequestMetadata

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "local": HttpProviderEndpointConfig(
                    base_url="http://127.0.0.1:8080/v1", is_gateway=True
                )
            },
            transport=httpx.MockTransport(lambda _: _sse_response([])),
        )
    )
    for bad_project in ("bad\r\nheader", "bad\x0bheader", "has space", "non-ascii-é", "a" * 129):
        req = InferenceRequest(
            provider="local",
            model="qwen2.5-coder",
            prompt="hi",
            auth_mode="local",
            metadata=RequestMetadata(project=bad_project),
        )
        with pytest.raises(GatewayClientError) as exc:
            await collect_inference_response(req, adapter.stream(req))
        assert exc.value.code == "invalid_request"
