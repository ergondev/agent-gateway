from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from agent_gateway import (
    SUPPORTED_PROVIDERS,
    GatewayClientError,
    InferenceMessage,
    InferenceRequest,
    RequestMetadata,
    TextContentPart,
    ToolCall,
    UsagePatch,
    classify_http_status,
    collect_inference_response,
    create_agent_gateway_client,
    create_event_factory,
    normalize_error,
)
from agent_gateway.events import StreamEvent


class FakeAdapter:
    name = "fake-adapter"
    supported_providers = ("openai",)
    supported_auth_modes = ("api_key",)

    def __init__(self, clock_values: list[int]) -> None:
        self._iter = iter(clock_values)
        self.last_request: InferenceRequest | None = None

    def _clock(self) -> int:
        return next(self._iter)

    async def stream(self, request: InferenceRequest) -> AsyncIterator[StreamEvent]:
        self.last_request = request
        ev = create_event_factory(str(request.provider), request.model, self._clock)
        yield ev.start(auth_mode="api_key", request_id=request.metadata.request_id if request.metadata else None)
        yield ev.thinking_delta("plan...")
        yield ev.text_delta("hello ")
        yield ev.text_delta("world")
        yield ev.tool_call_delta(index=0, id="tc_1", name="get_quote", arguments_delta='{"sym":')
        yield ev.tool_call_delta(index=0, arguments_delta='"AAPL"}')
        yield ev.usage(UsagePatch(input_tokens=10, output_tokens=5, reasoning_tokens=3, cost_usd_micros=420))
        yield ev.done(finish_reason="tool_calls")


@pytest.mark.asyncio
async def test_client_generate_collects_text_thinking_tools_usage_and_timing() -> None:
    # clock calls: start_factory=1000, start=1000, thinking=1015, text1=1020, text2=1025,
    # tc1=1030, tc2=1035, usage=1040, done=1050
    adapter = FakeAdapter([1000, 1000, 1015, 1020, 1025, 1030, 1035, 1040, 1050])
    client = create_agent_gateway_client(
        adapters=(adapter,),
        default_metadata=RequestMetadata(project="fringefinance", tags={"env": "test"}),
    )

    resp = await client.generate(
        InferenceRequest(
            provider="openai",
            model="gpt-4o-mini",
            messages=[InferenceMessage(role="user", content=[TextContentPart(text="Hi")])],
            metadata=RequestMetadata(request_id="req-123", tags={"tier": "p2"}),
        )
    )

    assert resp.text == "hello world"
    assert resp.thinking == "plan..."
    assert resp.finish_reason == "tool_calls"
    assert resp.usage.input_tokens == 10
    assert resp.usage.output_tokens == 5
    assert resp.usage.reasoning_tokens == 3
    assert resp.usage.cost_usd_micros == 420
    assert resp.timing.started_at_ms == 1000
    assert resp.timing.ttft_ms == 15
    assert resp.timing.duration_ms == 50
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0] == ToolCall(
        id="tc_1",
        name="get_quote",
        arguments_json='{"sym":"AAPL"}',
        arguments={"sym": "AAPL"},
    )
    assert adapter.last_request is not None
    assert adapter.last_request.metadata is not None
    assert adapter.last_request.metadata.project == "fringefinance"
    assert adapter.last_request.metadata.request_id == "req-123"
    assert adapter.last_request.metadata.tags == {"env": "test", "tier": "p2"}


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_provider", ["kimi", "Kimi", "kimi-k2", "moonshot", "moonshotai"])
async def test_kimi_is_completely_excluded(bad_provider: str) -> None:
    assert "kimi" not in SUPPORTED_PROVIDERS
    assert "moonshot" not in SUPPORTED_PROVIDERS
    client = create_agent_gateway_client()
    with pytest.raises(GatewayClientError) as exc_info:
        await client.generate(InferenceRequest(provider=bad_provider, model="k2", prompt="hi"))
    assert exc_info.value.code == "invalid_request"
    assert exc_info.value.retryable is False


@pytest.mark.asyncio
async def test_request_validation_and_error_taxonomy() -> None:
    client = create_agent_gateway_client()

    with pytest.raises(GatewayClientError) as exc_empty_prompt:
        await client.generate(InferenceRequest(provider="openai", model="gpt-4o"))
    assert exc_empty_prompt.value.code == "invalid_request"

    with pytest.raises(GatewayClientError) as exc_bad_timeout:
        await client.generate(
            InferenceRequest(provider="openai", model="gpt-4o", prompt="hi", timeout_ms=-5)
        )
    assert exc_bad_timeout.value.code == "invalid_request"

    assert classify_http_status(401) == "auth_failed"
    assert classify_http_status(403) == "auth_failed"
    assert classify_http_status(429) == "rate_limited"
    assert classify_http_status(503) == "overload"
    assert classify_http_status(529) == "overload"
    assert classify_http_status(408) == "timeout"
    assert classify_http_status(504) == "timeout"
    assert classify_http_status(400) == "invalid_request"
    assert classify_http_status(500) == "upstream_error"

    norm = normalize_error(RuntimeError("rate limit exceeded for sk-proj-secret12345"))
    assert norm.code == "rate_limited"
    assert norm.retryable is True
    assert "sk-proj-secret12345" not in norm.message
    assert "[REDACTED]" in norm.message


@pytest.mark.asyncio
async def test_collect_inference_response_raises_on_error_event() -> None:
    ev = create_event_factory("openai", "gpt-4o", lambda: 100)

    async def failing_stream() -> AsyncIterator[StreamEvent]:
        yield ev.start(auth_mode="api_key")
        yield ev.error(GatewayClientError("overload", "upstream overloaded", provider="openai"))

    with pytest.raises(GatewayClientError) as exc_info:
        await collect_inference_response(
            InferenceRequest(provider="openai", model="gpt-4o", prompt="hi"),
            failing_stream(),
        )
    assert exc_info.value.code == "overload"
    assert exc_info.value.retryable is True
