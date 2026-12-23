from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest

from agent_gateway import (
    ClaudeAgentSdkAdapterOptions,
    GoogleGenAiSdkAdapter,
    GoogleGenAiSdkAdapterOptions,
    InferenceRequest,
    OpenAiSdkAdapter,
    OpenAiSdkAdapterOptions,
    collect_inference_response,
    create_agent_gateway_client,
)


@pytest.mark.asyncio
async def test_claude_agent_sdk_adapter_streaming() -> None:
    captured: dict[str, Any] = {}

    async def fake_query(*, prompt: str, options: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        captured["prompt"] = prompt
        captured["options"] = options
        yield {
            "type": "stream_event",
            "event": {"type": "message_start", "message": {"usage": {"input_tokens": 15}}},
        }
        yield {
            "type": "stream_event",
            "event": {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "thinking_delta", "thinking": "reasoning..."},
            },
        }
        yield {
            "type": "stream_event",
            "event": {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "text_delta", "text": "hello claude"},
            },
        }
        yield {
            "type": "stream_event",
            "event": {
                "type": "content_block_start",
                "index": 2,
                "content_block": {"type": "tool_use", "id": "tu_1", "name": "search"},
            },
        }
        yield {
            "type": "stream_event",
            "event": {
                "type": "content_block_delta",
                "index": 2,
                "delta": {"type": "input_json_delta", "partial_json": '{"q":"test"}'},
            },
        }
        yield {
            "type": "stream_event",
            "event": {"type": "content_block_stop", "index": 2},
        }
        yield {
            "type": "stream_event",
            "event": {
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use"},
                "usage": {"output_tokens": 9},
            },
        }
        yield {"type": "result", "total_cost_usd": 0.0025, "is_error": False}

    client = create_agent_gateway_client(
        claude=ClaudeAgentSdkAdapterOptions(query=fake_query),
    )
    resp = await client.generate(
        InferenceRequest(
            provider="claude",
            model="claude-sonnet-4-5",
            system="be brief",
            prompt="hi",
            reasoning_effort="high",
        )
    )
    assert resp.thinking == "reasoning..."
    assert resp.text == "hello claude"
    assert resp.finish_reason == "tool_calls"
    assert resp.usage.input_tokens == 15
    assert resp.usage.output_tokens == 9
    assert resp.usage.cost_usd_micros == 2500
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].name == "search"
    assert resp.tool_calls[0].arguments == {"q": "test"}
    assert captured["options"]["system_prompt"] == "be brief"
    assert captured["options"]["effort"] == "high"


@pytest.mark.asyncio
async def test_openai_sdk_adapter_streaming() -> None:
    class FakeCompletions:
        async def create(self, **kwargs: Any) -> AsyncIterator[dict[str, Any]]:
            async def _gen() -> AsyncIterator[dict[str, Any]]:
                yield {"choices": [{"delta": {"reasoning_content": "step "}}]}
                yield {"choices": [{"delta": {"content": "hello openai"}, "finish_reason": "stop"}]}
                yield {"choices": [], "usage": {"prompt_tokens": 8, "completion_tokens": 4}}

            return _gen()

    class FakeChat:
        completions = FakeCompletions()

    class FakeOpenAiClient:
        chat = FakeChat()

    adapter = OpenAiSdkAdapter(OpenAiSdkAdapterOptions(client=FakeOpenAiClient()))
    req = InferenceRequest(provider="openai", model="gpt-4o", prompt="hi", auth_mode="sdk")
    resp = await collect_inference_response(req, adapter.stream(req))
    assert resp.thinking == "step "
    assert resp.text == "hello openai"
    assert resp.usage.input_tokens == 8
    assert resp.usage.output_tokens == 4


@pytest.mark.asyncio
async def test_google_genai_sdk_adapter_streaming() -> None:
    class FakeModels:
        async def generate_content_stream(self, **kwargs: Any) -> AsyncIterator[dict[str, Any]]:
            async def _gen() -> AsyncIterator[dict[str, Any]]:
                yield {
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"thought": True, "text": "thinking"},
                                    {"text": "hello gemini"},
                                ]
                            },
                            "finish_reason": "STOP",
                        }
                    ],
                    "usage_metadata": {
                        "prompt_token_count": 11,
                        "candidates_token_count": 6,
                        "thoughts_token_count": 2,
                    },
                }

            return _gen()

    class FakeAio:
        models = FakeModels()

    class FakeGenAiClient:
        aio = FakeAio()

    adapter = GoogleGenAiSdkAdapter(GoogleGenAiSdkAdapterOptions(client=FakeGenAiClient()))
    req = InferenceRequest(provider="gemini", model="gemini-2.5-pro", prompt="hi", auth_mode="sdk")
    resp = await collect_inference_response(req, adapter.stream(req))
    assert resp.thinking == "thinking"
    assert resp.text == "hello gemini"
    assert resp.usage.input_tokens == 11
    assert resp.usage.output_tokens == 6
    assert resp.usage.reasoning_tokens == 2
