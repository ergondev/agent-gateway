from __future__ import annotations

import asyncio
import importlib
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ..contract import (
    AuthMode,
    ClockFn,
    FinishReason,
    InferenceRequest,
    TimingMetrics,
    ToolCall,
    UsageMetrics,
    UsagePatch,
)
from ..errors import GatewayClientError, normalize_error
from ..events import StreamEvent, create_event_factory
from ..internal.abort import ManagedCancellation, aclosing_if_supported
from ..internal.messages import (
    content_to_plain_text,
    normalize_messages,
    safe_parse_json,
    validate_inference_request,
)
from ..internal.usage import empty_usage, merge_usage

DEFAULT_MAX_TOOL_ARGS_BYTES = 1_048_576

ALLOWED_OPENAI_ADAPTER_OPTIONS: frozenset[str] = frozenset(
    {
        "top_p",
        "stop",
        "presence_penalty",
        "frequency_penalty",
        "seed",
        "n",
        "logprobs",
        "top_logprobs",
        "user",
        "parallel_tool_calls",
        "tool_choice",
        "response_format",
        "service_tier",
        "metadata",
    }
)


@dataclass(frozen=True, slots=True)
class OpenAiSdkAdapterOptions:
    """Configuration for the official OpenAI Python SDK adapter."""

    client: Any | None = None
    create_client: Callable[[], Awaitable[Any] | Any] | None = None
    default_params: Mapping[str, Any] | None = None
    clock: ClockFn | None = None


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _map_finish_reason(reason: object) -> FinishReason:
    if reason == "stop":
        return "stop"
    if reason == "length":
        return "length"
    if reason in ("tool_calls", "function_call"):
        return "tool_calls"
    if reason == "content_filter":
        return "content_filter"
    return "unknown"


async def _default_create_openai_client() -> Any:
    try:
        mod = importlib.import_module("openai")
        async_cls = getattr(mod, "AsyncOpenAI", None)
        if async_cls is None:
            raise ImportError("openai.AsyncOpenAI not found")
        return async_cls()
    except ImportError:
        raise GatewayClientError(
            "provider_unavailable",
            'Optional dependency "openai" is not installed or failed to load.',
            provider="openai",
        ) from None


class OpenAiSdkAdapter:
    """Official Python SDK adapter for OpenAI / Codex via `openai.AsyncOpenAI`."""

    name: str = "openai-sdk"
    supported_providers: tuple[str, ...] = ("openai", "codex")
    supported_auth_modes: tuple[AuthMode, ...] = ("sdk",)

    def __init__(self, options: OpenAiSdkAdapterOptions | None = None) -> None:
        self._options = options or OpenAiSdkAdapterOptions()

    async def _resolve_client(self) -> Any:
        if self._options.client is not None:
            return self._options.client
        if self._options.create_client is not None:
            created = self._options.create_client()
            if asyncio.iscoroutine(created) or isinstance(created, Awaitable):
                return await created
            return created
        return await _default_create_openai_client()

    async def stream(self, request: InferenceRequest) -> AsyncIterator[StreamEvent]:
        validate_inference_request(request)
        provider = str(request.provider)
        events = create_event_factory(provider, request.model, self._options.clock)
        cancellation = ManagedCancellation(request.cancel_event, request.timeout_ms)

        ttft_ms: int | None = None

        def record_first_token() -> None:
            nonlocal ttft_ms
            if ttft_ms is None:
                ttft_ms = events.elapsed()

        usage: UsageMetrics = empty_usage()
        finish_reason: FinishReason = "stop"
        pending_tools: dict[int, tuple[str, str, list[str], int]] = {}

        try:
            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            system, messages = normalize_messages(request)
            oai_messages: list[dict[str, Any]] = []
            if system:
                oai_messages.append({"role": "system", "content": system})
            for msg in messages:
                entry: dict[str, Any] = {
                    "role": msg.role,
                    "content": content_to_plain_text(msg.content),
                }
                if msg.name:
                    entry["name"] = msg.name
                if msg.tool_call_id:
                    entry["tool_call_id"] = msg.tool_call_id
                oai_messages.append(entry)

            params: dict[str, Any] = {}
            if self._options.default_params:
                params.update(self._options.default_params)
            if request.adapter_options:
                for key, value in request.adapter_options.items():
                    if key not in ALLOWED_OPENAI_ADAPTER_OPTIONS:
                        raise GatewayClientError(
                            "invalid_request",
                            f'Disallowed per-request adapter_option "{key}" for openai-sdk',
                            provider=provider,
                            model=request.model,
                        )
                    params[key] = value

            client = await self._resolve_client()
            params["model"] = request.model
            params["messages"] = oai_messages
            params["stream"] = True
            params["stream_options"] = {"include_usage": True}
            if request.temperature is not None:
                params["temperature"] = request.temperature
            if request.max_tokens is not None:
                params["max_tokens"] = request.max_tokens
            if request.reasoning_effort is not None and request.reasoning_effort != "none":
                params["reasoning_effort"] = request.reasoning_effort
            if request.tools:
                params["tools"] = [
                    {
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": dict(t.input_schema),
                            **({"strict": t.strict} if t.strict is not None else {}),
                        },
                    }
                    for t in request.tools
                ]

            yield events.start(
                auth_mode="sdk",
                request_id=request.metadata.request_id if request.metadata else None,
            )

            stream_obj = await client.chat.completions.create(**params)
            async with aclosing_if_supported(stream_obj) as managed_stream:
                async for chunk in managed_stream:
                    if cancellation.is_aborted:
                        yield events.error(cancellation.to_error(provider, request.model))
                        return

                    choices = _get_field(chunk, "choices") or []
                    if choices:
                        choice = choices[0]
                        delta = _get_field(choice, "delta")
                        if delta is not None:
                            reasoning = _get_field(delta, "reasoning_content") or _get_field(
                                delta, "reasoning"
                            )
                            if isinstance(reasoning, str) and reasoning:
                                record_first_token()
                                yield events.thinking_delta(reasoning)
                            content = _get_field(delta, "content")
                            if isinstance(content, str) and content:
                                record_first_token()
                                yield events.text_delta(content)
                            tool_calls = _get_field(delta, "tool_calls") or []
                            for raw_tc in tool_calls:
                                idx = _get_field(raw_tc, "index", 0)
                                if not isinstance(idx, int):
                                    idx = 0
                                p_id, p_name, p_parts, p_bytes = pending_tools.get(
                                    idx,
                                    (str(_get_field(raw_tc, "id") or f"call_{idx}"), "", [], 0),
                                )
                                tc_id = _get_field(raw_tc, "id")
                                if isinstance(tc_id, str) and tc_id:
                                    p_id = tc_id
                                fn = _get_field(raw_tc, "function")
                                fn_name = _get_field(fn, "name") if fn is not None else None
                                if isinstance(fn_name, str) and fn_name:
                                    p_name = fn_name
                                arg_delta = _get_field(fn, "arguments") if fn is not None else ""
                                arg_delta_str = arg_delta if isinstance(arg_delta, str) else ""
                                if arg_delta_str:
                                    p_bytes += len(arg_delta_str.encode("utf-8"))
                                    if p_bytes > DEFAULT_MAX_TOOL_ARGS_BYTES:
                                        raise GatewayClientError(
                                            "upstream_error",
                                            f"Tool call arguments exceeded maximum allowed size ({DEFAULT_MAX_TOOL_ARGS_BYTES} bytes)",
                                            provider=provider,
                                            model=request.model,
                                        )
                                    p_parts.append(arg_delta_str)
                                pending_tools[idx] = (p_id, p_name, p_parts, p_bytes)
                                record_first_token()
                                yield events.tool_call_delta(
                                    index=idx,
                                    id=p_id,
                                    name=p_name or None,
                                    arguments_delta=arg_delta_str,
                                )
                        raw_finish = _get_field(choice, "finish_reason")
                        if raw_finish is not None:
                            finish_reason = _map_finish_reason(raw_finish)

                    raw_usage = _get_field(chunk, "usage")
                    if raw_usage is not None:
                        prompt_details = _get_field(raw_usage, "prompt_tokens_details")
                        completion_details = _get_field(raw_usage, "completion_tokens_details")
                        patch = UsagePatch(
                            input_tokens=_get_field(raw_usage, "prompt_tokens"),
                            output_tokens=_get_field(raw_usage, "completion_tokens"),
                            reasoning_tokens=_get_field(completion_details, "reasoning_tokens")
                            if completion_details is not None
                            else None,
                            cache_read_tokens=_get_field(prompt_details, "cached_tokens")
                            if prompt_details is not None
                            else None,
                        )
                        usage = merge_usage(usage, patch)
                        yield events.usage(patch)

            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            for idx, (p_id, p_name, p_parts, _) in pending_tools.items():
                args_json = "".join(p_parts) or "{}"
                yield events.tool_call(
                    ToolCall(
                        id=p_id,
                        name=p_name or "unknown",
                        arguments_json=args_json,
                        arguments=safe_parse_json(args_json),
                    ),
                    idx,
                )

            yield events.done(
                finish_reason=finish_reason,
                usage=usage,
                timing=TimingMetrics(
                    started_at_ms=events.started_at_ms,
                    ttft_ms=ttft_ms,
                    duration_ms=events.elapsed(),
                ),
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return
            yield events.error(normalize_error(exc, provider=provider, model=request.model))
        finally:
            cancellation.cleanup()
