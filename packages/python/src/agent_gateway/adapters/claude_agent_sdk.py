from __future__ import annotations

import asyncio
import contextlib
import importlib
import inspect
import json
import sys
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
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
from ..internal.abort import ManagedCancellation
from ..internal.messages import (
    build_single_prompt,
    normalize_messages,
    safe_parse_json,
    validate_inference_request,
)
from ..internal.usage import empty_usage, merge_usage, usd_to_micros

ClaudeQueryFn = Callable[..., AsyncIterable[Any]]

DEFAULT_MAX_TOOL_ARGS_BYTES = 1_048_576

ALLOWED_CLAUDE_ADAPTER_OPTIONS: frozenset[str] = frozenset(
    {
        "max_turns",
        "max_budget_usd",
        "fallback_model",
        "max_thinking_tokens",
        "betas",
    }
)


def _build_claude_sdk_options(
    options_cls: Any,
    query_options: dict[str, Any],
) -> Any:
    if options_cls is None or not callable(options_cls):
        return query_options
    try:
        sig = inspect.signature(options_cls)
    except (TypeError, ValueError):
        return options_cls(**query_options)
    accepts_var_kw = any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )
    if accepts_var_kw:
        return options_cls(**query_options)
    filtered = {k: v for k, v in query_options.items() if k in sig.parameters}
    return options_cls(**filtered)


@dataclass(frozen=True, slots=True)
class ClaudeAgentSdkAdapterOptions:
    """Configuration for the official Claude Agent SDK / Anthropic Python SDK adapter."""

    query: ClaudeQueryFn | None = None
    load_sdk: Callable[[], Awaitable[Any] | Any] | None = None
    default_query_options: Mapping[str, Any] | None = None
    clock: ClockFn | None = None


def _map_stop_reason(reason: object) -> FinishReason:
    if reason in ("end_turn", "stop_sequence", "success"):
        return "stop"
    if reason in ("max_tokens", "error_max_turns"):
        return "length"
    if reason == "tool_use":
        return "tool_calls"
    if reason == "refusal":
        return "content_filter"
    return "unknown"


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _extract_usage_patch(raw: Any) -> UsagePatch | None:
    if raw is None:
        return None
    input_tokens = _get_field(raw, "input_tokens")
    output_tokens = _get_field(raw, "output_tokens")
    reasoning_tokens = _get_field(raw, "reasoning_tokens")
    cache_read = _get_field(raw, "cache_read_input_tokens")
    cache_write = _get_field(raw, "cache_creation_input_tokens")
    patch = UsagePatch(
        input_tokens=int(input_tokens)
        if isinstance(input_tokens, (int, float)) and not isinstance(input_tokens, bool)
        else None,
        output_tokens=int(output_tokens)
        if isinstance(output_tokens, (int, float)) and not isinstance(output_tokens, bool)
        else None,
        reasoning_tokens=int(reasoning_tokens)
        if isinstance(reasoning_tokens, (int, float)) and not isinstance(reasoning_tokens, bool)
        else None,
        cache_read_tokens=int(cache_read)
        if isinstance(cache_read, (int, float)) and not isinstance(cache_read, bool)
        else None,
        cache_write_tokens=int(cache_write)
        if isinstance(cache_write, (int, float)) and not isinstance(cache_write, bool)
        else None,
    )
    if (
        patch.input_tokens is None
        and patch.output_tokens is None
        and patch.reasoning_tokens is None
        and patch.cache_read_tokens is None
        and patch.cache_write_tokens is None
    ):
        return None
    return patch


async def _default_load_claude_sdk() -> Any:
    try:
        mod = importlib.import_module("claude_agent_sdk")
        if hasattr(mod, "query"):
            return mod
    except ImportError:
        pass
    raise GatewayClientError(
        "provider_unavailable",
        'Optional dependency "claude-agent-sdk" is not installed or failed to load.',
        provider="claude",
    )


class ClaudeAgentSdkAdapter:
    """Official Python SDK adapter for Anthropic Claude via `claude-agent-sdk`."""

    name: str = "claude-agent-sdk"
    supported_providers: tuple[str, ...] = ("claude",)
    supported_auth_modes: tuple[AuthMode, ...] = ("sdk",)

    def __init__(self, options: ClaudeAgentSdkAdapterOptions | None = None) -> None:
        self._options = options or ClaudeAgentSdkAdapterOptions()

    async def _resolve_sdk(self) -> tuple[ClaudeQueryFn, Any]:
        if self._options.query is not None:
            query_module = getattr(self._options.query, "__module__", "")
            options_cls: Any = None
            if isinstance(query_module, str) and query_module.startswith("claude_agent_sdk"):
                mod_obj = sys.modules.get(query_module) or sys.modules.get("claude_agent_sdk")
                options_cls = getattr(mod_obj, "ClaudeAgentOptions", None) if mod_obj else None
            return self._options.query, options_cls
        if self._options.load_sdk is not None:
            loaded = self._options.load_sdk()
            if asyncio.iscoroutine(loaded) or isinstance(loaded, Awaitable):
                loaded = await loaded
            query_fn = getattr(loaded, "query", None)
            if callable(query_fn):
                return query_fn, getattr(loaded, "ClaudeAgentOptions", None)
            raise GatewayClientError(
                "provider_unavailable",
                "Loaded Claude SDK module does not expose query()",
                provider="claude",
            )
        mod = await _default_load_claude_sdk()
        return mod.query, getattr(mod, "ClaudeAgentOptions", None)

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
        saw_stream_deltas = False
        pending_tools: dict[int, tuple[str, str, list[str], int]] = {}
        sdk_stream: Any = None

        try:
            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            query_fn, options_cls = await self._resolve_sdk()
            system, _ = normalize_messages(request)
            prompt = build_single_prompt(replace(request, system=None))

            query_options: dict[str, Any] = {}
            if self._options.default_query_options:
                query_options.update(self._options.default_query_options)
            if request.adapter_options:
                for key, value in request.adapter_options.items():
                    if key not in ALLOWED_CLAUDE_ADAPTER_OPTIONS:
                        raise GatewayClientError(
                            "invalid_request",
                            f'Disallowed per-request adapter_option "{key}" for claude-agent-sdk',
                            provider=provider,
                            model=request.model,
                        )
                    query_options[key] = value
            query_options["model"] = request.model
            query_options["include_partial_messages"] = True
            if system:
                query_options["system_prompt"] = system
            if request.max_tokens is not None:
                query_options["max_tokens"] = request.max_tokens
            if request.reasoning_effort is not None:
                query_options["effort"] = request.reasoning_effort
            if request.response_format is not None and request.response_format.type == "json_schema":
                query_options["output_format"] = {
                    "type": "json_schema",
                    "schema": dict(request.response_format.json_schema.schema),
                }

            effective_auth_mode: AuthMode = (
                "sdk"
                if request.auth_mode is None or request.auth_mode == "sdk"
                else "cli"
                if request.auth_mode == "cli"
                else "api_key"
                if request.auth_mode == "api_key"
                else "local"
                if request.auth_mode == "local"
                else "sdk"
            )
            yield events.start(
                auth_mode=effective_auth_mode,
                request_id=request.metadata.request_id if request.metadata else None,
            )

            sdk_options = _build_claude_sdk_options(options_cls, query_options)
            sdk_stream = query_fn(prompt=prompt, options=sdk_options)

            async for msg in sdk_stream:
                if cancellation.is_aborted:
                    yield events.error(cancellation.to_error(provider, request.model))
                    return

                msg_type = _get_field(msg, "type")
                if msg_type == "stream_event":
                    raw_event = _get_field(msg, "event")
                    if raw_event is None:
                        continue
                    raw_type = _get_field(raw_event, "type")
                    raw_index = _get_field(raw_event, "index", 0)
                    index = int(raw_index) if isinstance(raw_index, int) else 0

                    if raw_type == "message_start":
                        message_obj = _get_field(raw_event, "message")
                        patch = _extract_usage_patch(_get_field(message_obj, "usage"))
                        if patch is not None:
                            usage = merge_usage(usage, patch)
                            yield events.usage(patch)
                    elif raw_type == "content_block_start":
                        block = _get_field(raw_event, "content_block")
                        if _get_field(block, "type") == "tool_use":
                            pending_tools[index] = (
                                str(_get_field(block, "id") or f"tool_{index}"),
                                str(_get_field(block, "name") or "unknown"),
                                [],
                                0,
                            )
                    elif raw_type == "content_block_delta":
                        delta = _get_field(raw_event, "delta")
                        delta_type = _get_field(delta, "type")
                        if delta_type == "thinking_delta" and isinstance(
                            _get_field(delta, "thinking"), str
                        ):
                            saw_stream_deltas = True
                            record_first_token()
                            yield events.thinking_delta(_get_field(delta, "thinking"), index)
                        elif delta_type == "text_delta" and isinstance(
                            _get_field(delta, "text"), str
                        ):
                            saw_stream_deltas = True
                            record_first_token()
                            yield events.text_delta(_get_field(delta, "text"), index)
                        elif delta_type == "input_json_delta" and isinstance(
                            _get_field(delta, "partial_json"), str
                        ):
                            saw_stream_deltas = True
                            record_first_token()
                            partial = _get_field(delta, "partial_json")
                            pending = pending_tools.get(index)
                            if pending is not None:
                                p_id, p_name, p_parts, p_bytes = pending
                                p_bytes += len(partial.encode("utf-8"))
                                if p_bytes > DEFAULT_MAX_TOOL_ARGS_BYTES:
                                    raise GatewayClientError(
                                        "upstream_error",
                                        f"Tool call arguments exceeded maximum allowed size ({DEFAULT_MAX_TOOL_ARGS_BYTES} bytes)",
                                        provider=provider,
                                        model=request.model,
                                    )
                                p_parts.append(partial)
                                pending_tools[index] = (p_id, p_name, p_parts, p_bytes)
                                yield events.tool_call_delta(
                                    index=index,
                                    id=p_id,
                                    name=p_name,
                                    arguments_delta=partial,
                                )
                    elif raw_type == "content_block_stop":
                        pending = pending_tools.pop(index, None)
                        if pending is not None:
                            p_id, p_name, p_parts, _ = pending
                            args_json = "".join(p_parts) or "{}"
                            yield events.tool_call(
                                ToolCall(
                                    id=p_id,
                                    name=p_name,
                                    arguments_json=args_json,
                                    arguments=safe_parse_json(args_json),
                                ),
                                index,
                            )
                    elif raw_type == "message_delta":
                        delta = _get_field(raw_event, "delta")
                        stop_reason = _get_field(delta, "stop_reason")
                        if stop_reason is not None:
                            finish_reason = _map_stop_reason(stop_reason)
                        patch = _extract_usage_patch(_get_field(raw_event, "usage"))
                        if patch is not None:
                            usage = merge_usage(usage, patch)
                            yield events.usage(patch)
                elif msg_type == "assistant" and not saw_stream_deltas:
                    message_obj = _get_field(msg, "message")
                    content = _get_field(message_obj, "content")
                    if isinstance(content, list):
                        for i, block in enumerate(content):
                            btype = _get_field(block, "type")
                            if btype == "thinking" and isinstance(
                                _get_field(block, "thinking"), str
                            ):
                                record_first_token()
                                yield events.thinking_delta(_get_field(block, "thinking"), i)
                            elif btype == "text" and isinstance(_get_field(block, "text"), str):
                                record_first_token()
                                yield events.text_delta(_get_field(block, "text"), i)
                            elif btype == "tool_use":
                                record_first_token()
                                input_val = _get_field(block, "input", {})
                                args_json = (
                                    input_val
                                    if isinstance(input_val, str)
                                    else json.dumps(input_val)
                                )
                                yield events.tool_call(
                                    ToolCall(
                                        id=str(_get_field(block, "id") or f"tool_{i}"),
                                        name=str(_get_field(block, "name") or "unknown"),
                                        arguments_json=args_json,
                                        arguments=safe_parse_json(input_val)
                                        if isinstance(input_val, str)
                                        else input_val,
                                    ),
                                    i,
                                )
                    patch = _extract_usage_patch(_get_field(message_obj, "usage"))
                    if patch is not None:
                        usage = merge_usage(usage, patch)
                        yield events.usage(patch)
                elif msg_type == "result":
                    base_patch = _extract_usage_patch(_get_field(msg, "usage"))
                    total_cost = _get_field(msg, "total_cost_usd")
                    cost_micros = (
                        usd_to_micros(float(total_cost))
                        if isinstance(total_cost, (int, float)) and not isinstance(total_cost, bool)
                        else None
                    )
                    if base_patch is not None or cost_micros is not None:
                        merged_patch = UsagePatch(
                            input_tokens=base_patch.input_tokens if base_patch else None,
                            output_tokens=base_patch.output_tokens if base_patch else None,
                            reasoning_tokens=base_patch.reasoning_tokens if base_patch else None,
                            cache_read_tokens=base_patch.cache_read_tokens if base_patch else None,
                            cache_write_tokens=base_patch.cache_write_tokens if base_patch else None,
                            cost_usd_micros=cost_micros,
                        )
                        usage = merge_usage(usage, merged_patch)
                        yield events.usage(merged_patch)
                    if _get_field(msg, "is_error") is True:
                        err_text = _get_field(msg, "result")
                        yield events.error(
                            GatewayClientError(
                                "upstream_error",
                                str(err_text)
                                if isinstance(err_text, str)
                                else "Claude Agent SDK returned an error result",
                                provider=provider,
                                model=request.model,
                            )
                        )
                        return
                    subtype = _get_field(msg, "subtype")
                    if subtype is not None and finish_reason == "stop":
                        mapped = _map_stop_reason(subtype)
                        if mapped != "unknown":
                            finish_reason = mapped

            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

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
            aclose = getattr(sdk_stream, "aclose", None)
            if callable(aclose):
                with contextlib.suppress(Exception):
                    await aclose()
