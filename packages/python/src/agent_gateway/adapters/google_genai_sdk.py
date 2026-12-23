from __future__ import annotations

import asyncio
import importlib
import json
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

ALLOWED_GOOGLE_GENAI_ADAPTER_OPTIONS: frozenset[str] = frozenset(
    {
        "top_p",
        "top_k",
        "candidate_count",
        "stop_sequences",
        "presence_penalty",
        "frequency_penalty",
        "seed",
        "response_mime_type",
        "response_schema",
        "thinking_config",
        "safety_settings",
    }
)


@dataclass(frozen=True, slots=True)
class GoogleGenAiSdkAdapterOptions:
    """Configuration for the official Google GenAI Python SDK (`google-genai`)."""

    client: Any | None = None
    create_client: Callable[[], Awaitable[Any] | Any] | None = None
    default_config: Mapping[str, Any] | None = None
    clock: ClockFn | None = None


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _map_gemini_finish_reason(reason: object) -> FinishReason:
    raw = str(reason).upper() if reason is not None else ""
    if raw.endswith("STOP"):
        return "stop"
    if raw.endswith("MAX_TOKENS"):
        return "length"
    if any(tag in raw for tag in ("SAFETY", "RECITATION", "PROHIBITED_CONTENT")):
        return "content_filter"
    return "unknown"


async def _default_create_genai_client() -> Any:
    try:
        mod = importlib.import_module("google.genai")
        client_cls = getattr(mod, "Client", None)
        if client_cls is None:
            raise ImportError("google.genai.Client not found")
        return client_cls()
    except ImportError:
        raise GatewayClientError(
            "provider_unavailable",
            'Optional dependency "google-genai" is not installed or failed to load.',
            provider="gemini",
        ) from None


class GoogleGenAiSdkAdapter:
    """Official Python SDK adapter for Google Gemini via `google-genai`."""

    name: str = "google-genai-sdk"
    supported_providers: tuple[str, ...] = ("gemini",)
    supported_auth_modes: tuple[AuthMode, ...] = ("sdk",)

    def __init__(self, options: GoogleGenAiSdkAdapterOptions | None = None) -> None:
        self._options = options or GoogleGenAiSdkAdapterOptions()

    async def _resolve_client(self) -> Any:
        if self._options.client is not None:
            return self._options.client
        if self._options.create_client is not None:
            created = self._options.create_client()
            if asyncio.iscoroutine(created) or isinstance(created, Awaitable):
                return await created
            return created
        return await _default_create_genai_client()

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

        try:
            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            system, messages = normalize_messages(request)
            contents = [
                {
                    "role": "model" if m.role == "assistant" else "user",
                    "parts": [{"text": content_to_plain_text(m.content)}],
                }
                for m in messages
            ]

            config: dict[str, Any] = {}
            if self._options.default_config:
                config.update(self._options.default_config)
            if request.adapter_options:
                for key, value in request.adapter_options.items():
                    if key not in ALLOWED_GOOGLE_GENAI_ADAPTER_OPTIONS:
                        raise GatewayClientError(
                            "invalid_request",
                            f'Disallowed per-request adapter_option "{key}" for google-genai-sdk',
                            provider=provider,
                            model=request.model,
                        )
                    config[key] = value
            if system:
                config["system_instruction"] = system

            client = await self._resolve_client()
            if request.temperature is not None:
                config["temperature"] = request.temperature
            if request.max_tokens is not None:
                config["max_output_tokens"] = request.max_tokens

            yield events.start(
                auth_mode="sdk",
                request_id=request.metadata.request_id if request.metadata else None,
            )

            aio_models = getattr(client, "aio", client).models
            stream_resp = await aio_models.generate_content_stream(
                model=request.model,
                contents=contents,
                config=config if config else None,
            )

            async with aclosing_if_supported(stream_resp) as managed_stream:
                async for chunk in managed_stream:
                    if cancellation.is_aborted:
                        yield events.error(cancellation.to_error(provider, request.model))
                        return

                    candidates = _get_field(chunk, "candidates") or []
                    if candidates:
                        cand = candidates[0]
                        content = _get_field(cand, "content")
                        parts = _get_field(content, "parts") or []
                        for i, part in enumerate(parts):
                            is_thought = _get_field(part, "thought") is True
                            text = _get_field(part, "text")
                            fn_call = _get_field(part, "function_call")
                            if is_thought and isinstance(text, str) and text:
                                record_first_token()
                                yield events.thinking_delta(text, i)
                            elif isinstance(text, str) and text:
                                record_first_token()
                                yield events.text_delta(text, i)
                            elif fn_call is not None:
                                record_first_token()
                                raw_args = _get_field(fn_call, "args") or {}
                                args_json = (
                                    raw_args
                                    if isinstance(raw_args, str)
                                    else json.dumps(raw_args)
                                )
                                yield events.tool_call(
                                    ToolCall(
                                        id=str(_get_field(fn_call, "id") or f"gemini_tool_{i}"),
                                        name=str(_get_field(fn_call, "name") or "unknown"),
                                        arguments_json=args_json,
                                        arguments=safe_parse_json(raw_args)
                                        if isinstance(raw_args, str)
                                        else raw_args,
                                    ),
                                    i,
                                )
                        raw_finish = _get_field(cand, "finish_reason")
                        if raw_finish is not None:
                            finish_reason = _map_gemini_finish_reason(raw_finish)

                    usage_meta = _get_field(chunk, "usage_metadata")
                    if usage_meta is not None:
                        patch = UsagePatch(
                            input_tokens=_get_field(usage_meta, "prompt_token_count"),
                            output_tokens=_get_field(usage_meta, "candidates_token_count"),
                            reasoning_tokens=_get_field(usage_meta, "thoughts_token_count"),
                            cache_read_tokens=_get_field(usage_meta, "cached_content_token_count"),
                        )
                        usage = merge_usage(usage, patch)
                        yield events.usage(patch)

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
