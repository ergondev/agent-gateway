from __future__ import annotations

import asyncio
import ipaddress
import json
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeAlias
from urllib.parse import quote, urlsplit

import httpx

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
from ..errors import (
    GatewayClientError,
    classify_http_status,
    normalize_error,
    redact_secrets,
)
from ..events import StreamEvent, create_event_factory
from ..internal.abort import ManagedCancellation
from ..internal.messages import (
    content_to_plain_text,
    normalize_messages,
    safe_parse_json,
    validate_inference_request,
)
from ..internal.oauth_guard import assert_direct_http_allowed
from ..internal.sse import (
    DEFAULT_MAX_EVENT_BYTES,
    DEFAULT_MAX_LINE_BYTES,
    parse_sse_stream,
)
from ..internal.usage import (
    ModelPricing,
    compute_cost_usd_micros,
    empty_usage,
    merge_usage,
)

HttpProtocolDialect: TypeAlias = Literal["openai", "anthropic", "gemini"]

DEFAULT_MAX_ERROR_BODY_BYTES = 8_192

_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "[fd00:ec2::254]",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)

_DEFAULT_ENDPOINTS: dict[str, tuple[str, HttpProtocolDialect]] = {
    "openai": ("https://api.openai.com/v1", "openai"),
    "anthropic": ("https://api.anthropic.com", "anthropic"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta", "gemini"),
    "xai": ("https://api.x.ai/v1", "openai"),
    "zai": ("https://api.z.ai/api/paas/v4", "openai"),
    "opencode": ("https://opencode.ai/zen/v1", "openai"),
    "subq": ("https://api.subq.ai/v1", "openai"),
    "bedrock-mantle": ("https://bedrock-mantle.us-east-1.amazonaws.com/v1", "openai"),
    "local": ("http://127.0.0.1:11434/v1", "openai"),
}

HTTP_SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "openai",
    "anthropic",
    "gemini",
    "xai",
    "zai",
    "opencode",
    "subq",
    "bedrock-mantle",
    "local",
)


@dataclass(frozen=True, slots=True)
class HttpProviderEndpointConfig:
    base_url: str | None = None
    api_key: str | None = None
    dialect: HttpProtocolDialect | None = None
    headers: Mapping[str, str] | None = None
    credential_type: str | None = None
    anthropic_version: str | None = None


@dataclass(frozen=True, slots=True)
class HttpApiAdapterOptions:
    """Configuration for direct HTTP API adapter (genuine paid API keys & local endpoints only)."""

    providers: Mapping[str, HttpProviderEndpointConfig] | None = None
    default_base_url: str | None = None
    default_api_key: str | None = None
    default_dialect: HttpProtocolDialect | None = None
    default_headers: Mapping[str, str] | None = None
    pricing: Mapping[str, ModelPricing] | None = None
    unsafe_allow_oauth_direct_http: bool = False
    allow_per_request_base_url: bool = False
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    max_event_bytes: int = DEFAULT_MAX_EVENT_BYTES
    max_error_body_bytes: int = DEFAULT_MAX_ERROR_BODY_BYTES
    transport: httpx.AsyncBaseTransport | None = None
    client: httpx.AsyncClient | None = None
    clock: ClockFn | None = None


@dataclass(frozen=True, slots=True)
class _ResolvedEndpoint:
    base_url: str
    dialect: HttpProtocolDialect
    api_key: str | None
    headers: dict[str, str]
    credential_types: tuple[str | None, ...]
    anthropic_version: str


def _is_blocked_metadata_host(hostname: str) -> bool:
    lower = hostname.strip().lower().rstrip(".")
    if lower in _BLOCKED_METADATA_HOSTS:
        return True
    unbracketed = lower[1:-1] if lower.startswith("[") and lower.endswith("]") else lower
    if unbracketed in _BLOCKED_METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(unbracketed)
        if ip.is_link_local:
            return True
        if (
            isinstance(ip, ipaddress.IPv6Address)
            and ip.ipv4_mapped is not None
            and ip.ipv4_mapped.is_link_local
        ):
            return True
    except ValueError:
        pass
    return False


def _origin_tuple(raw_url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(raw_url)
    except Exception:
        return None
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else 0
    return (scheme, host, port)


def _parse_and_validate_base_url(
    raw_url: str,
    *,
    provider: str,
    model: str,
) -> None:
    try:
        parsed = urlsplit(raw_url)
        _ = parsed.port
    except Exception as exc:
        raise GatewayClientError(
            "invalid_request",
            f'Invalid HTTP base_url for provider "{provider}"',
            provider=provider,
            model=model,
        ) from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise GatewayClientError(
            "invalid_request",
            f'Unsupported HTTP base_url scheme "{parsed.scheme}" for provider "{provider}"',
            provider=provider,
            model=model,
        )

    if _is_blocked_metadata_host(parsed.hostname):
        raise GatewayClientError(
            "invalid_request",
            f'Blocked cloud metadata host in base_url for provider "{provider}"',
            provider=provider,
            model=model,
        )


def _map_openai_finish_reason(reason: object) -> FinishReason:
    if reason == "stop":
        return "stop"
    if reason == "length":
        return "length"
    if reason in ("tool_calls", "function_call"):
        return "tool_calls"
    if reason == "content_filter":
        return "content_filter"
    return "unknown"


def _map_anthropic_stop_reason(reason: object) -> FinishReason:
    if reason in ("end_turn", "stop_sequence"):
        return "stop"
    if reason == "max_tokens":
        return "length"
    if reason == "tool_use":
        return "tool_calls"
    if reason == "refusal":
        return "content_filter"
    return "unknown"


def _map_gemini_finish_reason(reason: object) -> FinishReason:
    if reason == "STOP":
        return "stop"
    if reason == "MAX_TOKENS":
        return "length"
    if reason in ("SAFETY", "RECITATION", "PROHIBITED_CONTENT"):
        return "content_filter"
    return "unknown"


async def _read_bounded_response_text(response: httpx.Response, max_bytes: int) -> str:
    chunks: list[bytes] = []
    total = 0
    try:
        async for chunk in response.aiter_bytes():
            if not chunk:
                continue
            remaining = max_bytes - total
            if remaining <= 0:
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total += remaining
                break
            chunks.append(chunk)
            total += len(chunk)
    except Exception:
        pass
    return b"".join(chunks).decode("utf-8", errors="replace")


class HttpApiAdapter:
    """Direct HTTP adapter for genuine paid API keys and self-hosted/local endpoints ONLY.

    Enforces the hard P0 OAuth guard rejecting OAuth credentials or auth_mode="oauth".
    """

    name: str = "http-api"
    supported_providers: tuple[str, ...] = HTTP_SUPPORTED_PROVIDERS
    supported_auth_modes: tuple[AuthMode, ...] = ("api_key", "local")

    def __init__(self, options: HttpApiAdapterOptions | None = None) -> None:
        self._options = options or HttpApiAdapterOptions()

    def _resolve_endpoint(self, request: InferenceRequest) -> _ResolvedEndpoint:
        provider = str(request.provider)
        provider_cfg = self._options.providers.get(provider) if self._options.providers else None
        defaults = _DEFAULT_ENDPOINTS.get(provider)
        adapter_opts = request.adapter_options or {}

        configured_base_url = (
            (provider_cfg.base_url if provider_cfg else None)
            or self._options.default_base_url
            or (defaults[0] if defaults else None)
        )
        raw_req_base = adapter_opts.get("base_url", adapter_opts.get("baseUrl"))
        requested_base_url = raw_req_base if isinstance(raw_req_base, str) else None

        if requested_base_url is not None and not self._options.allow_per_request_base_url:
            raise GatewayClientError(
                "invalid_request",
                "Per-request adapter_options.base_url overrides are disabled. "
                "Configure providers[id].base_url or set allow_per_request_base_url=True.",
                provider=provider,
                model=request.model,
            )

        base_url = requested_base_url if requested_base_url is not None else configured_base_url
        if not base_url:
            raise GatewayClientError(
                "invalid_request",
                f'No HTTP base_url configured for provider "{provider}"',
                provider=provider,
                model=request.model,
            )

        _parse_and_validate_base_url(base_url, provider=provider, model=request.model)

        dialect: HttpProtocolDialect = (
            (provider_cfg.dialect if provider_cfg and provider_cfg.dialect else None)
            or self._options.default_dialect
            or (defaults[1] if defaults else "openai")
        )

        raw_req_key = adapter_opts.get("api_key", adapter_opts.get("apiKey"))
        requested_api_key = raw_req_key if isinstance(raw_req_key, str) else None
        configured_api_key = (
            provider_cfg.api_key
            if provider_cfg and provider_cfg.api_key is not None
            else self._options.default_api_key
        )

        # Never forward a configured API key across origins on per-request base_url override.
        if (
            requested_base_url is not None
            and configured_base_url is not None
            and requested_api_key is None
            and _origin_tuple(configured_base_url) != _origin_tuple(requested_base_url)
        ):
            configured_api_key = None

        api_key = requested_api_key if requested_api_key is not None else configured_api_key

        headers: dict[str, str] = {}
        if self._options.default_headers:
            headers.update(self._options.default_headers)
        if provider_cfg and provider_cfg.headers:
            headers.update(provider_cfg.headers)
        req_headers = adapter_opts.get("headers")
        if isinstance(req_headers, Mapping):
            for k, v in req_headers.items():
                if isinstance(k, str) and isinstance(v, str):
                    headers[k] = v

        raw_req_cred = adapter_opts.get("credential_type", adapter_opts.get("credentialType"))
        request_cred_type = raw_req_cred if isinstance(raw_req_cred, str) else None
        provider_cred_type = provider_cfg.credential_type if provider_cfg else None

        return _ResolvedEndpoint(
            base_url=base_url.rstrip("/"),
            dialect=dialect,
            api_key=api_key,
            headers=headers,
            credential_types=(provider_cred_type, request_cred_type),
            anthropic_version=(
                provider_cfg.anthropic_version
                if provider_cfg and provider_cfg.anthropic_version
                else "2023-06-01"
            ),
        )

    def _build_request(
        self,
        request: InferenceRequest,
        endpoint: _ResolvedEndpoint,
    ) -> tuple[str, dict[str, str], str]:
        system, messages = normalize_messages(request)
        headers: dict[str, str] = {
            "content-type": "application/json",
            "accept": "text/event-stream",
            **endpoint.headers,
        }
        lower_keys = {k.lower() for k in headers}

        if endpoint.dialect == "anthropic":
            if endpoint.api_key and "x-api-key" not in lower_keys:
                headers["x-api-key"] = endpoint.api_key
            if "anthropic-version" not in lower_keys:
                headers["anthropic-version"] = endpoint.anthropic_version
            payload: dict[str, Any] = {
                "model": request.model,
                "stream": True,
                "max_tokens": request.max_tokens if request.max_tokens is not None else 4096,
                "messages": [
                    {
                        "role": "assistant" if m.role == "assistant" else "user",
                        "content": content_to_plain_text(m.content),
                    }
                    for m in messages
                ],
            }
            if system:
                payload["system"] = system
            if request.temperature is not None:
                payload["temperature"] = request.temperature
            if request.tools:
                payload["tools"] = [
                    {
                        "name": t.name,
                        "description": t.description,
                        "input_schema": dict(t.input_schema),
                    }
                    for t in request.tools
                ]
            if request.reasoning_effort is not None and request.reasoning_effort != "none":
                payload["thinking"] = {"type": "enabled", "budget_tokens": 2048}
            url = (
                endpoint.base_url
                if endpoint.base_url.endswith("/v1/messages")
                else f"{endpoint.base_url}/v1/messages"
            )
            return url, headers, json.dumps(payload)

        if endpoint.dialect == "gemini":
            if endpoint.api_key and "x-goog-api-key" not in lower_keys:
                headers["x-goog-api-key"] = endpoint.api_key
            payload = {
                "contents": [
                    {
                        "role": "model" if m.role == "assistant" else "user",
                        "parts": [{"text": content_to_plain_text(m.content)}],
                    }
                    for m in messages
                ]
            }
            if system:
                payload["systemInstruction"] = {"parts": [{"text": system}]}
            gen_cfg: dict[str, Any] = {}
            if request.temperature is not None:
                gen_cfg["temperature"] = request.temperature
            if request.max_tokens is not None:
                gen_cfg["maxOutputTokens"] = request.max_tokens
            if request.response_format is not None:
                if request.response_format.type == "json_object":
                    gen_cfg["responseMimeType"] = "application/json"
                elif request.response_format.type == "json_schema":
                    gen_cfg["responseMimeType"] = "application/json"
                    gen_cfg["responseSchema"] = dict(request.response_format.json_schema.schema)
            if gen_cfg:
                payload["generationConfig"] = gen_cfg
            if request.tools:
                payload["tools"] = [
                    {
                        "functionDeclarations": [
                            {
                                "name": t.name,
                                "description": t.description,
                                "parameters": dict(t.input_schema),
                            }
                            for t in request.tools
                        ]
                    }
                ]
            encoded_model = quote(request.model, safe="")
            url = f"{endpoint.base_url}/models/{encoded_model}:streamGenerateContent?alt=sse"
            return url, headers, json.dumps(payload)

        # OpenAI-compatible dialect
        if endpoint.api_key and "authorization" not in lower_keys:
            headers["authorization"] = f"Bearer {endpoint.api_key}"

        oai_messages: list[dict[str, Any]] = []
        if system:
            oai_messages.append({"role": "system", "content": system})
        for m in messages:
            entry: dict[str, Any] = {
                "role": m.role,
                "content": content_to_plain_text(m.content),
            }
            if m.name:
                entry["name"] = m.name
            if m.tool_call_id:
                entry["tool_call_id"] = m.tool_call_id
            oai_messages.append(entry)

        payload = {
            "model": request.model,
            "stream": True,
            "stream_options": {"include_usage": True},
            "messages": oai_messages,
        }
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        if request.reasoning_effort is not None and request.reasoning_effort != "none":
            payload["reasoning_effort"] = request.reasoning_effort
        if request.tools:
            payload["tools"] = [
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
        if request.response_format is not None:
            if request.response_format.type == "json_object":
                payload["response_format"] = {"type": "json_object"}
            elif request.response_format.type == "json_schema":
                payload["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": request.response_format.json_schema.name,
                        "description": request.response_format.json_schema.description,
                        "schema": dict(request.response_format.json_schema.schema),
                        "strict": (
                            True
                            if request.response_format.json_schema.strict is None
                            else request.response_format.json_schema.strict
                        ),
                    },
                }
        url = (
            endpoint.base_url
            if endpoint.base_url.endswith("/chat/completions")
            else f"{endpoint.base_url}/chat/completions"
        )
        return url, headers, json.dumps(payload)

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

        secrets_to_redact: list[str | None] = []
        owned_client: httpx.AsyncClient | None = None

        try:
            endpoint = self._resolve_endpoint(request)
            secrets_to_redact = [endpoint.api_key, *endpoint.headers.values()]

            # Hard P0 OAuth guard: runs BEFORE any network I/O.
            assert_direct_http_allowed(
                provider=provider,
                model=request.model,
                auth_mode=str(request.auth_mode) if request.auth_mode is not None else None,
                credential_types=endpoint.credential_types,
                api_key=endpoint.api_key,
                base_url=endpoint.base_url,
                headers=endpoint.headers,
                unsafe_allow_oauth_direct_http=self._options.unsafe_allow_oauth_direct_http,
            )

            # Reject CR/LF header injection in API key and headers.
            if endpoint.api_key is not None and ("\r" in endpoint.api_key or "\n" in endpoint.api_key):
                raise GatewayClientError(
                    "invalid_request",
                    f'Invalid API key for provider "{provider}": header values must not contain CR or LF characters',
                    provider=provider,
                    model=request.model,
                )
            for header_name, header_value in endpoint.headers.items():
                if (
                    "\r" in header_name
                    or "\n" in header_name
                    or "\r" in header_value
                    or "\n" in header_value
                ):
                    clean_name = header_name.replace("\r", "").replace("\n", "")
                    raise GatewayClientError(
                        "invalid_request",
                        f'Invalid HTTP header "{clean_name}": must not contain CR or LF characters',
                        provider=provider,
                        model=request.model,
                    )

            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            url, headers, body = self._build_request(request, endpoint)
            effective_auth_mode: AuthMode = (
                "api_key"
                if request.auth_mode == "api_key"
                else "local"
                if request.auth_mode == "local"
                else "sdk"
                if request.auth_mode == "sdk"
                else "cli"
                if request.auth_mode == "cli"
                else ("local" if provider == "local" else "api_key")
            )

            yield events.start(
                auth_mode=effective_auth_mode,
                request_id=request.metadata.request_id if request.metadata else None,
            )

            timeout_sec = (request.timeout_ms / 1000.0) if request.timeout_ms is not None else None
            if self._options.client is not None:
                http_client = self._options.client
            else:
                owned_client = httpx.AsyncClient(
                    transport=self._options.transport,
                    follow_redirects=False,
                    timeout=httpx.Timeout(timeout_sec) if timeout_sec is not None else None,
                )
                http_client = owned_client

            async with http_client.stream(
                "POST",
                url,
                headers=headers,
                content=body.encode("utf-8"),
                follow_redirects=False,
            ) as response:
                status = response.status_code
                if 300 <= status < 400:
                    yield events.error(
                        GatewayClientError(
                            "upstream_error",
                            f"HTTP {status} redirect from {provider} rejected to prevent credential forwarding",
                            provider=provider,
                            model=request.model,
                            status_code=status,
                            retryable=False,
                        )
                    )
                    return

                if status >= 400:
                    raw_body = await _read_bounded_response_text(
                        response, self._options.max_error_body_bytes
                    )
                    error_body = redact_secrets(raw_body[:500], secrets_to_redact)
                    code = classify_http_status(status)
                    yield events.error(
                        GatewayClientError(
                            code,
                            f"HTTP {status} from {provider}: {error_body or response.reason_phrase}",
                            provider=provider,
                            model=request.model,
                            status_code=status,
                        )
                    )
                    return

                usage: UsageMetrics = empty_usage()
                finish_reason: FinishReason = "stop"
                pending_tools: dict[int, dict[str, str]] = {}

                async for sse in parse_sse_stream(
                    response.aiter_bytes(),
                    cancellation=cancellation,
                    max_line_bytes=self._options.max_line_bytes,
                    max_event_bytes=self._options.max_event_bytes,
                ):
                    if cancellation.is_aborted:
                        yield events.error(cancellation.to_error(provider, request.model))
                        return

                    data = sse.data.strip()
                    if not data or data == "[DONE]":
                        continue

                    try:
                        parsed = json.loads(data)
                    except Exception:
                        continue
                    if not isinstance(parsed, dict):
                        continue

                    if endpoint.dialect == "anthropic":
                        ev_type = sse.event or (
                            parsed.get("type") if isinstance(parsed.get("type"), str) else ""
                        )
                        raw_idx = parsed.get("index", 0)
                        index = raw_idx if isinstance(raw_idx, int) else 0

                        if ev_type == "message_start":
                            msg_obj = parsed.get("message")
                            u = msg_obj.get("usage") if isinstance(msg_obj, dict) else None
                            if isinstance(u, dict):
                                patch = UsagePatch(
                                    input_tokens=u.get("input_tokens")
                                    if isinstance(u.get("input_tokens"), int)
                                    else None,
                                    cache_read_tokens=u.get("cache_read_input_tokens")
                                    if isinstance(u.get("cache_read_input_tokens"), int)
                                    else None,
                                    cache_write_tokens=u.get("cache_creation_input_tokens")
                                    if isinstance(u.get("cache_creation_input_tokens"), int)
                                    else None,
                                )
                                usage = merge_usage(usage, patch)
                                yield events.usage(patch)
                        elif ev_type == "content_block_start":
                            block = parsed.get("content_block")
                            if isinstance(block, dict) and block.get("type") == "tool_use":
                                pending_tools[index] = {
                                    "id": str(block.get("id") or f"tool_{index}"),
                                    "name": str(block.get("name") or "unknown"),
                                    "arguments_json": "",
                                }
                        elif ev_type == "content_block_delta":
                            delta = parsed.get("delta")
                            if isinstance(delta, dict):
                                d_type = delta.get("type")
                                if d_type == "thinking_delta" and isinstance(
                                    delta.get("thinking"), str
                                ):
                                    record_first_token()
                                    yield events.thinking_delta(delta["thinking"], index)
                                elif d_type == "text_delta" and isinstance(delta.get("text"), str):
                                    record_first_token()
                                    yield events.text_delta(delta["text"], index)
                                elif d_type == "input_json_delta" and isinstance(
                                    delta.get("partial_json"), str
                                ):
                                    record_first_token()
                                    pending = pending_tools.get(index)
                                    if pending is not None:
                                        pending["arguments_json"] += delta["partial_json"]
                                        yield events.tool_call_delta(
                                            index=index,
                                            id=pending["id"],
                                            name=pending["name"],
                                            arguments_delta=delta["partial_json"],
                                        )
                        elif ev_type == "content_block_stop":
                            pending = pending_tools.pop(index, None)
                            if pending is not None:
                                args_json = pending["arguments_json"] or "{}"
                                yield events.tool_call(
                                    ToolCall(
                                        id=pending["id"],
                                        name=pending["name"],
                                        arguments_json=args_json,
                                        arguments=safe_parse_json(args_json),
                                    ),
                                    index,
                                )
                        elif ev_type == "message_delta":
                            delta = parsed.get("delta")
                            if isinstance(delta, dict) and delta.get("stop_reason") is not None:
                                finish_reason = _map_anthropic_stop_reason(delta["stop_reason"])
                            u = parsed.get("usage")
                            if isinstance(u, dict) and isinstance(u.get("output_tokens"), int):
                                patch = UsagePatch(output_tokens=u["output_tokens"])
                                usage = merge_usage(usage, patch)
                                yield events.usage(patch)
                        elif ev_type == "error":
                            err_obj = parsed.get("error")
                            msg = (
                                err_obj.get("message")
                                if isinstance(err_obj, dict)
                                and isinstance(err_obj.get("message"), str)
                                else "Anthropic streaming error"
                            )
                            yield events.error(
                                normalize_error(
                                    RuntimeError(msg),
                                    provider=provider,
                                    model=request.model,
                                    secrets=secrets_to_redact,
                                )
                            )
                            return
                    elif endpoint.dialect == "gemini":
                        candidates = parsed.get("candidates")
                        if isinstance(candidates, list) and candidates:
                            cand = candidates[0]
                            if isinstance(cand, dict):
                                content = cand.get("content")
                                parts = content.get("parts") if isinstance(content, dict) else None
                                if isinstance(parts, list):
                                    for i, part in enumerate(parts):
                                        if not isinstance(part, dict):
                                            continue
                                        if part.get("thought") is True and isinstance(
                                            part.get("text"), str
                                        ):
                                            record_first_token()
                                            yield events.thinking_delta(part["text"], i)
                                        elif isinstance(part.get("text"), str):
                                            record_first_token()
                                            yield events.text_delta(part["text"], i)
                                        elif isinstance(part.get("functionCall"), dict):
                                            record_first_token()
                                            fc = part["functionCall"]
                                            args = fc.get("args", {})
                                            args_json = (
                                                args if isinstance(args, str) else json.dumps(args)
                                            )
                                            yield events.tool_call(
                                                ToolCall(
                                                    id=str(fc.get("id") or f"gemini_tool_{i}"),
                                                    name=str(fc.get("name") or "unknown"),
                                                    arguments_json=args_json,
                                                    arguments=safe_parse_json(args)
                                                    if isinstance(args, str)
                                                    else args,
                                                ),
                                                i,
                                            )
                                if isinstance(cand.get("finishReason"), str):
                                    finish_reason = _map_gemini_finish_reason(cand["finishReason"])
                        usage_meta = parsed.get("usageMetadata")
                        if isinstance(usage_meta, dict):
                            patch = UsagePatch(
                                input_tokens=usage_meta.get("promptTokenCount")
                                if isinstance(usage_meta.get("promptTokenCount"), int)
                                else None,
                                output_tokens=usage_meta.get("candidatesTokenCount")
                                if isinstance(usage_meta.get("candidatesTokenCount"), int)
                                else None,
                                reasoning_tokens=usage_meta.get("thoughtsTokenCount")
                                if isinstance(usage_meta.get("thoughtsTokenCount"), int)
                                else None,
                                cache_read_tokens=usage_meta.get("cachedContentTokenCount")
                                if isinstance(usage_meta.get("cachedContentTokenCount"), int)
                                else None,
                            )
                            usage = merge_usage(usage, patch)
                            yield events.usage(patch)
                    else:
                        # OpenAI-compatible SSE chunk
                        choices = parsed.get("choices")
                        if isinstance(choices, list) and choices:
                            choice = choices[0]
                            if isinstance(choice, dict):
                                delta = choice.get("delta")
                                if isinstance(delta, dict):
                                    reasoning = delta.get("reasoning_content")
                                    if not isinstance(reasoning, str):
                                        reasoning = delta.get("reasoning")
                                    if isinstance(reasoning, str) and reasoning:
                                        record_first_token()
                                        yield events.thinking_delta(reasoning)
                                    if isinstance(delta.get("content"), str) and delta["content"]:
                                        record_first_token()
                                        yield events.text_delta(delta["content"])
                                    tcs = delta.get("tool_calls")
                                    if isinstance(tcs, list):
                                        for raw_tc in tcs:
                                            if not isinstance(raw_tc, dict):
                                                continue
                                            idx = (
                                                raw_tc["index"]
                                                if isinstance(raw_tc.get("index"), int)
                                                else 0
                                            )
                                            existing = pending_tools.setdefault(
                                                idx,
                                                {
                                                    "id": str(raw_tc.get("id") or f"call_{idx}"),
                                                    "name": "",
                                                    "arguments_json": "",
                                                },
                                            )
                                            if isinstance(raw_tc.get("id"), str):
                                                existing["id"] = raw_tc["id"]
                                            fn = raw_tc.get("function")
                                            if isinstance(fn, dict):
                                                if isinstance(fn.get("name"), str):
                                                    existing["name"] = fn["name"]
                                                arg_delta = (
                                                    fn["arguments"]
                                                    if isinstance(fn.get("arguments"), str)
                                                    else ""
                                                )
                                            else:
                                                arg_delta = ""
                                            existing["arguments_json"] += arg_delta
                                            record_first_token()
                                            yield events.tool_call_delta(
                                                index=idx,
                                                id=existing["id"],
                                                name=existing["name"] or None,
                                                arguments_delta=arg_delta,
                                            )
                                if choice.get("finish_reason") is not None:
                                    finish_reason = _map_openai_finish_reason(
                                        choice["finish_reason"]
                                    )

                        raw_usage = parsed.get("usage")
                        if isinstance(raw_usage, dict):
                            prompt_details = raw_usage.get("prompt_tokens_details")
                            completion_details = raw_usage.get("completion_tokens_details")
                            patch = UsagePatch(
                                input_tokens=raw_usage.get("prompt_tokens")
                                if isinstance(raw_usage.get("prompt_tokens"), int)
                                else None,
                                output_tokens=raw_usage.get("completion_tokens")
                                if isinstance(raw_usage.get("completion_tokens"), int)
                                else None,
                                reasoning_tokens=(
                                    completion_details.get("reasoning_tokens")
                                    if isinstance(completion_details, dict)
                                    and isinstance(completion_details.get("reasoning_tokens"), int)
                                    else None
                                ),
                                cache_read_tokens=(
                                    prompt_details.get("cached_tokens")
                                    if isinstance(prompt_details, dict)
                                    and isinstance(prompt_details.get("cached_tokens"), int)
                                    else None
                                ),
                            )
                            usage = merge_usage(usage, patch)
                            yield events.usage(patch)

                if cancellation.is_aborted:
                    yield events.error(cancellation.to_error(provider, request.model))
                    return

                for idx, pending in pending_tools.items():
                    args_json = pending["arguments_json"] or "{}"
                    yield events.tool_call(
                        ToolCall(
                            id=pending["id"],
                            name=pending["name"] or "unknown",
                            arguments_json=args_json,
                            arguments=safe_parse_json(args_json),
                        ),
                        idx,
                    )

                pricing = self._options.pricing.get(request.model) if self._options.pricing else None
                computed_cost = compute_cost_usd_micros(usage, pricing)
                if computed_cost != usage.cost_usd_micros:
                    usage = merge_usage(usage, UsagePatch(cost_usd_micros=computed_cost))
                    yield events.usage(UsagePatch(cost_usd_micros=computed_cost))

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
        except httpx.TimeoutException as exc:
            yield events.error(
                GatewayClientError(
                    "timeout",
                    redact_secrets(str(exc) or "HTTP request timed out", secrets_to_redact),
                    provider=provider,
                    model=request.model,
                )
            )
        except Exception as exc:
            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return
            yield events.error(
                normalize_error(
                    exc,
                    provider=provider,
                    model=request.model,
                    secrets=secrets_to_redact,
                )
            )
        finally:
            cancellation.cleanup()
            if owned_client is not None:
                await owned_client.aclose()
