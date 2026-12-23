from __future__ import annotations

import json
import math
from collections.abc import Sequence
from typing import Any

from ..contract import (
    ImageUrlContentPart,
    InferenceMessage,
    InferenceRequest,
    MessageContentPart,
    TextContentPart,
    ToolResultContentPart,
)
from ..errors import GatewayClientError

_RETIRED_PROVIDERS = frozenset({"kimi", "moonshot", "moonshotai"})


def is_retired_provider(provider: str) -> bool:
    normalized = provider.strip().lower()
    return normalized in _RETIRED_PROVIDERS or normalized.startswith("kimi")


def validate_inference_request(request: InferenceRequest) -> None:
    raw_provider = str(request.provider or "").strip()
    if not raw_provider:
        raise GatewayClientError("invalid_request", "InferenceRequest.provider is required")
    if is_retired_provider(raw_provider):
        raise GatewayClientError(
            "invalid_request",
            f'Provider "{raw_provider}" is retired and unsupported by agent-gateway',
            provider=raw_provider,
            model=request.model,
        )
    if not request.model or not request.model.strip():
        raise GatewayClientError(
            "invalid_request",
            "InferenceRequest.model is required",
            provider=raw_provider,
        )
    has_prompt = isinstance(request.prompt, str) and len(request.prompt) > 0
    has_messages = request.messages is not None and len(request.messages) > 0
    if not has_prompt and not has_messages:
        raise GatewayClientError(
            "invalid_request",
            "InferenceRequest requires either a non-empty prompt or messages sequence",
            provider=raw_provider,
            model=request.model,
        )
    if request.timeout_ms is not None and (
        isinstance(request.timeout_ms, bool)
        or not isinstance(request.timeout_ms, (int, float))
        or not math.isfinite(request.timeout_ms)
        or request.timeout_ms <= 0
    ):
        raise GatewayClientError(
            "invalid_request",
            "InferenceRequest.timeout_ms must be a positive finite number",
            provider=raw_provider,
            model=request.model,
        )
    if request.max_tokens is not None and (
        isinstance(request.max_tokens, bool)
        or not isinstance(request.max_tokens, int)
        or request.max_tokens <= 0
    ):
        raise GatewayClientError(
            "invalid_request",
            "InferenceRequest.max_tokens must be a positive integer",
            provider=raw_provider,
            model=request.model,
        )


def content_to_plain_text(content: str | Sequence[MessageContentPart]) -> str:
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for part in content:
        if isinstance(part, TextContentPart):
            parts.append(part.text)
        elif isinstance(part, ToolResultContentPart):
            parts.append(part.content)
        elif isinstance(part, ImageUrlContentPart):
            parts.append(f"[image: {part.url}]")
    return "\n".join(parts)


def normalize_messages(request: InferenceRequest) -> tuple[str | None, list[InferenceMessage]]:
    system_parts: list[str] = []
    if request.system and request.system.strip():
        system_parts.append(request.system)

    messages: list[InferenceMessage] = []
    if request.messages:
        for message in request.messages:
            if message.role == "system":
                text = content_to_plain_text(message.content)
                if text:
                    system_parts.append(text)
            else:
                messages.append(message)

    if isinstance(request.prompt, str) and len(request.prompt) > 0:
        messages.append(InferenceMessage(role="user", content=request.prompt))

    system_text = "\n\n".join(system_parts) if system_parts else None
    return system_text, messages


def build_single_prompt(request: InferenceRequest) -> str:
    system, messages = normalize_messages(request)
    if len(messages) == 1 and messages[0].role == "user" and not system:
        return content_to_plain_text(messages[0].content)
    sections: list[str] = []
    if system:
        sections.append(f"System:\n{system}")
    for msg in messages:
        label = msg.role[:1].upper() + msg.role[1:]
        sections.append(f"{label}:\n{content_to_plain_text(msg.content)}")
    return "\n\n".join(sections)


def safe_parse_json(json_text: str) -> Any:
    try:
        return json.loads(json_text)
    except Exception:
        return None
