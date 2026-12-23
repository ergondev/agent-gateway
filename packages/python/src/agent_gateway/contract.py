from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol, TypeAlias

if TYPE_CHECKING:
    from .events import StreamEvent

SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "claude",
    "codex",
    "agy",
    "grok",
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

ProviderId: TypeAlias = Literal[
    "claude",
    "codex",
    "agy",
    "grok",
    "openai",
    "anthropic",
    "gemini",
    "xai",
    "zai",
    "opencode",
    "subq",
    "bedrock-mantle",
    "local",
]

AuthMode: TypeAlias = Literal["sdk", "cli", "api_key", "local"]

ReasoningEffort: TypeAlias = Literal[
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
]

MessageRole: TypeAlias = Literal["system", "user", "assistant", "tool"]

FinishReason: TypeAlias = Literal[
    "stop",
    "length",
    "tool_calls",
    "content_filter",
    "cancelled",
    "error",
    "unknown",
]

ClockFn: TypeAlias = Callable[[], int]


@dataclass(frozen=True, slots=True)
class TextContentPart:
    text: str
    type: Literal["text"] = "text"


@dataclass(frozen=True, slots=True)
class ImageUrlContentPart:
    url: str
    mime_type: str | None = None
    type: Literal["image_url"] = "image_url"


@dataclass(frozen=True, slots=True)
class ToolResultContentPart:
    tool_call_id: str
    content: str
    is_error: bool | None = None
    type: Literal["tool_result"] = "tool_result"


MessageContentPart: TypeAlias = TextContentPart | ImageUrlContentPart | ToolResultContentPart


@dataclass(frozen=True, slots=True)
class ToolCall:
    id: str
    name: str
    arguments_json: str
    arguments: Any = None


@dataclass(frozen=True, slots=True)
class InferenceMessage:
    role: MessageRole
    content: str | Sequence[MessageContentPart]
    name: str | None = None
    tool_call_id: str | None = None
    tool_calls: Sequence[ToolCall] | None = None


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    input_schema: Mapping[str, Any]
    description: str | None = None
    strict: bool | None = None


@dataclass(frozen=True, slots=True)
class JsonSchemaSpec:
    name: str
    schema: Mapping[str, Any]
    description: str | None = None
    strict: bool | None = None


@dataclass(frozen=True, slots=True)
class TextResponseFormat:
    type: Literal["text"] = "text"


@dataclass(frozen=True, slots=True)
class JsonObjectResponseFormat:
    type: Literal["json_object"] = "json_object"


@dataclass(frozen=True, slots=True)
class JsonSchemaResponseFormat:
    json_schema: JsonSchemaSpec
    type: Literal["json_schema"] = "json_schema"


ResponseFormat: TypeAlias = (
    TextResponseFormat | JsonObjectResponseFormat | JsonSchemaResponseFormat
)


@dataclass(frozen=True, slots=True)
class RequestMetadata:
    project: str | None = None
    issue: str | None = None
    agent: str | None = None
    session_id: str | None = None
    request_id: str | None = None
    tags: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class InferenceRequest:
    provider: ProviderId | str
    model: str
    messages: Sequence[InferenceMessage] | None = None
    prompt: str | None = None
    system: str | None = None
    tools: Sequence[ToolDefinition] | None = None
    response_format: ResponseFormat | None = None
    temperature: float | None = None
    max_tokens: int | None = None
    reasoning_effort: ReasoningEffort | None = None
    metadata: RequestMetadata | None = None
    cancel_event: asyncio.Event | None = None
    timeout_ms: int | float | None = None
    auth_mode: AuthMode | str | None = None
    adapter_options: Mapping[str, Any] | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class UsageMetrics:
    input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_usd_micros: int = 0


@dataclass(frozen=True, slots=True)
class UsagePatch:
    input_tokens: int | None = None
    output_tokens: int | None = None
    reasoning_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    cost_usd_micros: int | None = None


@dataclass(frozen=True, slots=True)
class TimingMetrics:
    started_at_ms: int
    ttft_ms: int | None
    duration_ms: int


@dataclass(frozen=True, slots=True)
class InferenceResponse:
    text: str
    thinking: str
    tool_calls: tuple[ToolCall, ...]
    finish_reason: FinishReason
    usage: UsageMetrics
    timing: TimingMetrics
    provider: str
    model: str


class GatewayAdapter(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def supported_providers(self) -> Sequence[str]: ...

    @property
    def supported_auth_modes(self) -> Sequence[AuthMode]: ...

    def stream(self, request: InferenceRequest) -> AsyncIterator[StreamEvent]: ...
