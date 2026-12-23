from __future__ import annotations

from collections.abc import AsyncIterable, AsyncIterator, Sequence
from dataclasses import dataclass, replace

from .adapters.agy_cli import AgyCliAdapter, AgyCliAdapterOptions
from .adapters.claude_agent_sdk import ClaudeAgentSdkAdapter, ClaudeAgentSdkAdapterOptions
from .adapters.codex_cli import CodexCliAdapter, CodexCliAdapterOptions
from .adapters.google_genai_sdk import GoogleGenAiSdkAdapter, GoogleGenAiSdkAdapterOptions
from .adapters.grok_cli import GrokCliAdapter, GrokCliAdapterOptions
from .adapters.http_api import HttpApiAdapter, HttpApiAdapterOptions
from .adapters.openai_sdk import OpenAiSdkAdapter, OpenAiSdkAdapterOptions
from .contract import (
    ClockFn,
    FinishReason,
    GatewayAdapter,
    InferenceRequest,
    InferenceResponse,
    RequestMetadata,
    TimingMetrics,
    ToolCall,
    UsageMetrics,
)
from .errors import GatewayClientError, normalize_error
from .events import (
    DoneEvent,
    ErrorEvent,
    StartEvent,
    StreamEvent,
    TextDeltaEvent,
    ThinkingDeltaEvent,
    ToolCallDeltaEvent,
    ToolCallEvent,
    UsageEvent,
    default_clock_ms,
)
from .internal.abort import aclosing_if_supported
from .internal.messages import safe_parse_json, validate_inference_request
from .internal.oauth_guard import assert_direct_http_allowed
from .internal.usage import empty_usage, merge_usage


def _merge_metadata(
    defaults: RequestMetadata | None,
    override: RequestMetadata | None,
) -> RequestMetadata | None:
    if defaults is None and override is None:
        return None
    if defaults is None:
        return override
    if override is None:
        return defaults
    merged_tags: dict[str, str] | None = None
    if defaults.tags or override.tags:
        merged_tags = {}
        if defaults.tags:
            merged_tags.update(defaults.tags)
        if override.tags:
            merged_tags.update(override.tags)
    return RequestMetadata(
        project=override.project if override.project is not None else defaults.project,
        issue=override.issue if override.issue is not None else defaults.issue,
        agent=override.agent if override.agent is not None else defaults.agent,
        session_id=override.session_id if override.session_id is not None else defaults.session_id,
        request_id=override.request_id if override.request_id is not None else defaults.request_id,
        tags=merged_tags,
    )


async def collect_inference_response(
    request: InferenceRequest,
    stream: AsyncIterable[StreamEvent],
    clock: ClockFn | None = None,
) -> InferenceResponse:
    clock_fn = clock if clock is not None else default_clock_ms
    started_at_ms: int | None = None
    ttft_ms: int | None = None
    duration_ms: int | None = None
    text_parts: list[str] = []
    thinking_parts: list[str] = []
    finish_reason: FinishReason = "stop"
    usage: UsageMetrics = empty_usage()
    tool_calls: list[ToolCall] = []
    emitted_tool_indices: set[int] = set()
    pending_tool_deltas: dict[int, tuple[str, str, list[str], int]] = {}
    max_tool_args_bytes = 1_048_576

    async with aclosing_if_supported(stream) as managed_stream:
        async for event in managed_stream:
            if isinstance(event, StartEvent):
                started_at_ms = event.timestamp_ms
            elif isinstance(event, ThinkingDeltaEvent):
                if ttft_ms is None:
                    ttft_ms = event.elapsed_ms
                thinking_parts.append(event.delta)
            elif isinstance(event, TextDeltaEvent):
                if ttft_ms is None:
                    ttft_ms = event.elapsed_ms
                text_parts.append(event.delta)
            elif isinstance(event, ToolCallDeltaEvent):
                if ttft_ms is None:
                    ttft_ms = event.elapsed_ms
                cur_id, cur_name, cur_parts, cur_bytes = pending_tool_deltas.get(
                    event.index,
                    (
                        event.id or f"tool_{event.index}",
                        event.name or "unknown",
                        [],
                        0,
                    ),
                )
                if event.id:
                    cur_id = event.id
                if event.name:
                    cur_name = event.name
                delta_bytes = len(event.arguments_delta.encode("utf-8"))
                cur_bytes += delta_bytes
                if cur_bytes > max_tool_args_bytes:
                    raise GatewayClientError(
                        "upstream_error",
                        f"Tool call arguments exceeded maximum allowed size ({max_tool_args_bytes} bytes)",
                        provider=str(request.provider),
                        model=request.model,
                    )
                cur_parts.append(event.arguments_delta)
                pending_tool_deltas[event.index] = (cur_id, cur_name, cur_parts, cur_bytes)
            elif isinstance(event, ToolCallEvent):
                if ttft_ms is None:
                    ttft_ms = event.elapsed_ms
                if event.index is not None:
                    emitted_tool_indices.add(event.index)
                tool_calls.append(event.tool_call)
            elif isinstance(event, UsageEvent):
                usage = merge_usage(usage, event.usage)
            elif isinstance(event, DoneEvent):
                finish_reason = event.finish_reason
                if event.usage is not None:
                    usage = merge_usage(usage, event.usage)
                if event.timing is not None:
                    started_at_ms = event.timing.started_at_ms
                    ttft_ms = event.timing.ttft_ms if event.timing.ttft_ms is not None else ttft_ms
                    duration_ms = event.timing.duration_ms
                else:
                    duration_ms = event.elapsed_ms
            elif isinstance(event, ErrorEvent):
                raise event.error

    for idx, (tc_id, tc_name, tc_parts, _) in pending_tool_deltas.items():
        if idx not in emitted_tool_indices:
            args_json = "".join(tc_parts) or "{}"
            tool_calls.append(
                ToolCall(
                    id=tc_id,
                    name=tc_name,
                    arguments_json=args_json,
                    arguments=safe_parse_json(args_json),
                )
            )

    resolved_started = started_at_ms if started_at_ms is not None else clock_fn()
    timing = TimingMetrics(
        started_at_ms=resolved_started,
        ttft_ms=ttft_ms,
        duration_ms=duration_ms if duration_ms is not None else max(0, clock_fn() - resolved_started),
    )

    return InferenceResponse(
        text="".join(text_parts),
        thinking="".join(thinking_parts),
        tool_calls=tuple(tool_calls),
        finish_reason=finish_reason,
        usage=usage,
        timing=timing,
        provider=str(request.provider),
        model=request.model,
    )


@dataclass(frozen=True, slots=True)
class AgentGatewayClientConfig:
    adapters: Sequence[GatewayAdapter] = ()
    claude: ClaudeAgentSdkAdapterOptions | None = None
    openai: OpenAiSdkAdapterOptions | None = None
    gemini_sdk: GoogleGenAiSdkAdapterOptions | None = None
    agy: AgyCliAdapterOptions | None = None
    grok: GrokCliAdapterOptions | None = None
    codex_cli: CodexCliAdapterOptions | None = None
    http: HttpApiAdapterOptions | None = None
    default_metadata: RequestMetadata | None = None
    clock: ClockFn | None = None


class AgentGatewayClient:
    def __init__(self, config: AgentGatewayClientConfig | None = None) -> None:
        cfg = config or AgentGatewayClientConfig()
        self._config = cfg
        self._clock: ClockFn = cfg.clock if cfg.clock is not None else default_clock_ms

        claude_opts = (
            replace(cfg.claude, clock=cfg.claude.clock or self._clock)
            if cfg.claude is not None
            else ClaudeAgentSdkAdapterOptions(clock=self._clock)
        )
        agy_opts = (
            replace(cfg.agy, clock=cfg.agy.clock or self._clock)
            if cfg.agy is not None
            else AgyCliAdapterOptions(clock=self._clock)
        )
        grok_opts = (
            replace(cfg.grok, clock=cfg.grok.clock or self._clock)
            if cfg.grok is not None
            else GrokCliAdapterOptions(clock=self._clock)
        )
        codex_cli_opts = (
            replace(cfg.codex_cli, clock=cfg.codex_cli.clock or self._clock)
            if cfg.codex_cli is not None
            else CodexCliAdapterOptions(clock=self._clock)
        )
        http_opts = (
            replace(cfg.http, clock=cfg.http.clock or self._clock)
            if cfg.http is not None
            else HttpApiAdapterOptions(clock=self._clock)
        )

        built_in: list[GatewayAdapter] = [
            ClaudeAgentSdkAdapter(claude_opts),
            AgyCliAdapter(agy_opts),
            GrokCliAdapter(grok_opts),
            CodexCliAdapter(codex_cli_opts),
        ]
        if cfg.openai is not None:
            built_in.append(
                OpenAiSdkAdapter(replace(cfg.openai, clock=cfg.openai.clock or self._clock))
            )
        if cfg.gemini_sdk is not None:
            built_in.append(
                GoogleGenAiSdkAdapter(
                    replace(cfg.gemini_sdk, clock=cfg.gemini_sdk.clock or self._clock)
                )
            )
        built_in.append(HttpApiAdapter(http_opts))

        self.adapters: tuple[GatewayAdapter, ...] = (*cfg.adapters, *built_in)

    def resolve_adapter(self, request: InferenceRequest) -> GatewayAdapter:
        validate_inference_request(request)

        raw_auth_mode = str(request.auth_mode) if request.auth_mode is not None else None
        if raw_auth_mode is not None and raw_auth_mode.strip().lower() == "oauth":
            assert_direct_http_allowed(
                provider=str(request.provider),
                model=request.model,
                auth_mode=raw_auth_mode,
                unsafe_allow_oauth_direct_http=(
                    self._config.http.unsafe_allow_oauth_direct_http
                    if self._config.http is not None
                    else False
                ),
            )

        provider = str(request.provider)
        for adapter in self.adapters:
            if provider not in adapter.supported_providers:
                continue
            if request.auth_mode is not None and request.auth_mode not in adapter.supported_auth_modes:
                continue
            return adapter

        suffix = f' with auth_mode "{request.auth_mode}"' if request.auth_mode else ""
        raise GatewayClientError(
            "provider_unavailable",
            f'No adapter registered for provider "{provider}"{suffix}',
            provider=provider,
            model=request.model,
        )

    def _enrich_request(self, request: InferenceRequest) -> InferenceRequest:
        merged = _merge_metadata(self._config.default_metadata, request.metadata)
        if merged is not None:
            return replace(request, metadata=merged)
        return request

    async def stream(self, request: InferenceRequest) -> AsyncIterator[StreamEvent]:
        enriched = self._enrich_request(request)
        adapter = self.resolve_adapter(enriched)
        try:
            async with aclosing_if_supported(adapter.stream(enriched)) as adapter_stream:
                async for event in adapter_stream:
                    yield event
        except Exception as exc:
            raise normalize_error(
                exc,
                provider=str(enriched.provider),
                model=enriched.model,
            ) from None

    async def generate(self, request: InferenceRequest) -> InferenceResponse:
        enriched = self._enrich_request(request)
        return await collect_inference_response(enriched, self.stream(enriched), self._clock)


def create_agent_gateway_client(
    config: AgentGatewayClientConfig | None = None,
    **kwargs: object,
) -> AgentGatewayClient:
    if config is not None:
        return AgentGatewayClient(config)
    if kwargs:
        return AgentGatewayClient(AgentGatewayClientConfig(**kwargs))  # type: ignore[arg-type]
    return AgentGatewayClient()
