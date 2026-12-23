from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Literal, TypeAlias

from .contract import (
    AuthMode,
    ClockFn,
    FinishReason,
    TimingMetrics,
    ToolCall,
    UsageMetrics,
    UsagePatch,
)
from .errors import GatewayClientError


def default_clock_ms() -> int:
    return int(time.time() * 1000)


@dataclass(frozen=True, slots=True)
class StartEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    auth_mode: AuthMode | None = None
    request_id: str | None = None
    type: Literal["start"] = "start"


@dataclass(frozen=True, slots=True)
class ThinkingDeltaEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    delta: str
    index: int | None = None
    type: Literal["thinking_delta"] = "thinking_delta"


@dataclass(frozen=True, slots=True)
class TextDeltaEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    delta: str
    index: int | None = None
    type: Literal["text_delta"] = "text_delta"


@dataclass(frozen=True, slots=True)
class ToolCallDeltaEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    index: int
    arguments_delta: str
    id: str | None = None
    name: str | None = None
    type: Literal["tool_call_delta"] = "tool_call_delta"


@dataclass(frozen=True, slots=True)
class ToolCallEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    tool_call: ToolCall
    index: int | None = None
    type: Literal["tool_call"] = "tool_call"


@dataclass(frozen=True, slots=True)
class UsageEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    usage: UsagePatch
    type: Literal["usage"] = "usage"


@dataclass(frozen=True, slots=True)
class DoneEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    finish_reason: FinishReason
    usage: UsageMetrics | None = None
    timing: TimingMetrics | None = None
    type: Literal["done"] = "done"


@dataclass(frozen=True, slots=True)
class ErrorEvent:
    timestamp_ms: int
    elapsed_ms: int
    provider: str
    model: str
    error: GatewayClientError
    type: Literal["error"] = "error"


StreamEvent: TypeAlias = (
    StartEvent
    | ThinkingDeltaEvent
    | TextDeltaEvent
    | ToolCallDeltaEvent
    | ToolCallEvent
    | UsageEvent
    | DoneEvent
    | ErrorEvent
)


class EventFactory:
    def __init__(
        self,
        provider: str,
        model: str,
        clock: ClockFn | None = None,
    ) -> None:
        self._provider = provider
        self._model = model
        self._clock: ClockFn = clock if clock is not None else default_clock_ms
        self.started_at_ms: int = self._clock()

    def now(self) -> int:
        return self._clock()

    def elapsed(self) -> int:
        return max(0, self._clock() - self.started_at_ms)

    def _base_times(self) -> tuple[int, int]:
        ts = self._clock()
        return ts, max(0, ts - self.started_at_ms)

    def start(
        self,
        *,
        auth_mode: AuthMode | None = None,
        request_id: str | None = None,
    ) -> StartEvent:
        ts, el = self._base_times()
        return StartEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            auth_mode=auth_mode,
            request_id=request_id,
        )

    def thinking_delta(self, delta: str, index: int | None = None) -> ThinkingDeltaEvent:
        ts, el = self._base_times()
        return ThinkingDeltaEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            delta=delta,
            index=index,
        )

    def text_delta(self, delta: str, index: int | None = None) -> TextDeltaEvent:
        ts, el = self._base_times()
        return TextDeltaEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            delta=delta,
            index=index,
        )

    def tool_call_delta(
        self,
        *,
        index: int,
        arguments_delta: str,
        id: str | None = None,
        name: str | None = None,
    ) -> ToolCallDeltaEvent:
        ts, el = self._base_times()
        return ToolCallDeltaEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            index=index,
            arguments_delta=arguments_delta,
            id=id,
            name=name,
        )

    def tool_call(self, tool_call: ToolCall, index: int | None = None) -> ToolCallEvent:
        ts, el = self._base_times()
        return ToolCallEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            tool_call=tool_call,
            index=index,
        )

    def usage(self, usage: UsagePatch) -> UsageEvent:
        ts, el = self._base_times()
        return UsageEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            usage=usage,
        )

    def done(
        self,
        *,
        finish_reason: FinishReason,
        usage: UsageMetrics | None = None,
        timing: TimingMetrics | None = None,
    ) -> DoneEvent:
        ts, el = self._base_times()
        return DoneEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            finish_reason=finish_reason,
            usage=usage,
            timing=timing,
        )

    def error(self, error: GatewayClientError) -> ErrorEvent:
        ts, el = self._base_times()
        return ErrorEvent(
            timestamp_ms=ts,
            elapsed_ms=el,
            provider=self._provider,
            model=self._model,
            error=error,
        )


def create_event_factory(
    provider: str,
    model: str,
    clock: ClockFn | None = None,
) -> EventFactory:
    return EventFactory(provider, model, clock)
