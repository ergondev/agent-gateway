from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable

from ..errors import GatewayClientError


class ManagedCancellation:
    """Tracks cooperative asyncio.Event cancellation and request timeouts."""

    def __init__(
        self,
        cancel_event: asyncio.Event | None = None,
        timeout_ms: int | float | None = None,
    ) -> None:
        self._external_event = cancel_event
        self._timeout_ms = timeout_ms
        self._aborted_event = asyncio.Event()
        self._timed_out = False
        self._cancelled = False
        self._callbacks: list[Callable[[], None]] = []
        self._timer_handle: asyncio.TimerHandle | None = None
        self._watch_task: asyncio.Task[None] | None = None

        if cancel_event is not None and cancel_event.is_set():
            self._trigger_cancel()

        loop = asyncio.get_running_loop()
        if not self._aborted_event.is_set():
            if cancel_event is not None:
                self._watch_task = loop.create_task(self._watch_external(cancel_event))
            if timeout_ms is not None and timeout_ms > 0:
                self._timer_handle = loop.call_later(timeout_ms / 1000.0, self._trigger_timeout)

    async def _watch_external(self, event: asyncio.Event) -> None:
        try:
            await event.wait()
            self._trigger_cancel()
        except asyncio.CancelledError:
            return

    def _trigger_cancel(self) -> None:
        if self._aborted_event.is_set():
            return
        self._cancelled = True
        self._aborted_event.set()
        self._fire_callbacks()

    def _trigger_timeout(self) -> None:
        if self._aborted_event.is_set():
            return
        self._timed_out = True
        self._aborted_event.set()
        self._fire_callbacks()

    def _fire_callbacks(self) -> None:
        callbacks = list(self._callbacks)
        self._callbacks.clear()
        for cb in callbacks:
            with contextlib.suppress(Exception):
                cb()

    @property
    def is_aborted(self) -> bool:
        if self._external_event is not None and self._external_event.is_set():
            self._trigger_cancel()
        return self._aborted_event.is_set()

    @property
    def timed_out(self) -> bool:
        return self._timed_out

    @property
    def event(self) -> asyncio.Event:
        return self._aborted_event

    def add_callback(self, callback: Callable[[], None]) -> None:
        if self.is_aborted:
            with contextlib.suppress(Exception):
                callback()
            return
        self._callbacks.append(callback)

    def to_error(self, provider: str | None = None, model: str | None = None) -> GatewayClientError:
        if self._timed_out:
            return GatewayClientError(
                "timeout",
                f"Request timed out after {self._timeout_ms}ms",
                provider=provider,
                model=model,
            )
        return GatewayClientError(
            "cancelled",
            "Request cancelled",
            provider=provider,
            model=model,
        )

    def cleanup(self) -> None:
        if self._timer_handle is not None:
            self._timer_handle.cancel()
            self._timer_handle = None
        if self._watch_task is not None and not self._watch_task.done():
            self._watch_task.cancel()
        self._watch_task = None
        self._callbacks.clear()
