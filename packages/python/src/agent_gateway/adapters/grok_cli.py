from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field

from ..contract import AuthMode, ClockFn, InferenceRequest
from ..events import StreamEvent, create_event_factory
from ..internal.abort import ManagedCancellation
from ..internal.cli_process import (
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_STDERR_BYTES,
    CliStreamOptions,
    SpawnProcessFn,
    stream_cli_process,
    validate_cli_max_tokens,
    validate_cli_model_name,
    validate_cli_reasoning_effort,
)
from ..internal.messages import build_single_prompt, validate_inference_request


@dataclass(frozen=True, slots=True)
class GrokCliAdapterOptions:
    binary: str = "grok"
    extra_args: Sequence[str] = ()
    cwd: str | None = None
    env: Mapping[str, str | None] | None = field(default=None, repr=False)
    inherit_process_env: bool = False
    kill_grace_ms: int = 3_000
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES
    spawn: SpawnProcessFn | None = None
    clock: ClockFn | None = None


class GrokCliAdapter:
    """Unmodified official `grok` CLI adapter using argv-only exec (shell=False)."""

    name: str = "grok-cli"
    supported_providers: tuple[str, ...] = ("grok",)
    supported_auth_modes: tuple[AuthMode, ...] = ("cli",)

    def __init__(self, options: GrokCliAdapterOptions | None = None) -> None:
        self._options = options or GrokCliAdapterOptions()

    def build_args(self, request: InferenceRequest) -> list[str]:
        provider = str(request.provider)
        model = validate_cli_model_name(request.model, provider=provider)
        args: list[str] = [
            *self._options.extra_args,
            "--model",
            model,
            "--stream",
            "--output-format",
            "jsonl",
        ]
        if request.reasoning_effort is not None:
            effort = validate_cli_reasoning_effort(
                request.reasoning_effort, provider=provider, model=model
            )
            args.extend(["--reasoning-effort", effort])
        if request.max_tokens is not None:
            max_tokens = validate_cli_max_tokens(
                request.max_tokens, provider=provider, model=model
            )
            args.extend(["--max-tokens", str(max_tokens)])
        return args

    async def stream(self, request: InferenceRequest) -> AsyncIterator[StreamEvent]:
        validate_inference_request(request)
        events = create_event_factory(str(request.provider), request.model, self._options.clock)
        cancellation = ManagedCancellation(request.cancel_event, request.timeout_ms)
        try:
            prompt = build_single_prompt(request)
            argv = self.build_args(request)
            async with contextlib.aclosing(
                stream_cli_process(
                    CliStreamOptions(
                        binary=self._options.binary,
                        argv=argv,
                        stdin_text=prompt,
                        cwd=self._options.cwd,
                        env=self._options.env,
                        inherit_process_env=self._options.inherit_process_env,
                        kill_grace_ms=self._options.kill_grace_ms,
                        max_line_bytes=self._options.max_line_bytes,
                        max_stderr_bytes=self._options.max_stderr_bytes,
                        spawn=self._options.spawn,
                        provider=str(request.provider),
                        model=request.model,
                        request_id=request.metadata.request_id if request.metadata else None,
                        events=events,
                        cancellation=cancellation,
                    )
                )
            ) as cli_stream:
                async for event in cli_stream:
                    yield event
        finally:
            cancellation.cleanup()
