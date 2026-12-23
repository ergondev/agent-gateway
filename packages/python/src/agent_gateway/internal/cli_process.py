from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..contract import FinishReason, TimingMetrics, ToolCall, UsageMetrics, UsagePatch
from ..errors import GatewayClientError, normalize_error, redact_secrets
from ..events import EventFactory, StreamEvent
from .abort import ManagedCancellation
from .messages import safe_parse_json
from .usage import empty_usage, merge_usage, usd_to_micros

DEFAULT_MAX_LINE_BYTES = 1_048_576
DEFAULT_MAX_STDERR_BYTES = 65_536

SAFE_BASE_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "LANG",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TZ",
        "NO_COLOR",
        "COLORTERM",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
        "SYSTEMROOT",
        "COMSPEC",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
    }
)

SpawnProcessFn = Callable[..., Awaitable[asyncio.subprocess.Process]]


def build_child_env(
    overrides: Mapping[str, str | None] | None = None,
    *,
    inherit_process_env: bool = False,
) -> dict[str, str]:
    result: dict[str, str] = {}
    if inherit_process_env:
        result.update(os.environ)
    else:
        for key, value in os.environ.items():
            if key in SAFE_BASE_ENV_KEYS or key.startswith("LC_") or key.startswith("XDG_"):
                result[key] = value
    if overrides:
        for key, ov_value in overrides.items():
            if ov_value is None:
                result.pop(key, None)
            else:
                result[key] = ov_value
    return result


def validate_cli_model_name(model: str, *, provider: str) -> str:
    trimmed = model.strip()
    if not trimmed or trimmed.startswith("-") or any(c in trimmed for c in ("\r", "\n", "\x00")):
        raise GatewayClientError(
            "invalid_request",
            "InferenceRequest.model must not start with '-' or contain control characters",
            provider=provider,
            model=model,
        )
    return trimmed


def _parse_json_line(line: str) -> dict[str, Any] | None:
    trimmed = line.strip()
    if not trimmed.startswith("{") or not trimmed.endswith("}"):
        return None
    try:
        parsed = json.loads(trimmed)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        return None
    return None


def _extract_cli_usage(raw: object) -> UsagePatch | None:
    if not isinstance(raw, dict):
        return None
    input_tokens = raw.get("inputTokens", raw.get("input_tokens", raw.get("prompt_tokens")))
    output_tokens = raw.get("outputTokens", raw.get("output_tokens", raw.get("completion_tokens")))
    reasoning_tokens = raw.get(
        "reasoningTokens", raw.get("reasoning_tokens", raw.get("thoughts_tokens"))
    )
    cache_read_tokens = raw.get(
        "cacheReadTokens", raw.get("cache_read_tokens", raw.get("cached_tokens"))
    )
    cache_write_tokens = raw.get("cacheWriteTokens", raw.get("cache_write_tokens"))
    cost_usd_micros = raw.get("costUsdMicros", raw.get("cost_usd_micros"))
    cost_usd = raw.get("costUsd", raw.get("cost_usd", raw.get("total_cost_usd")))

    resolved_cost: int | None = None
    if isinstance(cost_usd_micros, (int, float)) and not isinstance(cost_usd_micros, bool):
        resolved_cost = int(cost_usd_micros)
    elif isinstance(cost_usd, (int, float)) and not isinstance(cost_usd, bool):
        resolved_cost = usd_to_micros(float(cost_usd))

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
        cache_read_tokens=int(cache_read_tokens)
        if isinstance(cache_read_tokens, (int, float)) and not isinstance(cache_read_tokens, bool)
        else None,
        cache_write_tokens=int(cache_write_tokens)
        if isinstance(cache_write_tokens, (int, float)) and not isinstance(cache_write_tokens, bool)
        else None,
        cost_usd_micros=resolved_cost,
    )
    if (
        patch.input_tokens is None
        and patch.output_tokens is None
        and patch.reasoning_tokens is None
        and patch.cache_read_tokens is None
        and patch.cache_write_tokens is None
        and patch.cost_usd_micros is None
    ):
        return None
    return patch


@dataclass(frozen=True, slots=True)
class CliStreamOptions:
    binary: str
    argv: Sequence[str]
    provider: str
    model: str
    events: EventFactory
    cancellation: ManagedCancellation
    stdin_text: str | None = None
    cwd: str | None = None
    env: Mapping[str, str | None] | None = None
    inherit_process_env: bool = False
    kill_grace_ms: int = 3_000
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES
    request_id: str | None = None
    spawn: SpawnProcessFn | None = None


def _send_process_signal(proc: asyncio.subprocess.Process, sig: int, use_pgroup: bool) -> None:
    if proc.returncode is not None:
        return
    if use_pgroup and proc.pid and proc.pid > 0 and hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, sig)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        if sig == signal.SIGKILL:
            proc.kill()
        else:
            proc.terminate()
    except ProcessLookupError:
        pass
    except OSError:
        pass


async def _terminate_process_group(
    proc: asyncio.subprocess.Process,
    *,
    use_pgroup: bool,
    kill_grace_ms: int,
) -> None:
    if proc.returncode is not None:
        return
    _send_process_signal(proc, signal.SIGTERM, use_pgroup)
    try:
        await asyncio.wait_for(proc.wait(), timeout=max(0.01, kill_grace_ms / 1000.0))
    except TimeoutError:
        _send_process_signal(proc, signal.SIGKILL, use_pgroup)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=2.0)


async def _drain_stderr_bounded(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
) -> str:
    if stream is None:
        return ""
    chunks: list[bytes] = []
    captured = 0
    truncated = False
    try:
        while True:
            data = await stream.read(4096)
            if not data:
                break
            if truncated:
                continue
            remaining = max_bytes - captured
            if len(data) > remaining:
                if remaining > 0:
                    chunks.append(data[:remaining])
                captured = max_bytes
                truncated = True
            else:
                chunks.append(data)
                captured += len(data)
    except Exception:
        pass
    text = b"".join(chunks).decode("utf-8", errors="replace")
    if truncated:
        text += "... [truncated]"
    return text


async def _write_stdin_epipe_safe(
    stdin: asyncio.StreamWriter | None,
    stdin_text: str | None,
) -> None:
    if stdin is None:
        return
    try:
        if stdin_text is not None:
            stdin.write(stdin_text.encode("utf-8"))
            await stdin.drain()
    except (BrokenPipeError, ConnectionResetError, OSError):
        # Child exited before reading stdin; handle cleanly without unhandled EPIPE.
        pass
    finally:
        with contextlib.suppress(Exception):
            stdin.close()


async def _read_bounded_line_or_abort(
    stdout: asyncio.StreamReader,
    *,
    max_line_bytes: int,
    cancellation: ManagedCancellation,
    pending_buf: bytearray,
) -> tuple[str, bytes | None]:
    """Reads one newline-delimited line up to max_line_bytes, racing against cancellation.

    Returns (status, line_bytes) where status is one of:
    - "line": complete line (without trailing \\n / \\r\\n)
    - "eof": end of stream (line_bytes has trailing data if any, else None)
    - "aborted": cancellation triggered
    - "line_too_long": line exceeded max_line_bytes
    """
    while True:
        nl_idx = pending_buf.find(b"\n")
        if nl_idx != -1:
            if nl_idx > max_line_bytes:
                return ("line_too_long", None)
            raw_line = bytes(pending_buf[:nl_idx])
            del pending_buf[: nl_idx + 1]
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            return ("line", raw_line)

        if len(pending_buf) > max_line_bytes:
            return ("line_too_long", None)

        if cancellation.is_aborted:
            return ("aborted", None)

        read_task: asyncio.Task[bytes] = asyncio.create_task(stdout.read(65536))
        abort_task: asyncio.Task[bool] = asyncio.create_task(cancellation.event.wait())
        try:
            done, pending = await asyncio.wait(
                {read_task, abort_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for p in pending:
                p.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

            if abort_task in done and cancellation.is_aborted:
                return ("aborted", None)

            chunk = read_task.result()
            if not chunk:
                if pending_buf:
                    if len(pending_buf) > max_line_bytes:
                        return ("line_too_long", None)
                    trailing = bytes(pending_buf)
                    pending_buf.clear()
                    if trailing.endswith(b"\r"):
                        trailing = trailing[:-1]
                    return ("eof", trailing)
                return ("eof", None)
            pending_buf.extend(chunk)
        except asyncio.CancelledError:
            read_task.cancel()
            abort_task.cancel()
            await asyncio.gather(read_task, abort_task, return_exceptions=True)
            raise


async def stream_cli_process(opts: CliStreamOptions) -> AsyncIterator[StreamEvent]:
    if opts.cancellation.is_aborted:
        yield opts.events.error(opts.cancellation.to_error(opts.provider, opts.model))
        return

    use_pgroup = sys.platform != "win32"
    spawn_impl: SpawnProcessFn = opts.spawn or asyncio.create_subprocess_exec
    child_env = build_child_env(opts.env, inherit_process_env=opts.inherit_process_env)

    spawn_kwargs: dict[str, Any] = {
        "stdin": asyncio.subprocess.PIPE,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
        "cwd": opts.cwd,
        "env": child_env,
    }
    if use_pgroup:
        spawn_kwargs["start_new_session"] = True

    try:
        proc = await spawn_impl(opts.binary, *opts.argv, **spawn_kwargs)
    except Exception as exc:
        yield opts.events.error(
            GatewayClientError(
                "provider_unavailable",
                redact_secrets(f'Failed to spawn "{opts.binary}": {exc}'),
                provider=opts.provider,
                model=opts.model,
                cause=exc,
            )
        )
        return

    ttft_ms: int | None = None

    def record_first_token() -> None:
        nonlocal ttft_ms
        if ttft_ms is None:
            ttft_ms = opts.events.elapsed()

    usage: UsageMetrics = empty_usage()
    finish_reason: FinishReason = "stop"
    emitted_error = False

    opts.cancellation.add_callback(
        lambda: _send_process_signal(proc, signal.SIGTERM, use_pgroup)
    )

    stderr_task: asyncio.Task[str] = asyncio.create_task(
        _drain_stderr_bounded(proc.stderr, opts.max_stderr_bytes)
    )
    stdin_task: asyncio.Task[None] = asyncio.create_task(
        _write_stdin_epipe_safe(proc.stdin, opts.stdin_text)
    )

    def handle_line(line: str) -> tuple[list[StreamEvent], bool]:
        nonlocal usage, finish_reason, emitted_error
        out: list[StreamEvent] = []
        if not line:
            return out, False
        parsed = _parse_json_line(line)
        if parsed is None:
            record_first_token()
            out.append(opts.events.text_delta(f"{line}\n"))
            return out, False

        msg_type = parsed.get("type") if isinstance(parsed.get("type"), str) else None

        if msg_type in ("thinking_delta", "thinking", "reasoning_delta", "reasoning"):
            text = (
                parsed.get("delta")
                if isinstance(parsed.get("delta"), str)
                else parsed.get("thinking")
                if isinstance(parsed.get("thinking"), str)
                else parsed.get("text")
                if isinstance(parsed.get("text"), str)
                else ""
            )
            if text:
                record_first_token()
                out.append(opts.events.thinking_delta(text))
            return out, False

        if msg_type in ("text_delta", "text", "content_delta", "assistant_delta", "message"):
            text = (
                parsed.get("delta")
                if isinstance(parsed.get("delta"), str)
                else parsed.get("text")
                if isinstance(parsed.get("text"), str)
                else parsed.get("content")
                if isinstance(parsed.get("content"), str)
                else ""
            )
            if text:
                record_first_token()
                out.append(opts.events.text_delta(text))
            return out, False

        if msg_type == "tool_call":
            record_first_token()
            raw_args = parsed.get("arguments", parsed.get("input", {}))
            arguments_json = raw_args if isinstance(raw_args, str) else json.dumps(raw_args)
            tool_call = ToolCall(
                id=str(parsed.get("id"))
                if isinstance(parsed.get("id"), str)
                else f"tool_{opts.events.elapsed()}",
                name=str(parsed.get("name"))
                if isinstance(parsed.get("name"), str)
                else "unknown",
                arguments_json=arguments_json,
                arguments=safe_parse_json(raw_args) if isinstance(raw_args, str) else raw_args,
            )
            out.append(opts.events.tool_call(tool_call))
            return out, False

        if msg_type == "usage":
            patch = _extract_cli_usage(parsed.get("usage", parsed))
            if patch is not None:
                usage = merge_usage(usage, patch)
                out.append(opts.events.usage(patch))
            return out, False

        if msg_type in ("done", "result"):
            patch = _extract_cli_usage(parsed.get("usage"))
            if patch is not None:
                usage = merge_usage(usage, patch)
                out.append(opts.events.usage(patch))
            if isinstance(parsed.get("text"), str) and parsed["text"]:
                record_first_token()
                out.append(opts.events.text_delta(parsed["text"]))
            raw_finish = parsed.get("finishReason", parsed.get("finish_reason"))
            if raw_finish in (
                "stop",
                "length",
                "tool_calls",
                "content_filter",
                "cancelled",
                "error",
                "unknown",
            ):
                finish_reason = raw_finish
            return out, False

        if msg_type == "error":
            msg = (
                parsed.get("message")
                if isinstance(parsed.get("message"), str)
                else parsed.get("error")
                if isinstance(parsed.get("error"), str)
                else f"{opts.binary} CLI emitted an error event"
            )
            emitted_error = True
            out.append(
                opts.events.error(
                    normalize_error(
                        RuntimeError(msg),
                        provider=opts.provider,
                        model=opts.model,
                    )
                )
            )
            return out, True

        if isinstance(parsed.get("text"), str) and parsed["text"]:
            record_first_token()
            out.append(opts.events.text_delta(parsed["text"]))
        elif isinstance(parsed.get("content"), str) and parsed["content"]:
            record_first_token()
            out.append(opts.events.text_delta(parsed["content"]))
        return out, False

    try:
        yield opts.events.start(auth_mode="cli", request_id=opts.request_id)

        if opts.cancellation.is_aborted:
            await _terminate_process_group(
                proc, use_pgroup=use_pgroup, kill_grace_ms=opts.kill_grace_ms
            )
            yield opts.events.error(opts.cancellation.to_error(opts.provider, opts.model))
            return

        pending_buf = bytearray()
        if proc.stdout is not None:
            while True:
                status, raw_line = await _read_bounded_line_or_abort(
                    proc.stdout,
                    max_line_bytes=opts.max_line_bytes,
                    cancellation=opts.cancellation,
                    pending_buf=pending_buf,
                )
                if status == "aborted":
                    await _terminate_process_group(
                        proc, use_pgroup=use_pgroup, kill_grace_ms=opts.kill_grace_ms
                    )
                    yield opts.events.error(opts.cancellation.to_error(opts.provider, opts.model))
                    return
                if status == "line_too_long":
                    await _terminate_process_group(
                        proc, use_pgroup=use_pgroup, kill_grace_ms=opts.kill_grace_ms
                    )
                    yield opts.events.error(
                        GatewayClientError(
                            "upstream_error",
                            f'"{opts.binary}" stdout line exceeded maximum allowed size ({opts.max_line_bytes} bytes)',
                            provider=opts.provider,
                            model=opts.model,
                        )
                    )
                    return
                if raw_line is not None:
                    decoded = raw_line.decode("utf-8", errors="replace")
                    evts, should_stop = handle_line(decoded)
                    for ev in evts:
                        yield ev
                    if should_stop:
                        await _terminate_process_group(
                            proc, use_pgroup=use_pgroup, kill_grace_ms=opts.kill_grace_ms
                        )
                        return
                if status == "eof":
                    break

        await stdin_task
        returncode = await proc.wait()
        stderr_text = await stderr_task

        if opts.cancellation.is_aborted:
            yield opts.events.error(opts.cancellation.to_error(opts.provider, opts.model))
            return

        if emitted_error:
            return

        if returncode != 0:
            safe_stderr = redact_secrets(stderr_text.strip())
            yield opts.events.error(
                normalize_error(
                    RuntimeError(
                        safe_stderr or f'"{opts.binary}" exited with code {returncode}'
                    ),
                    provider=opts.provider,
                    model=opts.model,
                )
            )
            return

        yield opts.events.done(
            finish_reason=finish_reason,
            usage=usage,
            timing=TimingMetrics(
                started_at_ms=opts.events.started_at_ms,
                ttft_ms=ttft_ms,
                duration_ms=opts.events.elapsed(),
            ),
        )
    except asyncio.CancelledError:
        await _terminate_process_group(
            proc, use_pgroup=use_pgroup, kill_grace_ms=opts.kill_grace_ms
        )
        raise
    except Exception as exc:
        if opts.cancellation.is_aborted:
            yield opts.events.error(opts.cancellation.to_error(opts.provider, opts.model))
            return
        yield opts.events.error(
            normalize_error(exc, provider=opts.provider, model=opts.model)
        )
    finally:
        if not stdin_task.done():
            stdin_task.cancel()
        if not stderr_task.done():
            stderr_task.cancel()
        if proc.returncode is None:
            await _terminate_process_group(
                proc, use_pgroup=use_pgroup, kill_grace_ms=opts.kill_grace_ms
            )
        await asyncio.gather(stdin_task, stderr_task, return_exceptions=True)
