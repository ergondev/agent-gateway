from __future__ import annotations

from collections.abc import AsyncGenerator, AsyncIterator
from dataclasses import dataclass

from ..errors import GatewayClientError
from .abort import AbortedOperationError, ManagedCancellation

DEFAULT_MAX_LINE_BYTES = 1_048_576
DEFAULT_MAX_EVENT_BYTES = 4_194_304


@dataclass(frozen=True, slots=True)
class SseMessage:
    data: str
    event: str | None = None
    id: str | None = None


async def parse_sse_stream(
    byte_chunks: AsyncIterator[bytes],
    *,
    cancellation: ManagedCancellation | None = None,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_event_bytes: int = DEFAULT_MAX_EVENT_BYTES,
) -> AsyncGenerator[SseMessage, None]:
    buf = bytearray()
    current_event: str | None = None
    current_id: str | None = None
    data_lines: list[str] = []
    current_event_bytes = 0

    def flush() -> SseMessage | None:
        nonlocal current_event, current_id, data_lines, current_event_bytes
        if not data_lines and current_event is None and current_id is None:
            return None
        msg = SseMessage(
            data="\n".join(data_lines),
            event=current_event,
            id=current_id,
        )
        current_event = None
        current_id = None
        data_lines = []
        current_event_bytes = 0
        return msg

    def charge_event_bytes(raw_line_len: int) -> None:
        nonlocal current_event_bytes
        current_event_bytes += raw_line_len + 1
        if current_event_bytes > max_event_bytes:
            raise GatewayClientError(
                "upstream_error",
                f"SSE event exceeded maximum allowed size ({max_event_bytes} bytes)",
            )

    def process_line_bytes(raw_line: bytes) -> SseMessage | None:
        nonlocal current_event, current_id
        if len(raw_line) > max_line_bytes:
            raise GatewayClientError(
                "upstream_error",
                f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
            )
        trimmed_bytes = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
        if not trimmed_bytes:
            return flush()

        line = trimmed_bytes.decode("utf-8", errors="replace")
        if line.startswith(":"):
            return None

        colon_idx = line.find(":")
        if colon_idx == -1:
            field = line
            field_value = ""
        else:
            field = line[:colon_idx]
            field_value = line[colon_idx + 1 :]
            if field_value.startswith(" "):
                field_value = field_value[1:]

        if field == "event":
            charge_event_bytes(len(trimmed_bytes))
            current_event = field_value
        elif field == "data":
            charge_event_bytes(len(trimmed_bytes))
            data_lines.append(field_value)
        elif field == "id":
            charge_event_bytes(len(trimmed_bytes))
            current_id = field_value
        return None

    ait = byte_chunks.__aiter__()
    while True:
        if cancellation is not None:
            if cancellation.is_aborted:
                return
            try:
                chunk = await cancellation.await_or_abort(ait.__anext__())
            except StopAsyncIteration:
                break
            except AbortedOperationError:
                return
        else:
            try:
                chunk = await ait.__anext__()
            except StopAsyncIteration:
                break

        if not chunk:
            continue

        search_start = len(buf)
        buf.extend(chunk)
        newline_idx = buf.find(b"\n", search_start)
        if newline_idx == -1:
            if len(buf) > max_line_bytes:
                raise GatewayClientError(
                    "upstream_error",
                    f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
                )
            continue

        cursor = 0
        while newline_idx != -1:
            raw_line = bytes(buf[cursor:newline_idx])
            cursor = newline_idx + 1
            msg = process_line_bytes(raw_line)
            if msg is not None:
                yield msg
            newline_idx = buf.find(b"\n", cursor)

        if cursor > 0:
            del buf[:cursor]
        if len(buf) > max_line_bytes:
            raise GatewayClientError(
                "upstream_error",
                f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
            )

    if len(buf) > max_line_bytes:
        raise GatewayClientError(
            "upstream_error",
            f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
        )
    if buf:
        trailing_bytes = bytes(buf[:-1] if buf.endswith(b"\r") else buf)
        trailing = trailing_bytes.decode("utf-8", errors="replace")
        if trailing.startswith("data:"):
            charge_event_bytes(len(trailing_bytes))
            val = trailing[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)

    final_msg = flush()
    if final_msg is not None:
        yield final_msg
