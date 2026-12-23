from __future__ import annotations

import codecs
from collections.abc import AsyncIterator
from dataclasses import dataclass

from ..errors import GatewayClientError
from .abort import ManagedCancellation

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
) -> AsyncIterator[SseMessage]:
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    buffer = ""
    search_start = 0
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

    async for chunk in byte_chunks:
        if cancellation is not None and cancellation.is_aborted:
            return
        if not chunk:
            continue

        buffer += decoder.decode(chunk, final=False)
        newline_idx = buffer.find("\n", max(0, search_start))
        if newline_idx == -1:
            search_start = len(buffer)
            if len(buffer.encode("utf-8")) > max_line_bytes:
                raise GatewayClientError(
                    "upstream_error",
                    f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
                )
            continue

        cursor = 0
        while newline_idx != -1:
            line = buffer[cursor:newline_idx]
            if len(line.encode("utf-8")) > max_line_bytes:
                raise GatewayClientError(
                    "upstream_error",
                    f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
                )
            cursor = newline_idx + 1
            if line.endswith("\r"):
                line = line[:-1]

            if line == "":
                msg = flush()
                if msg is not None:
                    yield msg
            elif line.startswith(":"):
                pass
            else:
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
                    current_event = field_value
                elif field == "data":
                    current_event_bytes += len(field_value.encode("utf-8"))
                    if current_event_bytes > max_event_bytes:
                        raise GatewayClientError(
                            "upstream_error",
                            f"SSE event exceeded maximum allowed size ({max_event_bytes} bytes)",
                        )
                    data_lines.append(field_value)
                elif field == "id":
                    current_id = field_value

            newline_idx = buffer.find("\n", cursor)

        buffer = buffer[cursor:] if cursor < len(buffer) else ""
        search_start = len(buffer)
        if len(buffer.encode("utf-8")) > max_line_bytes:
            raise GatewayClientError(
                "upstream_error",
                f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
            )

    buffer += decoder.decode(b"", final=True)
    if len(buffer.encode("utf-8")) > max_line_bytes:
        raise GatewayClientError(
            "upstream_error",
            f"SSE line exceeded maximum allowed size ({max_line_bytes} bytes)",
        )
    if buffer:
        trailing = buffer[:-1] if buffer.endswith("\r") else buffer
        if trailing.startswith("data:"):
            val = trailing[5:]
            if val.startswith(" "):
                val = val[1:]
            current_event_bytes += len(val.encode("utf-8"))
            if current_event_bytes > max_event_bytes:
                raise GatewayClientError(
                    "upstream_error",
                    f"SSE event exceeded maximum allowed size ({max_event_bytes} bytes)",
                )
            data_lines.append(val)

    final_msg = flush()
    if final_msg is not None:
        yield final_msg
