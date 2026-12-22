export interface SseMessage {
  readonly event?: string;
  readonly data: string;
  readonly id?: string;
}

export async function* parseSseStream(
  body: ReadableStream<Uint8Array>,
  signal?: AbortSignal,
): AsyncGenerator<SseMessage, void, undefined> {
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8");

  let buffer = "";
  let currentEvent: string | undefined;
  let currentId: string | undefined;
  let dataLines: string[] = [];

  const flush = (): SseMessage | undefined => {
    if (dataLines.length === 0 && currentEvent === undefined && currentId === undefined) {
      return undefined;
    }
    const message: SseMessage = {
      ...(currentEvent !== undefined ? { event: currentEvent } : {}),
      ...(currentId !== undefined ? { id: currentId } : {}),
      data: dataLines.join("\n"),
    };
    currentEvent = undefined;
    currentId = undefined;
    dataLines = [];
    return message;
  };

  try {
    while (true) {
      if (signal?.aborted) {
        return;
      }
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });

      let newlineIndex = buffer.indexOf("\n");
      while (newlineIndex !== -1) {
        let line = buffer.slice(0, newlineIndex);
        buffer = buffer.slice(newlineIndex + 1);
        if (line.endsWith("\r")) {
          line = line.slice(0, -1);
        }

        if (line === "") {
          const message = flush();
          if (message) {
            yield message;
          }
        } else if (line.startsWith(":")) {
          // SSE comment line; ignore.
        } else {
          const colonIndex = line.indexOf(":");
          const field = colonIndex === -1 ? line : line.slice(0, colonIndex);
          let fieldValue = colonIndex === -1 ? "" : line.slice(colonIndex + 1);
          if (fieldValue.startsWith(" ")) {
            fieldValue = fieldValue.slice(1);
          }

          if (field === "event") {
            currentEvent = fieldValue;
          } else if (field === "data") {
            dataLines.push(fieldValue);
          } else if (field === "id") {
            currentId = fieldValue;
          }
        }

        newlineIndex = buffer.indexOf("\n");
      }
    }

    buffer += decoder.decode();
    if (buffer.length > 0) {
      const trailing = buffer.endsWith("\r") ? buffer.slice(0, -1) : buffer;
      if (trailing.startsWith("data:")) {
        const val = trailing.slice(5);
        dataLines.push(val.startsWith(" ") ? val.slice(1) : val);
      }
    }
    const finalMessage = flush();
    if (finalMessage) {
      yield finalMessage;
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      // Ignore cancel errors on already-closed streams.
    }
    reader.releaseLock();
  }
}
