import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
import {
  AgyCliAdapter,
  collectInferenceResponse,
  GrokCliAdapter,
  type SpawnFn,
  type StreamEvent,
} from "../src/index.js";

interface MockChildHandle {
  readonly child: ChildProcessWithoutNullStreams;
  readonly stdout: PassThrough;
  readonly stderr: PassThrough;
  readonly stdinChunks: string[];
  readonly killSpy: ReturnType<typeof vi.fn>;
  close(code: number | null, signal?: NodeJS.Signals | null): void;
}

function createMockChild(): MockChildHandle {
  const emitter = new EventEmitter();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const stdin = new PassThrough();
  const stdinChunks: string[] = [];
  stdin.on("data", (chunk: Buffer | string) => {
    stdinChunks.push(typeof chunk === "string" ? chunk : chunk.toString("utf8"));
  });

  const killSpy = vi.fn((signal?: NodeJS.Signals | number) => {
    stdout.end();
    stderr.end();
    queueMicrotask(() => {
      emitter.emit("close", null, typeof signal === "string" ? signal : "SIGTERM");
    });
    return true;
  });

  const child = Object.assign(emitter, {
    stdout,
    stderr,
    stdin,
    kill: killSpy,
  }) as unknown as ChildProcessWithoutNullStreams;

  return {
    child,
    stdout,
    stderr,
    stdinChunks,
    killSpy,
    close(code, signal = null) {
      stdout.end();
      stderr.end();
      emitter.emit("close", code, signal);
    },
  };
}

describe("Unmodified official CLI adapters (agy and grok)", () => {
  it("AgyCliAdapter spawns with shell:false argv array and parses JSONL stream", async () => {
    const mock = createMockChild();
    const spawnSpy = vi.fn<SpawnFn>((cmd, args, opts) => {
      expect(cmd).toBe("agy");
      expect(opts.shell).toBe(false);
      expect(args).toEqual([
        "--model",
        "gemini-3-pro",
        "--output-format",
        "stream-json",
        "--thought-level",
        "medium",
      ]);

      queueMicrotask(() => {
        mock.stdout.write(
          `${JSON.stringify({ type: "thinking_delta", delta: "Planning..." })}\n`,
        );
        mock.stdout.write(
          `${JSON.stringify({ type: "text_delta", delta: "Hello from agy" })}\n`,
        );
        mock.stdout.write(
          `${JSON.stringify({ type: "usage", inputTokens: 15, outputTokens: 8, reasoningTokens: 4 })}\n`,
        );
        mock.close(0);
      });
      return mock.child;
    });

    const adapter = new AgyCliAdapter({ spawn: spawnSpy });
    const req = {
      provider: "agy" as const,
      model: "gemini-3-pro",
      prompt: "Say hello; $(rm -rf /)",
      reasoningEffort: "medium" as const,
    };

    const response = await collectInferenceResponse(req, adapter.stream(req));
    expect(spawnSpy).toHaveBeenCalledTimes(1);
    expect(mock.stdinChunks.join("")).toBe("Say hello; $(rm -rf /)");
    expect(response.thinking).toBe("Planning...");
    expect(response.text).toBe("Hello from agy");
    expect(response.usage.inputTokens).toBe(15);
    expect(response.usage.outputTokens).toBe(8);
    expect(response.usage.reasoningTokens).toBe(4);
    expect(response.finishReason).toBe("stop");
  });

  it("GrokCliAdapter spawns with shell:false argv array and terminates cleanly on AbortSignal", async () => {
    const mock = createMockChild();
    const ac = new AbortController();

    const spawnSpy = vi.fn<SpawnFn>((cmd, args, opts) => {
      expect(cmd).toBe("grok");
      expect(opts.shell).toBe(false);
      expect(args).toEqual([
        "--model",
        "grok-3",
        "--stream",
        "--output-format",
        "jsonl",
      ]);

      queueMicrotask(() => {
        mock.stdout.write(`${JSON.stringify({ type: "text_delta", delta: "Start..." })}\n`);
        setTimeout(() => {
          ac.abort();
        }, 10);
      });
      return mock.child;
    });

    const adapter = new GrokCliAdapter({ spawn: spawnSpy });
    const events: StreamEvent[] = [];
    for await (const ev of adapter.stream({
      provider: "grok",
      model: "grok-3",
      prompt: "Stream until cancelled",
      signal: ac.signal,
    })) {
      events.push(ev);
    }

    expect(mock.killSpy).toHaveBeenCalledWith("SIGTERM");
    expect(events.some((e) => e.type === "text_delta" && e.delta === "Start...")).toBe(true);
    const last = events[events.length - 1];
    expect(last?.type).toBe("error");
    if (last?.type === "error") {
      expect(last.error.code).toBe("cancelled");
    }
  });

  it("reports non-zero CLI exit code with stderr text as normalized error", async () => {
    const mock = createMockChild();
    const spawnSpy = vi.fn<SpawnFn>(() => {
      queueMicrotask(() => {
        mock.stderr.write("authentication failed: expired session");
        mock.close(1);
      });
      return mock.child;
    });

    const adapter = new AgyCliAdapter({ spawn: spawnSpy });
    const events: StreamEvent[] = [];
    for await (const ev of adapter.stream({
      provider: "agy",
      model: "gemini-3-pro",
      prompt: "hi",
    })) {
      events.push(ev);
    }

    const last = events[events.length - 1];
    expect(last?.type).toBe("error");
    if (last?.type === "error") {
      expect(last.error.code).toBe("auth_failed");
      expect(last.error.message).toContain("authentication failed");
    }
  });
});
