import { describe, expect, it, vi } from "vitest";
import {
  ClaudeAgentSdkAdapter,
  CodexSdkAdapter,
  collectInferenceResponse,
  type StreamEvent,
} from "../src/index.js";

function createSteppingClock(start = 1_000, step = 10): () => number {
  let current = start;
  return () => {
    const value = current;
    current += step;
    return value;
  };
}

describe("Official SDK adapters", () => {
  it("ClaudeAgentSdkAdapter streams thinking, text, tool calls, usage, cost, and timing", async () => {
    const clock = createSteppingClock(10_000, 25);
    const querySpy = vi.fn(({ prompt, options }) => {
      expect(prompt).toContain("Compute 2+2");
      expect(options?.["model"]).toBe("claude-sonnet-4-5");
      expect(options?.["systemPrompt"]).toBe("Be concise.");
      return {
        async *[Symbol.asyncIterator]() {
          yield {
            type: "stream_event",
            event: {
              type: "message_start",
              message: {
                usage: {
                  input_tokens: 120,
                  cache_read_input_tokens: 40,
                  cache_creation_input_tokens: 10,
                },
              },
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "content_block_delta",
              index: 0,
              delta: { type: "thinking_delta", thinking: "Let me add 2 and 2." },
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "content_block_delta",
              index: 1,
              delta: { type: "text_delta", text: "The answer is " },
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "content_block_delta",
              index: 1,
              delta: { type: "text_delta", text: "4." },
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "content_block_start",
              index: 2,
              content_block: { type: "tool_use", id: "toolu_1", name: "calc" },
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "content_block_delta",
              index: 2,
              delta: { type: "input_json_delta", partial_json: '{"expr":' },
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "content_block_delta",
              index: 2,
              delta: { type: "input_json_delta", partial_json: '"2+2"}' },
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "content_block_stop",
              index: 2,
            },
          };
          yield {
            type: "stream_event",
            event: {
              type: "message_delta",
              delta: { stop_reason: "tool_use" },
              usage: { output_tokens: 35 },
            },
          };
          yield {
            type: "result",
            subtype: "success",
            is_error: false,
            total_cost_usd: 0.0042,
            usage: { input_tokens: 120, output_tokens: 35 },
          };
        },
      };
    });

    const adapter = new ClaudeAgentSdkAdapter({ query: querySpy, clock });
    const req = {
      provider: "claude" as const,
      model: "claude-sonnet-4-5",
      system: "Be concise.",
      prompt: "Compute 2+2",
      authMode: "sdk" as const,
    };

    const collectedEvents: StreamEvent[] = [];
    const response = await collectInferenceResponse(
      req,
      (async function* () {
        for await (const ev of adapter.stream(req)) {
          collectedEvents.push(ev);
          yield ev;
        }
      })(),
      clock,
    );

    expect(querySpy).toHaveBeenCalledTimes(1);
    expect(response.thinking).toBe("Let me add 2 and 2.");
    expect(response.text).toBe("The answer is 4.");
    expect(response.toolCalls).toEqual([
      {
        id: "toolu_1",
        name: "calc",
        argumentsJson: '{"expr":"2+2"}',
        arguments: { expr: "2+2" },
      },
    ]);
    expect(response.finishReason).toBe("tool_calls");
    expect(response.usage).toEqual({
      inputTokens: 120,
      outputTokens: 35,
      reasoningTokens: 0,
      cacheReadTokens: 40,
      cacheWriteTokens: 10,
      costUsdMicros: 4200,
    });
    expect(response.timing.startedAtMs).toBe(10_000);
    expect(response.timing.ttftMs).toBeGreaterThan(0);
    expect(response.timing.durationMs).toBeGreaterThanOrEqual(response.timing.ttftMs ?? 0);
    expect(collectedEvents.every((e) => e.provider === "claude" && e.model === "claude-sonnet-4-5")).toBe(true);
  });

  it("ClaudeAgentSdkAdapter cancels cleanly via AbortSignal", async () => {
    const interruptSpy = vi.fn();
    const ac = new AbortController();

    const adapter = new ClaudeAgentSdkAdapter({
      query: () => ({
        interrupt: interruptSpy,
        async *[Symbol.asyncIterator]() {
          yield {
            type: "stream_event",
            event: {
              type: "content_block_delta",
              index: 0,
              delta: { type: "text_delta", text: "partial" },
            },
          };
          ac.abort();
          yield {
            type: "stream_event",
            event: {
              type: "content_block_delta",
              index: 0,
              delta: { type: "text_delta", text: "should-not-emit" },
            },
          };
        },
      }),
    });

    const events: StreamEvent[] = [];
    for await (const ev of adapter.stream({
      provider: "claude",
      model: "claude-sonnet-4-5",
      prompt: "cancel me",
      signal: ac.signal,
    })) {
      events.push(ev);
    }

    expect(interruptSpy).toHaveBeenCalledTimes(1);
    const last = events[events.length - 1];
    expect(last?.type).toBe("error");
    if (last?.type === "error") {
      expect(last.error.code).toBe("cancelled");
    }
  });

  it("CodexSdkAdapter normalizes incremental reasoning, text, tool calls, and usage", async () => {
    const clock = createSteppingClock(20_000, 15);
    const startThreadSpy = vi.fn((opts?: Record<string, unknown>) => {
      expect(opts?.["model"]).toBe("gpt-5.3-codex");
      expect(opts?.["modelReasoningEffort"]).toBe("high");
      return {
        async runStreamed(input: string, turnOpts?: Record<string, unknown>) {
          expect(input).toContain("Refactor parser");
          expect(turnOpts?.["signal"]).toBeInstanceOf(AbortSignal);
          return {
            events: (async function* () {
              yield { type: "turn.started" };
              yield {
                type: "item.updated",
                item: { id: "r_1", type: "reasoning", text: "Checking " },
              };
              yield {
                type: "item.completed",
                item: { id: "r_1", type: "reasoning", text: "Checking AST." },
              };
              yield {
                type: "item.updated",
                item: { id: "m_1", type: "agent_message", text: "Refactored " },
              };
              yield {
                type: "item.completed",
                item: { id: "m_1", type: "agent_message", text: "Refactored cleanly." },
              };
              yield {
                type: "item.completed",
                item: {
                  id: "t_1",
                  type: "mcp_tool_call",
                  tool: "read_file",
                  arguments: { path: "src/index.ts" },
                },
              };
              yield {
                type: "turn.completed",
                usage: {
                  input_tokens: 200,
                  cached_input_tokens: 50,
                  output_tokens: 80,
                  reasoning_tokens: 25,
                },
              };
            })(),
          };
        },
      };
    });

    const adapter = new CodexSdkAdapter({
      createCodex: () => ({ startThread: startThreadSpy }),
      clock,
    });

    const req = {
      provider: "codex" as const,
      model: "gpt-5.3-codex",
      prompt: "Refactor parser",
      reasoningEffort: "high" as const,
    };

    const response = await collectInferenceResponse(req, adapter.stream(req), clock);
    expect(startThreadSpy).toHaveBeenCalledTimes(1);
    expect(response.thinking).toBe("Checking AST.");
    expect(response.text).toBe("Refactored cleanly.");
    expect(response.toolCalls).toEqual([
      {
        id: "t_1",
        name: "read_file",
        argumentsJson: '{"path":"src/index.ts"}',
        arguments: { path: "src/index.ts" },
      },
    ]);
    expect(response.usage).toEqual({
      inputTokens: 200,
      outputTokens: 80,
      reasoningTokens: 25,
      cacheReadTokens: 50,
      cacheWriteTokens: 0,
      costUsdMicros: 0,
    });
    expect(response.timing.ttftMs).toBeGreaterThan(0);
    expect(response.finishReason).toBe("stop");
  });
});
