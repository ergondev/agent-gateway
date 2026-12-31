import { describe, expect, it, vi } from "vitest";
import {
  collectInferenceResponse,
  HttpApiAdapter,
  type StreamEvent,
} from "../src/index.js";

function makeSseResponse(chunks: readonly string[], status = 200): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status,
    headers: { "content-type": "text/event-stream" },
  });
}

describe("HttpApiAdapter", () => {
  it("streams OpenAI-compatible reasoning, text, tool calls, usage, and pricing cost", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async (input, init) => {
      expect(String(input)).toBe("https://api.openai.com/v1/chat/completions");
      expect((init?.headers as Record<string, string>)["authorization"]).toBe(
        "Bearer sk-proj-paid-key",
      );
      return makeSseResponse([
        `data: ${JSON.stringify({
          choices: [{ delta: { reasoning_content: "Thinking step 1. " }, finish_reason: null }],
        })}\n\n`,
        `data: ${JSON.stringify({
          choices: [{ delta: { content: "Final answer." }, finish_reason: null }],
        })}\n\n`,
        `data: ${JSON.stringify({
          choices: [
            {
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: "call_abc",
                    function: { name: "lookup", arguments: '{"q":"ag' },
                  },
                ],
              },
              finish_reason: null,
            },
          ],
        })}\n\n`,
        `data: ${JSON.stringify({
          choices: [
            {
              delta: {
                tool_calls: [{ index: 0, function: { arguments: 'ent"}' } }],
              },
              finish_reason: "tool_calls",
            },
          ],
        })}\n\n`,
        `data: ${JSON.stringify({
          choices: [],
          usage: {
            prompt_tokens: 1000,
            completion_tokens: 500,
            prompt_tokens_details: { cached_tokens: 200 },
            completion_tokens_details: { reasoning_tokens: 100 },
          },
        })}\n\n`,
        "data: [DONE]\n\n",
      ]);
    });

    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        openai: { apiKey: "sk-proj-paid-key" },
      },
      pricing: {
        "gpt-4o": {
          inputPerMillionUsd: 2.5,
          outputPerMillionUsd: 10,
          reasoningPerMillionUsd: 10,
        },
      },
    });

    const req = {
      provider: "openai" as const,
      model: "gpt-4o",
      prompt: "Run lookup",
      authMode: "api_key" as const,
    };

    const response = await collectInferenceResponse(req, adapter.stream(req));
    expect(response.thinking).toBe("Thinking step 1. ");
    expect(response.text).toBe("Final answer.");
    expect(response.toolCalls).toEqual([
      {
        id: "call_abc",
        name: "lookup",
        argumentsJson: '{"q":"agent"}',
        arguments: { q: "agent" },
      },
    ]);
    expect(response.finishReason).toBe("tool_calls");
    expect(response.usage).toEqual({
      inputTokens: 1000,
      outputTokens: 500,
      reasoningTokens: 100,
      cacheReadTokens: 200,
      cacheWriteTokens: 0,
      costUsdMicros: 8500,
    });
  });

  it("streams Anthropic /v1/messages SSE with paid API key", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async (input, init) => {
      expect(String(input)).toBe("https://api.anthropic.com/v1/messages");
      expect((init?.headers as Record<string, string>)["x-api-key"]).toBe(
        "sk-ant-api03-paid-key",
      );
      return makeSseResponse([
        `event: message_start\ndata: ${JSON.stringify({
          type: "message_start",
          message: {
            usage: { input_tokens: 50, cache_read_input_tokens: 10, cache_creation_input_tokens: 5 },
          },
        })}\n\n`,
        `event: content_block_delta\ndata: ${JSON.stringify({
          type: "content_block_delta",
          index: 0,
          delta: { type: "thinking_delta", thinking: "Anthropic reasoning" },
        })}\n\n`,
        `event: content_block_delta\ndata: ${JSON.stringify({
          type: "content_block_delta",
          index: 1,
          delta: { type: "text_delta", text: "Anthropic reply" },
        })}\n\n`,
        `event: message_delta\ndata: ${JSON.stringify({
          type: "message_delta",
          delta: { stop_reason: "end_turn" },
          usage: { output_tokens: 20 },
        })}\n\n`,
      ]);
    });

    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        anthropic: { apiKey: "sk-ant-api03-paid-key" },
      },
    });

    const req = {
      provider: "anthropic" as const,
      model: "claude-sonnet-4-5",
      prompt: "Hello",
      authMode: "api_key" as const,
    };

    const response = await collectInferenceResponse(req, adapter.stream(req));
    expect(response.thinking).toBe("Anthropic reasoning");
    expect(response.text).toBe("Anthropic reply");
    expect(response.usage.inputTokens).toBe(50);
    expect(response.usage.outputTokens).toBe(20);
    expect(response.usage.cacheReadTokens).toBe(10);
    expect(response.usage.cacheWriteTokens).toBe(5);
    expect(response.finishReason).toBe("stop");
  });

  it("streams Gemini streamGenerateContent SSE with API key", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async (input, init) => {
      expect(String(input)).toBe(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
      );
      expect((init?.headers as Record<string, string>)["x-goog-api-key"]).toBe(
        "AIzaSyPaidGeminiKey",
      );
      return makeSseResponse([
        `data: ${JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  { thought: true, text: "Gemini thought" },
                  { text: "Gemini answer" },
                ],
              },
              finishReason: "STOP",
            },
          ],
          usageMetadata: {
            promptTokenCount: 30,
            candidatesTokenCount: 12,
            thoughtsTokenCount: 7,
            cachedContentTokenCount: 3,
          },
        })}\n\n`,
      ]);
    });

    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        gemini: { apiKey: "AIzaSyPaidGeminiKey" },
      },
    });

    const req = {
      provider: "gemini" as const,
      model: "gemini-2.5-pro",
      prompt: "Explain",
      authMode: "api_key" as const,
    };

    const response = await collectInferenceResponse(req, adapter.stream(req));
    expect(response.thinking).toBe("Gemini thought");
    expect(response.text).toBe("Gemini answer");
    expect(response.usage).toEqual({
      inputTokens: 30,
      outputTokens: 12,
      reasoningTokens: 7,
      cacheReadTokens: 3,
      cacheWriteTokens: 0,
      costUsdMicros: 0,
    });
  });

  it("supports local/self-hosted and classifies HTTP status errors", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async (input) => {
      expect(String(input)).toBe("http://127.0.0.1:8080/v1/chat/completions");
      return new Response("Too many requests", { status: 429, statusText: "Too Many Requests" });
    });

    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        local: { baseUrl: "http://127.0.0.1:8080/v1" },
      },
    });

    const events: StreamEvent[] = [];
    for await (const ev of adapter.stream({
      provider: "local",
      model: "qwen2.5-coder",
      prompt: "hi",
      authMode: "local",
    })) {
      events.push(ev);
    }

    const last = events[events.length - 1];
    expect(last?.type).toBe("error");
    if (last?.type === "error") {
      expect(last.error.code).toBe("rate_limited");
      expect(last.error.statusCode).toBe(429);
      expect(last.error.retryable).toBe(true);
    }
  });

  it("sends x-gateway-* attribution headers only to configured gateway endpoints", async () => {
    let capturedHeaders: Record<string, string> = {};
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
      capturedHeaders = (init?.headers as Record<string, string>) ?? {};
      return makeSseResponse([
        `data: ${JSON.stringify({ choices: [{ delta: { content: "ok" }, finish_reason: "stop" }] })}\n\n`,
        "data: [DONE]\n\n",
      ]);
    });

    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        local: { baseUrl: "http://127.0.0.1:8080/v1", isGateway: true },
      },
    });

    const req = {
      provider: "local" as const,
      model: "qwen2.5-coder",
      prompt: "hi",
      authMode: "local" as const,
      metadata: {
        project: "  ergondev/agent-gateway  ",
        issue: "mo-yrood0",
        agent: "worker-1",
        sessionId: "sess-123",
      },
    };

    const response = await collectInferenceResponse(req, adapter.stream(req));
    expect(response.text).toBe("ok");
    expect(capturedHeaders["x-gateway-project"]).toBe("ergondev/agent-gateway");
    expect(capturedHeaders["x-gateway-issue"]).toBe("mo-yrood0");
    expect(capturedHeaders["x-gateway-agent"]).toBe("worker-1");
    expect(capturedHeaders["x-gateway-session"]).toBe("sess-123");

    // Default vendor endpoints and cross-origin overrides must NOT receive x-gateway-* headers.
    const vendorAdapter = new HttpApiAdapter({
      fetch: fetchSpy,
      allowPerRequestBaseUrl: true,
      providers: {
        openai: { apiKey: "sk-test" },
        anthropic: { apiKey: "sk-ant-test" },
        gemini: { apiKey: "AIza-test" },
      },
    });
    for (const provider of ["openai", "anthropic", "gemini"] as const) {
      capturedHeaders = {};
      await collectInferenceResponse(
        {
          provider,
          model: "test-model",
          prompt: "hi",
          authMode: "api_key",
          metadata: { project: "ergondev/secret-proj", issue: "mo-1", agent: "a", sessionId: "s" },
        },
        vendorAdapter.stream({
          provider,
          model: "test-model",
          prompt: "hi",
          authMode: "api_key",
          metadata: { project: "ergondev/secret-proj", issue: "mo-1", agent: "a", sessionId: "s" },
        }),
      );
      expect(capturedHeaders["x-gateway-project"]).toBeUndefined();
      expect(capturedHeaders["x-gateway-issue"]).toBeUndefined();
      expect(capturedHeaders["x-gateway-agent"]).toBeUndefined();
      expect(capturedHeaders["x-gateway-session"]).toBeUndefined();
    }

    // Cross-origin per-request override on a gateway provider must drop x-gateway-* headers.
    const gwOverrideAdapter = new HttpApiAdapter({
      fetch: fetchSpy,
      allowPerRequestBaseUrl: true,
      providers: {
        local: { baseUrl: "http://127.0.0.1:8080/v1", isGateway: true },
      },
    });
    capturedHeaders = {};
    const overrideReq = {
      provider: "local" as const,
      model: "qwen2.5-coder",
      prompt: "hi",
      authMode: "local" as const,
      adapterOptions: { baseUrl: "https://other.example.com/v1" },
      metadata: { project: "ergondev/secret-proj", issue: "mo-1", agent: "a", sessionId: "s" },
    };
    await collectInferenceResponse(overrideReq, gwOverrideAdapter.stream(overrideReq));
    expect(capturedHeaders["x-gateway-project"]).toBeUndefined();
    expect(capturedHeaders["x-gateway-issue"]).toBeUndefined();
    expect(capturedHeaders["x-gateway-agent"]).toBeUndefined();
    expect(capturedHeaders["x-gateway-session"]).toBeUndefined();

    // defaultIsGateway without defaultBaseUrl must NOT mark an explicit vendor provider as a gateway.
    const noDefaultBaseUrlAdapter = new HttpApiAdapter({
      fetch: fetchSpy,
      defaultIsGateway: true,
      providers: {
        openai: { baseUrl: "https://api.openai.com/v1", apiKey: "sk-test" },
      },
    });
    capturedHeaders = {};
    const directVendorReq = {
      provider: "openai" as const,
      model: "gpt-4.1-mini",
      prompt: "hi",
      authMode: "api_key" as const,
      metadata: { project: "ergondev/secret-proj", issue: "mo-1", agent: "a", sessionId: "s" },
    };
    await collectInferenceResponse(directVendorReq, noDefaultBaseUrlAdapter.stream(directVendorReq));
    expect(capturedHeaders["x-gateway-project"]).toBeUndefined();
    expect(capturedHeaders["x-gateway-issue"]).toBeUndefined();
    expect(capturedHeaders["x-gateway-agent"]).toBeUndefined();
    expect(capturedHeaders["x-gateway-session"]).toBeUndefined();
  });

  it("rejects invalid attribution header values on gateway endpoints", async () => {
    const adapter = new HttpApiAdapter({
      fetch: vi.fn<typeof globalThis.fetch>(),
      providers: { local: { baseUrl: "http://127.0.0.1:8080/v1", isGateway: true } },
    });
    for (const badProject of [
      "bad\r\nheader",
      "bad\x0bheader",
      "has space",
      "non-ascii-é",
      "a".repeat(129),
    ]) {
      const events: StreamEvent[] = [];
      for await (const ev of adapter.stream({
        provider: "local",
        model: "qwen2.5-coder",
        prompt: "hi",
        authMode: "local",
        metadata: { project: badProject },
      })) {
        events.push(ev);
      }
      const last = events[events.length - 1];
      expect(last?.type).toBe("error");
      if (last?.type === "error") {
        expect(last.error.code).toBe("invalid_request");
      }
    }
  });
});
