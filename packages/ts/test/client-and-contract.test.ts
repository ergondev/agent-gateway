import { describe, expect, it } from "vitest";
import {
  createAgentGatewayClient,
  GatewayClientError,
  isRetiredProvider,
  SUPPORTED_PROVIDERS,
  type InferenceRequest,
} from "../src/index.js";

describe("Unified client, routing, and Kimi exclusion", () => {
  it("excludes Kimi completely from supported providers and rejects dynamic kimi requests", async () => {
    expect((SUPPORTED_PROVIDERS as readonly string[]).includes("kimi")).toBe(false);
    expect((SUPPORTED_PROVIDERS as readonly string[]).includes("moonshot")).toBe(false);
    expect(isRetiredProvider("kimi")).toBe(true);
    expect(isRetiredProvider("kimi-k2")).toBe(true);
    expect(isRetiredProvider("moonshot")).toBe(true);
    expect(isRetiredProvider("claude")).toBe(false);

    const client = createAgentGatewayClient();
    const kimiReq = {
      provider: "kimi",
      model: "kimi-k2",
      prompt: "hello",
    } as unknown as InferenceRequest;

    await expect(client.generate(kimiReq)).rejects.toMatchObject({
      name: "GatewayClientError",
      code: "invalid_request",
    });
  });

  it("routes requests to the matching built-in adapter by provider and authMode", () => {
    const client = createAgentGatewayClient();

    expect(
      client.resolveAdapter({
        provider: "claude",
        model: "claude-sonnet-4-5",
        prompt: "hi",
        authMode: "sdk",
      }).name,
    ).toBe("claude-agent-sdk");

    expect(
      client.resolveAdapter({
        provider: "codex",
        model: "gpt-5.3-codex",
        prompt: "hi",
        authMode: "sdk",
      }).name,
    ).toBe("codex-sdk");

    expect(
      client.resolveAdapter({
        provider: "agy",
        model: "gemini-3-pro",
        prompt: "hi",
        authMode: "cli",
      }).name,
    ).toBe("agy-cli");

    expect(
      client.resolveAdapter({
        provider: "grok",
        model: "grok-3",
        prompt: "hi",
        authMode: "cli",
      }).name,
    ).toBe("grok-cli");

    for (const httpProvider of [
      "openai",
      "anthropic",
      "gemini",
      "xai",
      "zai",
      "opencode",
      "subq",
      "bedrock-mantle",
      "local",
    ] as const) {
      expect(
        client.resolveAdapter({
          provider: httpProvider,
          model: "test-model",
          prompt: "hi",
          authMode: httpProvider === "local" ? "local" : "api_key",
        }).name,
      ).toBe("http-api");
    }
  });

  it("validates empty requests and rejects missing prompt/messages", async () => {
    const client = createAgentGatewayClient();
    await expect(
      client.generate({
        provider: "openai",
        model: "gpt-4o-mini",
      }),
    ).rejects.toBeInstanceOf(GatewayClientError);
  });

  it("merges defaultMetadata with request metadata and invokes custom adapters", async () => {
    let seenMetadata: InferenceRequest["metadata"];
    const client = createAgentGatewayClient({
      defaultMetadata: {
        project: "SpecMark",
        agent: "worker-1",
        tags: { env: "ci" },
      },
      adapters: [
        {
          name: "custom-test",
          supportedProviders: ["local"],
          supportedAuthModes: ["local"],
          async *stream(req) {
            seenMetadata = req.metadata;
            yield {
              type: "start",
              timestampMs: 100,
              elapsedMs: 0,
              provider: req.provider,
              model: req.model,
              authMode: "local",
            };
            yield {
              type: "text_delta",
              timestampMs: 120,
              elapsedMs: 20,
              provider: req.provider,
              model: req.model,
              delta: "ok",
            };
            yield {
              type: "done",
              timestampMs: 150,
              elapsedMs: 50,
              provider: req.provider,
              model: req.model,
              finishReason: "stop",
            };
          },
        },
      ],
    });

    const res = await client.generate({
      provider: "local",
      model: "llama-3",
      prompt: "ping",
      metadata: {
        issue: "mo-rv9b6b",
        tags: { suite: "unit" },
      },
    });

    expect(res.text).toBe("ok");
    expect(res.timing).toEqual({
      startedAtMs: 100,
      ttftMs: 20,
      durationMs: 50,
    });
    expect(seenMetadata).toEqual({
      project: "SpecMark",
      agent: "worker-1",
      issue: "mo-rv9b6b",
      tags: { env: "ci", suite: "unit" },
    });
  });
});
