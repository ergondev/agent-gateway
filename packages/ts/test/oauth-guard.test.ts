import { describe, expect, it, vi } from "vitest";
import {
  assertDirectHttpAllowed,
  createAgentGatewayClient,
  GatewayClientError,
  HttpApiAdapter,
  looksLikeOAuthCredential,
  type InferenceRequest,
} from "../src/index.js";

function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.signature`;
}

describe("P0 OAuth direct HTTP guard", () => {
  it("detects OAuth token shapes and allows standard paid API keys", () => {
    expect(looksLikeOAuthCredential("sk-ant-oat01-example-token")).toBe(true);
    expect(looksLikeOAuthCredential("sk-ant-ort01-example-refresh")).toBe(true);
    expect(looksLikeOAuthCredential("ya29.a0AfB_example_google_oauth")).toBe(true);
    expect(looksLikeOAuthCredential("aisg_example_oauth_pool_token")).toBe(true);
    expect(looksLikeOAuthCredential("Bearer aisg_example_oauth_pool_token")).toBe(true);
    expect(looksLikeOAuthCredential("Bearer oauth_live_token")).toBe(true);
    expect(
      looksLikeOAuthCredential(
        makeJwt({ iss: "https://auth.openai.com", scope: "openid profile" }),
      ),
    ).toBe(true);

    expect(looksLikeOAuthCredential("sk-proj-paid-openai-key")).toBe(false);
    expect(looksLikeOAuthCredential("sk-ant-api03-paid-anthropic-key")).toBe(false);
    expect(looksLikeOAuthCredential("AIzaSyPaidGeminiApiKeyExample")).toBe(false);
  });

  it("rejects authMode oauth before any fetch occurs", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>();
    const client = createAgentGatewayClient({
      http: {
        fetch: fetchSpy,
        providers: {
          openai: { apiKey: "sk-proj-paid-key" },
        },
      },
    });

    const req = {
      provider: "openai",
      model: "gpt-4o-mini",
      prompt: "hello",
      authMode: "oauth",
    } as unknown as InferenceRequest;

    await expect(client.generate(req)).rejects.toMatchObject({
      name: "GatewayClientError",
      code: "oauth_direct_http_forbidden",
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("rejects OAuth token in apiKey or Authorization header before any fetch", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>();
    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        anthropic: { apiKey: "sk-ant-oat01-forbidden-token" },
        openai: {
          headers: { Authorization: "Bearer ya29.google-oauth-token" },
        },
      },
    });

    const events1 = [];
    for await (const ev of adapter.stream({
      provider: "anthropic",
      model: "claude-sonnet-4-5",
      prompt: "test",
      authMode: "api_key",
    })) {
      events1.push(ev);
    }
    expect(events1).toHaveLength(1);
    expect(events1[0]?.type).toBe("error");
    if (events1[0]?.type === "error") {
      expect(events1[0].error).toBeInstanceOf(GatewayClientError);
      expect(events1[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    const events2 = [];
    for await (const ev of adapter.stream({
      provider: "openai",
      model: "gpt-4o-mini",
      prompt: "test",
      authMode: "api_key",
    })) {
      events2.push(ev);
    }
    expect(events2[0]?.type).toBe("error");
    if (events2[0]?.type === "error") {
      expect(events2[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("rejects aisg_ OAuth pool tokens in apiKey or headers before any fetch", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>();
    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        openai: { apiKey: "aisg_live_oauth_pool_token" },
        anthropic: {
          headers: { "x-api-key": "aisg_live_oauth_pool_token" },
        },
      },
    });

    const openaiEvents = [];
    for await (const ev of adapter.stream({
      provider: "openai",
      model: "gpt-4o-mini",
      prompt: "test",
      authMode: "api_key",
    })) {
      openaiEvents.push(ev);
    }
    expect(openaiEvents).toHaveLength(1);
    expect(openaiEvents[0]?.type).toBe("error");
    if (openaiEvents[0]?.type === "error") {
      expect(openaiEvents[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    const anthropicEvents = [];
    for await (const ev of adapter.stream({
      provider: "anthropic",
      model: "claude-sonnet-4-5",
      prompt: "test",
      authMode: "api_key",
    })) {
      anthropicEvents.push(ev);
    }
    expect(anthropicEvents).toHaveLength(1);
    expect(anthropicEvents[0]?.type).toBe("error");
    if (anthropicEvents[0]?.type === "error") {
      expect(anthropicEvents[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("permits direct HTTP OAuth only when unsafeAllowOAuthDirectHttp is explicitly true", () => {
    expect(() =>
      assertDirectHttpAllowed({
        provider: "openai",
        model: "gpt-4o-mini",
        authMode: "oauth",
        unsafeAllowOAuthDirectHttp: false,
      }),
    ).toThrowError(GatewayClientError);

    expect(() =>
      assertDirectHttpAllowed({
        provider: "openai",
        model: "gpt-4o-mini",
        authMode: "oauth",
        apiKey: "sk-ant-oat01-example",
        unsafeAllowOAuthDirectHttp: true,
      }),
    ).not.toThrow();
  });
});
