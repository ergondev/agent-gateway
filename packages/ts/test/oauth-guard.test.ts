import { describe, expect, it, vi } from "vitest";
import {
  assertDirectHttpAllowed,
  createAgentGatewayClient,
  GatewayClientError,
  HttpApiAdapter,
  looksLikeOAuthCredential,
  OAUTH_TOKEN_PREFIXES,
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

  it("detects ghs_, ghr_, 1// prefixes and auth.x.ai / securetoken.google.com JWT issuers", () => {
    expect(OAUTH_TOKEN_PREFIXES).toContain("ghs_");
    expect(OAUTH_TOKEN_PREFIXES).toContain("ghr_");
    expect(OAUTH_TOKEN_PREFIXES).toContain("1//");

    expect(looksLikeOAuthCredential("ghs_installToken12345")).toBe(true);
    expect(looksLikeOAuthCredential("ghr_refreshToken12345")).toBe(true);
    expect(looksLikeOAuthCredential("1//0gGoogleRefreshToken12345")).toBe(true);
    expect(
      looksLikeOAuthCredential(makeJwt({ iss: "https://auth.x.ai", sub: "u_123" })),
    ).toBe(true);
    expect(
      looksLikeOAuthCredential(
        makeJwt({ iss: "https://securetoken.google.com/my-project", sub: "u_456" }),
      ),
    ).toBe(true);

    // Non-OAuth paid keys remain allowed
    expect(looksLikeOAuthCredential("xai-paid-api-key-12345")).toBe(false);
  });

  it("enforces strict authMode/credentialType allowlists, snake_case aliases, and conflict rejection", () => {
    // Allowlisted combinations pass
    for (const [authMode, credentialType] of [
      ["api_key", "api_key"],
      ["local", "local"],
      ["local", "none"],
    ] as const) {
      expect(() =>
        assertDirectHttpAllowed({
          provider: "openai",
          authMode,
          auth_mode: authMode,
          credentialType,
          credential_type: credentialType,
          apiKey: "sk-proj-paid-key-12345",
        }),
      ).not.toThrow();
    }

    // Disallowed values and conflicts fail with oauth_direct_http_forbidden
    const badInputs = [
      { provider: "openai", authMode: "oauth2" },
      { provider: "openai", auth_mode: "session" },
      { provider: "openai", authMode: "" },
      { provider: "openai", authMode: "api_key", auth_mode: "local" },
      { provider: "openai", credentialType: "oauth_token" },
      { provider: "openai", credential_type: "bearer" },
      { provider: "openai", credentialType: "" },
      { provider: "openai", credentialType: "api_key", credential_type: "local" },
      { provider: "openai", credentialType: "api_key", credential_type: "oauth" },
    ];

    for (const input of badInputs) {
      let caught: unknown;
      try {
        assertDirectHttpAllowed(input);
      } catch (err) {
        caught = err;
      }
      expect(caught, JSON.stringify(input)).toBeInstanceOf(GatewayClientError);
      expect((caught as GatewayClientError).code, JSON.stringify(input)).toBe(
        "oauth_direct_http_forbidden",
      );
    }
  });

  it("rejects malformed baseUrl and URL fragments in assertDirectHttpAllowed", () => {
    for (const badUrl of [
      "not-a-valid-url",
      "://missing-scheme",
      "https://api.openai.com/v1#fragment",
      "https://api.openai.com/v1#",
    ]) {
      let caught: unknown;
      try {
        assertDirectHttpAllowed({ provider: "openai", baseUrl: badUrl });
      } catch (err) {
        caught = err;
      }
      expect(caught, badUrl).toBeInstanceOf(GatewayClientError);
      expect((caught as GatewayClientError).code, badUrl).toBe("invalid_request");
    }

    // Fragment containing an OAuth token still raises oauth_direct_http_forbidden
    let oauthFragErr: unknown;
    try {
      assertDirectHttpAllowed({
        provider: "openai",
        baseUrl: "https://api.openai.com/v1#ya29.secret_oauth_token",
      });
    } catch (err) {
      oauthFragErr = err;
    }
    expect(oauthFragErr).toBeInstanceOf(GatewayClientError);
    expect((oauthFragErr as GatewayClientError).code).toBe("oauth_direct_http_forbidden");
  });
});
