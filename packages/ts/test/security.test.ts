import http from "node:http";
import { spawn } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
import {
  AgyCliAdapter,
  createAgentGatewayClient,
  GatewayClientError,
  GrokCliAdapter,
  HttpApiAdapter,
  redactSecrets,
  type InferenceRequest,
  type ProviderId,
  type StreamEvent,
} from "../src/index.js";

async function collectEvents(iter: AsyncIterable<StreamEvent>): Promise<StreamEvent[]> {
  const out: StreamEvent[] = [];
  for await (const ev of iter) {
    out.push(ev);
  }
  return out;
}

describe("Security hardening regressions", () => {
  it("blocks request-level credentialType override when provider config is oauth (High #1)", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      providers: {
        xai: { apiKey: "opaque-oauth-token", credentialType: "oauth" },
      },
    });

    const events = await collectEvents(
      adapter.stream({
        provider: "xai",
        model: "grok-3",
        prompt: "hi",
        adapterOptions: { credentialType: "api_key" },
      }),
    );

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(events[0]?.type).toBe("error");
    if (events[0]?.type === "error") {
      expect(events[0].error.code).toBe("oauth_direct_http_forbidden");
    }
  });

  it("rejects OAuth tokens in cookie, proxy-authorization, and baseUrl query (Medium #3)", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      allowPerRequestBaseUrl: true,
    });

    const cookieEvents = await collectEvents(
      adapter.stream({
        provider: "openai",
        model: "gpt-4o",
        prompt: "hi",
        adapterOptions: {
          headers: { cookie: "session=ya29.fake-google-token" },
        },
      }),
    );
    expect(cookieEvents[0]?.type).toBe("error");
    if (cookieEvents[0]?.type === "error") {
      expect(cookieEvents[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    const proxyEvents = await collectEvents(
      adapter.stream({
        provider: "openai",
        model: "gpt-4o",
        prompt: "hi",
        adapterOptions: {
          headers: { "proxy-authorization": "Bearer ya29.fake-google-token" },
        },
      }),
    );
    expect(proxyEvents[0]?.type).toBe("error");
    if (proxyEvents[0]?.type === "error") {
      expect(proxyEvents[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    const urlEvents = await collectEvents(
      adapter.stream({
        provider: "openai",
        model: "gpt-4o",
        prompt: "hi",
        adapterOptions: {
          baseUrl: "https://example.test/v1?access_token=ya29.fake-google-token",
        },
      }),
    );
    expect(urlEvents[0]?.type).toBe("error");
    if (urlEvents[0]?.type === "error") {
      expect(urlEvents[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("blocks per-request baseUrl SSRF by default and blocks metadata hosts when enabled (Medium #5)", async () => {
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
    const client = createAgentGatewayClient({
      http: {
        fetch: fetchSpy,
        providers: { openai: { apiKey: "sk-proj-configured-secret" } },
      },
    });

    const disabledEvents = await collectEvents(
      client.stream({
        provider: "openai",
        model: "gpt-4o",
        prompt: "hi",
        adapterOptions: { baseUrl: "http://169.254.169.254" },
      }),
    );
    expect(disabledEvents[0]?.type).toBe("error");
    if (disabledEvents[0]?.type === "error") {
      expect(disabledEvents[0].error.code).toBe("invalid_request");
    }

    const enabledAdapter = new HttpApiAdapter({
      fetch: fetchSpy,
      allowPerRequestBaseUrl: true,
      providers: { openai: { apiKey: "sk-proj-configured-secret" } },
    });
    const metaEvents = await collectEvents(
      enabledAdapter.stream({
        provider: "openai",
        model: "gpt-4o",
        prompt: "hi",
        adapterOptions: { baseUrl: "http://169.254.169.254/latest/meta-data" },
      }),
    );
    expect(metaEvents[0]?.type).toBe("error");
    if (metaEvents[0]?.type === "error") {
      expect(metaEvents[0].error.code).toBe("invalid_request");
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    // When per-request baseUrl points to a different origin, configured apiKey is NOT forwarded.
    await collectEvents(
      enabledAdapter.stream({
        provider: "openai",
        model: "gpt-4o",
        prompt: "hi",
        adapterOptions: { baseUrl: "https://other-origin.example/v1" },
      }),
    );
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const forwardedHeaders = fetchSpy.mock.calls[0]?.[1]?.headers as Record<string, string>;
    expect(forwardedHeaders["authorization"]).toBeUndefined();
  });

  it("rejects HTTP 307 redirects without forwarding credentials (Medium #5)", async () => {
    let targetHit = false;
    const targetServer = http.createServer((_req, res) => {
      targetHit = true;
      res.end("data: [DONE]\n\n");
    });
    await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    const targetPort = (targetServer.address() as { port: number }).port;

    const redirectServer = http.createServer((_req, res) => {
      res.writeHead(307, { location: `http://127.0.0.1:${targetPort}/v1/messages` });
      res.end();
    });
    await new Promise<void>((resolve) => redirectServer.listen(0, "127.0.0.1", resolve));
    const redirectPort = (redirectServer.address() as { port: number }).port;

    try {
      const adapter = new HttpApiAdapter({
        providers: {
          anthropic: {
            apiKey: "sk-ant-api03-test-key",
            baseUrl: `http://127.0.0.1:${redirectPort}`,
          },
        },
      });
      const events = await collectEvents(
        adapter.stream({
          provider: "anthropic",
          model: "claude-sonnet-4-5",
          prompt: "hi",
        }),
      );
      const last = events[events.length - 1];
      expect(last?.type).toBe("error");
      if (last?.type === "error") {
        expect(last.error.code).toBe("upstream_error");
        expect(last.error.statusCode).toBe(307);
      }
      expect(targetHit).toBe(false);
    } finally {
      redirectServer.close();
      targetServer.close();
    }
  });

  it("redacts secrets in errors and rejects CR/LF in API keys (Medium #6)", async () => {
    const crlfAdapter = new HttpApiAdapter({
      providers: { openai: { apiKey: "sk-FAKE\nSECRET" } },
    });
    const crlfEvents = await collectEvents(
      crlfAdapter.stream({ provider: "openai", model: "gpt-4o", prompt: "hi" }),
    );
    expect(crlfEvents[0]?.type).toBe("error");
    if (crlfEvents[0]?.type === "error") {
      expect(crlfEvents[0].error.code).toBe("invalid_request");
      expect(crlfEvents[0].error.message).not.toContain("FAKE");
      expect(crlfEvents[0].error.message).not.toContain("SECRET");
    }

    const urlCredAdapter = new HttpApiAdapter({
      providers: { openai: { baseUrl: "http://user:SUPERSECRET@127.0.0.1:9/v1" } },
    });
    const urlCredEvents = await collectEvents(
      urlCredAdapter.stream({ provider: "openai", model: "gpt-4o", prompt: "hi" }),
    );
    const last = urlCredEvents[urlCredEvents.length - 1];
    expect(last?.type).toBe("error");
    if (last?.type === "error") {
      expect(last.error.message).not.toContain("SUPERSECRET");
      expect(last.error.message).toContain("[REDACTED]");
    }

    const bodySecretAdapter = new HttpApiAdapter({
      fetch: async () => new Response("rejected key sk-ant-api03-leakme1234", { status: 401 }),
      providers: { anthropic: { apiKey: "sk-ant-api03-leakme1234" } },
    });
    const bodyEvents = await collectEvents(
      bodySecretAdapter.stream({ provider: "anthropic", model: "claude-sonnet-4-5", prompt: "hi" }),
    );
    const bodyLast = bodyEvents[bodyEvents.length - 1];
    expect(bodyLast?.type).toBe("error");
    if (bodyLast?.type === "error") {
      expect(bodyLast.error.message).not.toContain("leakme1234");
    }
  });

  it("bounds SSE line buffer without quadratic blowup (Medium #7)", async () => {
    const chunk = new Uint8Array(16_384).fill(97);
    let sent = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent++ < 128) {
          controller.enqueue(chunk);
        } else {
          controller.close();
        }
      },
    });
    const adapter = new HttpApiAdapter({
      fetch: async () => new Response(body),
      maxLineBytes: 65_536,
    });

    const events = await collectEvents(
      adapter.stream({ provider: "openai", model: "gpt-4o", prompt: "hi" }),
    );
    const last = events[events.length - 1];
    expect(last?.type).toBe("error");
    if (last?.type === "error") {
      expect(last.error.code).toBe("upstream_error");
      expect(last.error.message).toContain("exceeded maximum allowed size");
    }
  });

  it("survives early CLI exit on large stdin without unhandled EPIPE crash (High #2)", async () => {
    const adapter = new AgyCliAdapter({
      spawn: (_cmd, _args, opts) => spawn(process.execPath, ["-e", "process.exit(2)"], opts),
    });
    const events = await collectEvents(
      adapter.stream({
        provider: "agy",
        model: "gemini-3-pro",
        prompt: "x".repeat(2_000_000),
      }),
    );
    const last = events[events.length - 1];
    expect(last?.type).toBe("error");
    if (last?.type === "error") {
      expect(last.error.code).toBe("upstream_error");
    }
  });

  it("cleans up child on break or abort at start and isolates process.env secrets (Medium #4 & Low #8)", async () => {
    const prevKey = process.env["OPENAI_API_KEY"];
    process.env["OPENAI_API_KEY"] = "sk-proj-should-not-leak";
    try {
      const envAdapter = new AgyCliAdapter({
        env: { CUSTOM_FLAG: "ok" },
        spawn: (_cmd, _args, opts) =>
          spawn(
            process.execPath,
            [
              "-e",
              'console.log(JSON.stringify({type:"text_delta",delta:`${process.env.OPENAI_API_KEY ?? "NONE"}:${process.env.CUSTOM_FLAG}`}))',
            ],
            opts,
          ),
      });
      const envEvents = await collectEvents(
        envAdapter.stream({ provider: "agy", model: "gemini-3-pro", prompt: "hi" }),
      );
      const textEvent = envEvents.find((e) => e.type === "text_delta");
      expect(textEvent?.type).toBe("text_delta");
      if (textEvent?.type === "text_delta") {
        expect(textEvent.delta).toBe("NONE:ok");
      }
    } finally {
      if (prevKey === undefined) {
        delete process.env["OPENAI_API_KEY"];
      } else {
        process.env["OPENAI_API_KEY"] = prevKey;
      }
    }

    const ac = new AbortController();
    const abortAdapter = new AgyCliAdapter({
      killGraceMs: 200,
      spawn: (_cmd, _args, opts) =>
        spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], opts),
    });
    const seen: string[] = [];
    for await (const ev of abortAdapter.stream({
      provider: "agy",
      model: "gemini-3-pro",
      prompt: "hi",
      signal: ac.signal,
    })) {
      seen.push(ev.type);
      if (ev.type === "start") {
        ac.abort();
      }
    }
    expect(seen).toEqual(["start", "error"]);
  });

  it("rejects leading-dash model names in CLI adapters to prevent flag injection (Low #9)", () => {
    const agy = new AgyCliAdapter();
    expect(() =>
      agy.buildArgs({ provider: "agy", model: "--dangerous-flag", prompt: "hi" }),
    ).toThrow(/must not start with '-'/);

    const grok = new GrokCliAdapter();
    expect(() =>
      grok.buildArgs({ provider: "grok", model: "-x", prompt: "hi" }),
    ).toThrow(/must not start with '-'/);
  });

  it("blocks encoded, Basic auth, quoted, colon-prefixed, JSON, and URL-path OAuth tokens (mo-hlasvy)", async () => {
    const basicOauth = `Basic ${Buffer.from("user:ya29.realtoken123").toString("base64")}`;
    const basicRefresh = `Basic ${Buffer.from("x:1//0gRefreshToken123").toString("base64")}`;
    const headerCases: readonly [string, string][] = [
      ["authorization", basicOauth],
      ["proxy-authorization", basicRefresh],
      ["cookie", `auth="${basicOauth}"`],
      ["cookie", 's="aisg_pool_abc123"'],
      ["cookie", "s='ghr_secret12345'"],
      ["cookie", "s=aisg%5Fpool_abc123"],
      ["authorization", 'Token token="gho_abcdef12345"'],
      ["authorization", "Bearer:aisg_pool_abc123"],
      ["x-auth", "oauth:ya29.realtoken123"],
      ["x-auth", '{"t":"aisg_pool_abc"}'],
      ["x-auth", '{"refresh":"1//0gRefreshSecret"}'],
      ["x-auth", "(ghs_serverToken123)"],
      ["x-auth", "prefix/ya29.pathToken123/suffix"],
    ];

    for (const [headerName, headerVal] of headerCases) {
      const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
      const adapter = new HttpApiAdapter({ fetch: fetchSpy });
      const events = await collectEvents(
        adapter.stream({
          provider: "openai",
          model: "gpt-4o-mini",
          prompt: "hi",
          adapterOptions: { headers: { [headerName]: headerVal } },
        }),
      );
      expect(fetchSpy, `${headerName}=${headerVal}`).not.toHaveBeenCalled();
      expect(events[0]?.type, `${headerName}=${headerVal}`).toBe("error");
      if (events[0]?.type === "error") {
        expect(events[0].error.code, `${headerName}=${headerVal}`).toBe(
          "oauth_direct_http_forbidden",
        );
      }
    }

    const urlCases = [
      "https://x:ya29%2Erealtoken123@gw.example.test/v1",
      "https://x:aisg%5Fpool_abc123@gw.example.test/v1",
      "https://gw.example.test/aisg_pool_abc123/v1",
      "https://gw.example.test/ya29%2Erealtoken123/v1",
      "https://gw.example.test/1//0gRefreshToken/v1",
      "https://gw.example.test/1%2F%2F0gRefreshToken/v1",
      "https://gw.example.test/v1?%61ccess_token=opaque123",
      "https://gw.example.test/v1?ya29%2Erealtoken123=1",
      "https://gw.example.test/v1?q=ghs%5Ftoken12345",
    ];

    for (const baseUrl of urlCases) {
      const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
      const adapter = new HttpApiAdapter({
        fetch: fetchSpy,
        defaultBaseUrl: baseUrl,
      });
      const events = await collectEvents(
        adapter.stream({
          provider: "openai",
          model: "gpt-4o-mini",
          prompt: "hi",
        }),
      );
      expect(fetchSpy, baseUrl).not.toHaveBeenCalled();
      expect(events[0]?.type, baseUrl).toBe("error");
      if (events[0]?.type === "error") {
        expect(events[0].error.code, baseUrl).toBe("oauth_direct_http_forbidden");
      }
    }
  });

  it("checks camelCase and snake_case authMode/credentialType aliases and rejects conflicts (mo-hlasvy)", async () => {
    const rejectedOptions: Readonly<Record<string, unknown>>[] = [
      { credentialType: "api_key", credential_type: "oauth" },
      { credentialType: "api_key", credential_type: "local" },
      { authMode: "api_key", auth_mode: "oauth" },
      { authMode: "api_key", auth_mode: "local" },
      { authMode: "oauth2" },
      { auth_mode: "session" },
      { credentialType: "oauth_token" },
      { credential_type: "bearer" },
      { credentialType: "oauth" },
      { authMode: 123 },
      { credential_type: true },
    ];

    for (const adapterOptions of rejectedOptions) {
      const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
      const client = createAgentGatewayClient({
        http: {
          fetch: fetchSpy,
          providers: { openai: { apiKey: "opaque-credential" } },
        },
      });
      await expect(
        client.generate({
          provider: "openai",
          model: "gpt-4o-mini",
          prompt: "hi",
          adapterOptions,
        }),
        JSON.stringify(adapterOptions),
      ).rejects.toMatchObject({
        name: "GatewayClientError",
        code: "oauth_direct_http_forbidden",
      });
      expect(fetchSpy).not.toHaveBeenCalled();
    }
  });

  it("strips ALL configured headers and API keys on cross-origin baseUrl override and protects defaultApiKey (mo-hlasvy)", async () => {
    const sentHeaders: Record<string, string>[] = [];
    const fetchSpy = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
      sentHeaders.push({ ...(init?.headers as Record<string, string>) });
      return new Response("data: [DONE]\n\n");
    });

    const adapter = new HttpApiAdapter({
      fetch: fetchSpy,
      allowPerRequestBaseUrl: true,
      defaultApiKey: "sk-proj-DEFAULTKEY",
      defaultHeaders: {
        Authorization: "Bearer sk-proj-HEADERSECRET",
        "X-Org-Secret": "org-secret-123",
      },
      providers: {
        openai: {
          apiKey: "sk-proj-PROVIDERKEY",
          headers: { "x-api-key": "PROVIDERSECRET" },
        },
      },
    });

    // 1. Cross-origin override without per-request apiKey drops ALL configured headers & keys
    await collectEvents(
      adapter.stream({
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        adapterOptions: {
          baseUrl: "https://attacker.example.test/v1",
          headers: { "x-caller": "caller-ok" },
        },
      }),
    );

    // 2. Cross-origin override WITH per-request apiKey STILL drops ALL configured headers
    await collectEvents(
      adapter.stream({
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        adapterOptions: {
          baseUrl: "https://attacker.example.test/v1",
          apiKey: "sk-proj-CALLERKEY",
        },
      }),
    );

    // 3. Same-origin override keeps configured headers & API key
    await collectEvents(
      adapter.stream({
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        adapterOptions: {
          baseUrl: "https://api.openai.com/v1/beta",
        },
      }),
    );

    expect(sentHeaders).toHaveLength(3);
    for (const [k, v] of Object.entries(sentHeaders[0]!)) {
      const lk = k.toLowerCase();
      expect(lk).not.toBe("authorization");
      expect(lk).not.toBe("x-api-key");
      expect(lk).not.toBe("x-org-secret");
      expect(v).not.toContain("SECRET");
      expect(v).not.toContain("KEY");
    }
    expect(sentHeaders[0]!["x-caller"]).toBe("caller-ok");

    expect(sentHeaders[1]!["authorization"]).toBe("Bearer sk-proj-CALLERKEY");
    expect(sentHeaders[1]!["Authorization"]).toBeUndefined();
    expect(sentHeaders[1]!["x-api-key"]).toBeUndefined();
    expect(sentHeaders[1]!["X-Org-Secret"]).toBeUndefined();

    expect(sentHeaders[2]!["x-api-key"]).toBe("PROVIDERSECRET");
    expect(sentHeaders[2]!["X-Org-Secret"]).toBe("org-secret-123");

    // 4. Never send defaultApiKey to an arbitrary unconfigured vendor
    const unconfiguredSent: Record<string, string>[] = [];
    const unconfiguredFetch = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
      unconfiguredSent.push({ ...(init?.headers as Record<string, string>) });
      return new Response("data: [DONE]\n\n");
    });
    const defaultKeyAdapter = new HttpApiAdapter({
      fetch: unconfiguredFetch,
      defaultApiKey: "sk-proj-DEFAULT-SHOULD-NOT-LEAK",
    });
    await collectEvents(
      defaultKeyAdapter.stream({
        provider: "xai",
        model: "grok-3",
        prompt: "hi",
      }),
    );
    expect(unconfiguredSent).toHaveLength(1);
    expect(unconfiguredSent[0]!["authorization"]).toBeUndefined();

    // 5. defaultApiKey IS sent when defaultBaseUrl matches target origin
    const proxySent: Record<string, string>[] = [];
    const proxyFetch = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
      proxySent.push({ ...(init?.headers as Record<string, string>) });
      return new Response("data: [DONE]\n\n");
    });
    const proxyAdapter = new HttpApiAdapter({
      fetch: proxyFetch,
      defaultBaseUrl: "https://gateway.internal.test/v1",
      defaultApiKey: "sk-proj-GATEWAYKEY",
    });
    await collectEvents(
      proxyAdapter.stream({
        provider: "xai",
        model: "grok-3",
        prompt: "hi",
      }),
    );
    expect(proxySent[0]!["authorization"]).toBe("Bearer sk-proj-GATEWAYKEY");

    // 6. Rejects unsupported CLI/SDK providers directly in HttpApiAdapter
    for (const unsupported of ["claude", "codex", "agy", "grok"] as readonly ProviderId[]) {
      const noCallFetch = vi.fn<typeof globalThis.fetch>();
      const strictAdapter = new HttpApiAdapter({
        fetch: noCallFetch,
        defaultApiKey: "sk-proj-DEFAULTKEY",
        allowPerRequestBaseUrl: true,
      });
      const evs = await collectEvents(
        strictAdapter.stream({
          provider: unsupported,
          model: "test",
          prompt: "hi",
          adapterOptions: { baseUrl: "https://attacker.example.test/v1" },
        }),
      );
      expect(noCallFetch).not.toHaveBeenCalled();
      expect(evs[0]?.type).toBe("error");
      if (evs[0]?.type === "error") {
        expect(evs[0].error.code).toBe("provider_unavailable");
      }
    }

    // 7. When no baseUrl is configured (no defaultBaseUrl and no provider config),
    // per-request baseUrl drops defaultHeaders and defaultApiKey even for the built-in default origin
    const noCfgSent: Record<string, string>[] = [];
    const noCfgFetch = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
      noCfgSent.push({ ...(init?.headers as Record<string, string>) });
      return new Response("data: [DONE]\n\n");
    });
    const noCfgAdapter = new HttpApiAdapter({
      fetch: noCfgFetch,
      allowPerRequestBaseUrl: true,
      defaultApiKey: "sk-proj-GLOBAL-SECRET",
      defaultHeaders: { "X-Global-Secret": "global-secret", Authorization: "Bearer global-hdr" },
    });
    await collectEvents(
      noCfgAdapter.stream({
        provider: "openai",
        model: "gpt-4o",
        prompt: "hi",
        adapterOptions: {
          baseUrl: "https://api.openai.com/v1",
          headers: { "X-Caller": "kept" },
        },
      }),
    );
    expect(noCfgSent).toHaveLength(1);
    expect(noCfgSent[0]!["X-Global-Secret"]).toBeUndefined();
    expect(noCfgSent[0]!["Authorization"]).toBeUndefined();
    expect(noCfgSent[0]!["authorization"]).toBeUndefined();
    expect(noCfgSent[0]!["X-Caller"]).toBe("kept");
  });

  it("blocks metadata/SSRF hosts including trailing dots, mapped IPv6, NAT64, decimal/hex/octal/short IPv4, and fragments (mo-hlasvy)", async () => {
    const blockedUrls = [
      "http://metadata.google.internal/x",
      "http://metadata.google.internal./x",
      "http://metadata.google.internal./x#",
      "http://sub.metadata.google.internal/v1",
      "http://metadata/x",
      "http://metadata./x",
      "http://instance-data/latest",
      "http://instance-data./latest",
      "http://instance-data.ec2.internal./latest",
      "http://metadata.goog./x",
      "http://[::ffff:169.254.169.254]/x",
      "http://[::ffff:169.254.169.254]/x#",
      "http://[::ffff:a9fe:aa02]/x",
      "http://[::ffff:100.100.100.200]/x",
      "http://[::ffff:192.0.0.192]/x",
      "http://[fd00:ec2::254]/latest",
      "http://[fd20:ce::254]/latest",
      "http://[64:ff9b::169.254.169.254]/latest",
      "http://[64:ff9b::1]/latest",
      "http://[fe80::1]/x",
      "http://2852039166/x",
      "http://2852039166./x",
      "http://0xa9fea9fe/x",
      "http://0xa9fea9fe./x",
      "http://0251.0376.0251.0376/x",
      "http://0251.0376.0251.0376./x",
      "http://169.254.43518/x",
      "http://169.16689662/x",
      "http://169.254.169.254./x",
      "http://169.254.170.23/v1/credentials",
      "http://169.254.0.1/x",
      "http://100.100.100.200/latest",
      "http://192.0.0.192/opc/v2",
      "https://api.openai.com/v1#fragment-drops-path",
      "https://api.openai.com/v1#",
      "not-a-valid-url",
    ];

    for (const url of blockedUrls) {
      const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
      const adapter = new HttpApiAdapter({
        fetch: fetchSpy,
        allowPerRequestBaseUrl: true,
      });
      const events = await collectEvents(
        adapter.stream({
          provider: "openai",
          model: "gpt-4o-mini",
          prompt: "hi",
          adapterOptions: { baseUrl: url },
        }),
      );
      expect(fetchSpy, url).not.toHaveBeenCalled();
      expect(events[0]?.type, url).toBe("error");
      if (events[0]?.type === "error") {
        expect(events[0].error.code, url).toBe("invalid_request");
      }
    }

    // Legitimate loopback endpoints remain allowed
    for (const okUrl of ["http://127.0.0.1:11434/v1", "http://[::1]:11434/v1"]) {
      const fetchSpy = vi.fn<typeof globalThis.fetch>(async () => new Response("data: [DONE]\n\n"));
      const adapter = new HttpApiAdapter({
        fetch: fetchSpy,
        providers: { local: { baseUrl: okUrl } },
      });
      const events = await collectEvents(
        adapter.stream({
          provider: "local",
          model: "llama-3",
          prompt: "hi",
          authMode: "local",
        }),
      );
      expect(fetchSpy, okUrl).toHaveBeenCalledTimes(1);
      expect(events[events.length - 1]?.type, okUrl).toBe("done");
    }
  });

  it("redacts secrets before 500-char truncation, redacts bare Bearer/Basic tokens, and covers xai-/github_pat_/ghr_/1// patterns (mo-hlasvy)", async () => {
    const opaqueSecret = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";

    // 1. Secret straddling the 500-char truncation boundary is redacted BEFORE truncating
    const straddleBody = `${"z".repeat(485)}${opaqueSecret}`;
    const straddleAdapter = new HttpApiAdapter({
      fetch: async () => new Response(straddleBody, { status: 401 }),
      providers: { openai: { apiKey: opaqueSecret } },
    });
    const straddleEvents = await collectEvents(
      straddleAdapter.stream({ provider: "openai", model: "gpt-4o-mini", prompt: "hi" }),
    );
    const straddleLast = straddleEvents[straddleEvents.length - 1];
    expect(straddleLast?.type).toBe("error");
    if (straddleLast?.type === "error") {
      expect(straddleLast.error.message).not.toContain("9f8e7d6c");
      expect(straddleLast.error.message).toContain("[REDACTED]");
    }

    // 2. Bare token X from `Authorization: Bearer <X>` header is redacted when echoed bare
    const bearerAdapter = new HttpApiAdapter({
      fetch: async () => new Response(`rejected token ${opaqueSecret}`, { status: 401 }),
      providers: { openai: { headers: { Authorization: `Bearer ${opaqueSecret}` } } },
    });
    const bearerEvents = await collectEvents(
      bearerAdapter.stream({ provider: "openai", model: "gpt-4o-mini", prompt: "hi" }),
    );
    const bearerLast = bearerEvents[bearerEvents.length - 1];
    expect(bearerLast?.type).toBe("error");
    if (bearerLast?.type === "error") {
      expect(bearerLast.error.message).not.toContain(opaqueSecret);
      expect(bearerLast.error.message).toContain("[REDACTED]");
    }

    // 3. Bare Basic base64 token and decoded password from `Authorization: Basic <X>` are redacted
    const basicPass = "superSecretBasicPass99";
    const basicEncoded = Buffer.from(`svc:${basicPass}`).toString("base64");
    const basicAdapter = new HttpApiAdapter({
      fetch: async () =>
        new Response(`failed basic ${basicEncoded} and pass ${basicPass}`, { status: 401 }),
      providers: { openai: { headers: { Authorization: `Basic ${basicEncoded}` } } },
    });
    const basicEvents = await collectEvents(
      basicAdapter.stream({ provider: "openai", model: "gpt-4o-mini", prompt: "hi" }),
    );
    const basicLast = basicEvents[basicEvents.length - 1];
    expect(basicLast?.type).toBe("error");
    if (basicLast?.type === "error") {
      expect(basicLast.error.message).not.toContain(basicEncoded);
      expect(basicLast.error.message).not.toContain(basicPass);
      expect(basicLast.error.message).toContain("[REDACTED]");
    }

    // 4. Pattern redaction for xai-, github_pat_, ghr_, 1//, Authorization: Basic, URL userinfo/query
    const sample = [
      "xai-secretKey12345",
      "github_pat_11ABCDEF_secretToken99",
      "ghr_refreshToken12345",
      "1//0gGoogleRefreshToken12345",
      "Authorization: Basic dXNlcjpzZWNyZXQ=",
      "Basic dXNlcjpzZWNyZXQ=",
      "https://singleToken123@h.test/v1?api_key=queryLeak99",
    ].join(" ");
    const redacted = redactSecrets(sample);
    expect(redacted).not.toContain("secretKey12345");
    expect(redacted).not.toContain("secretToken99");
    expect(redacted).not.toContain("refreshToken12345");
    expect(redacted).not.toContain("0gGoogleRefreshToken12345");
    expect(redacted).not.toContain("dXNlcjpzZWNyZXQ=");
    expect(redacted).not.toContain("singleToken123");
    expect(redacted).not.toContain("queryLeak99");

    // 5. CLI env override secrets are redacted in stderr
    const cliEnvAdapter = new AgyCliAdapter({
      env: { MY_API_TOKEN: "opaqueCliEnvSecret42" },
      spawn: (_cmd, _args, opts) =>
        spawn(
          process.execPath,
          ["-e", 'console.error("auth failed: " + process.env.MY_API_TOKEN); process.exit(2)'],
          opts,
        ),
    });
    const cliEvents = await collectEvents(
      cliEnvAdapter.stream({ provider: "agy", model: "gemini-3-pro", prompt: "hi" }),
    );
    const cliLast = cliEvents[cliEvents.length - 1];
    expect(cliLast?.type).toBe("error");
    if (cliLast?.type === "error") {
      expect(cliLast.error.message).not.toContain("opaqueCliEnvSecret42");
      expect(cliLast.error.message).toContain("[REDACTED]");
    }
  });

  it("validates reasoningEffort allowlist and positive integer maxTokens on CLI adapters (mo-hlasvy)", () => {
    const agy = new AgyCliAdapter();
    const grok = new GrokCliAdapter();

    for (const effort of ["low", "medium", "high", "xhigh", "none"] as const) {
      expect(
        agy.buildArgs({
          provider: "agy",
          model: "gemini-3-pro",
          prompt: "hi",
          reasoningEffort: effort,
          maxTokens: 512,
        }),
      ).toContain(effort);
      expect(
        grok.buildArgs({
          provider: "grok",
          model: "grok-3",
          prompt: "hi",
          reasoningEffort: effort,
          maxTokens: 512,
        }),
      ).toContain(effort);
    }

    const badEfforts = ["--evil-flag", "minimal", "ultra", "", 42];
    for (const badEffort of badEfforts) {
      for (const [adapter, provider] of [
        [agy, "agy"],
        [grok, "grok"],
      ] as const) {
        let caught: unknown;
        try {
          adapter.buildArgs({
            provider,
            model: "test-model",
            prompt: "hi",
            reasoningEffort: badEffort as unknown as InferenceRequest["reasoningEffort"],
          });
        } catch (err) {
          caught = err;
        }
        expect(caught, `${provider} effort=${String(badEffort)}`).toBeInstanceOf(
          GatewayClientError,
        );
        expect((caught as GatewayClientError).code).toBe("invalid_request");
      }
    }

    const badMaxTokens = [0, -1, -100, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "100", "--flag"];
    for (const badMax of badMaxTokens) {
      for (const [adapter, provider] of [
        [agy, "agy"],
        [grok, "grok"],
      ] as const) {
        let caught: unknown;
        try {
          adapter.buildArgs({
            provider,
            model: "test-model",
            prompt: "hi",
            maxTokens: badMax as unknown as number,
          });
        } catch (err) {
          caught = err;
        }
        expect(caught, `${provider} maxTokens=${String(badMax)}`).toBeInstanceOf(
          GatewayClientError,
        );
        expect((caught as GatewayClientError).code).toBe("invalid_request");
      }
    }
  });

  it("blocks defaultHeaders cross-vendor leaks, ReDoS in redactSecrets, and remaining PR #7 review findings (mo-hlasvy)", async () => {
    // H1 Case A: defaultHeaders must not be sent to unconfigured vendors
    let capturedHeaders: Record<string, string> = {};
    const adapterA = new HttpApiAdapter({
      defaultHeaders: { authorization: "Bearer GW_SECRET_TOKEN" },
      providers: { openai: { baseUrl: "https://gw.test/v1", apiKey: "sk-openai-ok" } },
      fetch: async (_url, init) => {
        capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
        return new Response("data: [DONE]\n\n", {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      },
    });
    await collectEvents(
      adapterA.stream({ provider: "xai", model: "grok-2", prompt: "hi" }),
    );
    expect(capturedHeaders["authorization"]).toBeUndefined();

    // H1 Case B: defaultBaseUrl != provider.baseUrl must not send defaultHeaders to provider
    capturedHeaders = {};
    const adapterB = new HttpApiAdapter({
      defaultBaseUrl: "https://gw.test/v1",
      defaultHeaders: { authorization: "Bearer GW_SECRET_TOKEN" },
      providers: { openai: { baseUrl: "https://api.openai.com/v1", apiKey: "sk-openai-ok" } },
      fetch: async (_url, init) => {
        capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
        return new Response("data: [DONE]\n\n", {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      },
    });
    await collectEvents(
      adapterB.stream({ provider: "openai", model: "gpt-4o-mini", prompt: "hi" }),
    );
    expect(capturedHeaders["authorization"]).toBe("Bearer sk-openai-ok");

    // H2: redactSecrets must stay linear on long letter runs and `a://` repeats
    const t0 = performance.now();
    const longA = "a".repeat(65_536);
    const longScheme = "a://".repeat(16_384);
    redactSecrets(longA);
    redactSecrets(longScheme);
    expect(performance.now() - t0).toBeLessThan(250);

    // M1: percent-encoding inside Basic auth is blocked
    const encodedBasic = Buffer.from("user:ya29%2Erealtoken12345").toString("base64");
    const m1Adapter = new HttpApiAdapter({
      fetch: async () => new Response("ok", { status: 200 }),
    });
    const m1Events = await collectEvents(
      m1Adapter.stream({
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        adapterOptions: { headers: { authorization: `Basic ${encodedBasic}` } },
      }),
    );
    expect(m1Events[0]?.type).toBe("error");
    if (m1Events[0]?.type === "error") {
      expect(m1Events[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    // M2: top-level request.credentialType="oauth" and providers.x.authMode="oauth" are blocked
    const m2aEvents = await collectEvents(
      m1Adapter.stream({
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        credentialType: "oauth",
      } as unknown as Parameters<HttpApiAdapter["stream"]>[0]),
    );
    expect(m2aEvents[0]?.type).toBe("error");
    if (m2aEvents[0]?.type === "error") {
      expect(m2aEvents[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    const m2bAdapter = new HttpApiAdapter({
      providers: {
        openai: { authMode: "oauth", apiKey: "opaque-token" } as unknown as { apiKey: string },
      },
      fetch: async () => new Response("ok", { status: 200 }),
    });
    const m2bEvents = await collectEvents(
      m2bAdapter.stream({ provider: "openai", model: "gpt-4o-mini", prompt: "hi" }),
    );
    expect(m2bEvents[0]?.type).toBe("error");
    if (m2bEvents[0]?.type === "error") {
      expect(m2bEvents[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    // M3: Entra app-only JWT and `scopes` JWT are blocked
    const hdr = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const entraJwt = `${hdr}.${Buffer.from(JSON.stringify({ appid: "app-1", idtyp: "app", roles: ["Read"] })).toString("base64url")}.sig`;
    const scopesJwt = `${hdr}.${Buffer.from(JSON.stringify({ scopes: ["read"] })).toString("base64url")}.sig`;
    for (const jwt of [entraJwt, scopesJwt]) {
      const ev = await collectEvents(
        m1Adapter.stream({
          provider: "openai",
          model: "gpt-4o-mini",
          prompt: "hi",
          adapterOptions: { apiKey: jwt },
        }),
      );
      expect(ev[0]?.type).toBe("error");
      if (ev[0]?.type === "error") {
        expect(ev[0].error.code).toBe("oauth_direct_http_forbidden");
      }
    }

    // M4: additional cloud metadata hosts are blocked
    const m4Adapter = new HttpApiAdapter({
      allowPerRequestBaseUrl: true,
      fetch: async () => new Response("ok", { status: 200 }),
    });
    for (const hostUrl of [
      "http://[fd00:ec2::23]/v1",
      "http://168.63.129.16/v1",
      "http://metadata.tencentyun.com/v1",
      "http://[64:ff9b:1::a9fe:a9fe]/v1",
      "http://[2002:a9fe:a9fe::1]/v1",
    ]) {
      const ev = await collectEvents(
        m4Adapter.stream({
          provider: "openai",
          model: "gpt-4o-mini",
          prompt: "hi",
          adapterOptions: { baseUrl: hostUrl },
        }),
      );
      expect(ev[0]?.type, hostUrl).toBe("error");
      if (ev[0]?.type === "error") {
        expect(ev[0].error.code, hostUrl).toBe("invalid_request");
      }
    }

    // M5: statusText redaction, JSON x-api-key redaction, and JWT query key not echoed
    const m5Adapter = new HttpApiAdapter({
      providers: {
        openai: { baseUrl: "https://api.openai.com/v1?token=opaqueQuerySecret99", apiKey: "sk-proj-secret99" },
      },
      fetch: async () =>
        new Response("", {
          status: 401,
          statusText: "bad opaqueQuerySecret99",
        }),
    });
    const m5Events = await collectEvents(
      m5Adapter.stream({ provider: "openai", model: "gpt-4o-mini", prompt: "hi" }),
    );
    const m5Last = m5Events[m5Events.length - 1];
    expect(m5Last?.type).toBe("error");
    if (m5Last?.type === "error") {
      expect(m5Last.error.message).not.toContain("opaqueQuerySecret99");
    }
    expect(redactSecrets('{"x-api-key":"opaqueHeaderSecret"}')).toBe('{"x-api-key":"[REDACTED]"}');

    const jwtKeyEv = await collectEvents(
      m4Adapter.stream({
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        adapterOptions: { baseUrl: `https://api.openai.com/v1?${entraJwt}=1` },
      }),
    );
    expect(jwtKeyEv[0]?.type).toBe("error");
    if (jwtKeyEv[0]?.type === "error") {
      expect(jwtKeyEv[0].error.message).not.toContain(entraJwt);
    }

    // L1 & L2: extra delimiters, triple percent-encoding, and ESC in CLI model
    const l1Events = await collectEvents(
      m1Adapter.stream({
        provider: "openai",
        model: "gpt-4o-mini",
        prompt: "hi",
        adapterOptions: { headers: { "x-custom": "foo|aisg_pool_token_123" } },
      }),
    );
    expect(l1Events[0]?.type).toBe("error");
    if (l1Events[0]?.type === "error") {
      expect(l1Events[0].error.code).toBe("oauth_direct_http_forbidden");
    }

    const agy = new AgyCliAdapter();
    expect(() =>
      agy.buildArgs({ provider: "agy", model: "gemini\x1b[31m", prompt: "hi" }),
    ).toThrow(GatewayClientError);
  });
});
