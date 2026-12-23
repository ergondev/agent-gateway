import http from "node:http";
import { spawn } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
import {
  AgyCliAdapter,
  createAgentGatewayClient,
  GrokCliAdapter,
  HttpApiAdapter,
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
});
