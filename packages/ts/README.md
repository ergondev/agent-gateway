# `@ergondev/agent-gateway`

Normalized TypeScript SDK abstraction layer and OAuth-compliant provider adapters for `agent-gateway`.

## Features

- **Normalized inference contract** (`InferenceRequest`, `StreamEvent`, `InferenceResponse`, `GatewayClientError`).
- **Official SDK adapters (never shell out to CLIs):**
  - `ClaudeAgentSdkAdapter` wrapping `@anthropic-ai/claude-agent-sdk` (optional peer dependency).
  - `CodexSdkAdapter` wrapping `@openai/codex-sdk` (optional peer dependency).
- **Unmodified official CLI adapters (argv array only, `shell: false`):**
  - `AgyCliAdapter` wrapping `agy`.
  - `GrokCliAdapter` wrapping `grok`.
- **Direct HTTP adapter (`HttpApiAdapter`) for paid API keys and local/self-hosted endpoints only:**
  - Supports OpenAI-compatible (`/v1/chat/completions`), Anthropic (`/v1/messages`), Gemini (`streamGenerateContent`), xAI, Z.ai, OpenCode, SubQ, Bedrock Mantle, and local endpoints.
  - Enforces a hard P0 OAuth guard that rejects OAuth tokens or `authMode: "oauth"` with `GatewayClientError("oauth_direct_http_forbidden")` unless `unsafeAllowOAuthDirectHttp: true` is explicitly set.
- **Full streaming telemetry:** thinking/reasoning deltas, text deltas, tool calls, usage/cost (`costUsdMicros`), TTFT/duration timing, and `AbortSignal` / `timeoutMs` cancellation.

## Usage

```ts
import { createAgentGatewayClient } from "@ergondev/agent-gateway";

const client = createAgentGatewayClient({
  defaultMetadata: { project: "my-app" },
  http: {
    providers: {
      openai: { apiKey: process.env.OPENAI_API_KEY },
      local: { baseUrl: "http://127.0.0.1:11434/v1" },
    },
  },
});

for await (const event of client.stream({
  provider: "claude",
  authMode: "sdk",
  model: "claude-sonnet-4-5",
  prompt: "Summarize the diff.",
})) {
  if (event.type === "thinking_delta") process.stderr.write(event.delta);
  if (event.type === "text_delta") process.stdout.write(event.delta);
}

const response = await client.generate({
  provider: "openai",
  authMode: "api_key",
  model: "gpt-4o-mini",
  prompt: "Hello!",
});

console.log(response.text, response.usage, response.timing);
```

## Development

```bash
cd packages/ts
npm ci
npm run typecheck
npm run build
npm test
```
