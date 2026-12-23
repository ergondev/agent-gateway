# agent-gateway Cross-Language SDK Contract Specification

This directory defines the canonical wire contract and conformance vectors for all `agent-gateway` SDKs across TypeScript, Python, Rust, and Go.

Every SDK implementation MUST conform to the JSON Schemas in `spec/schemas/` and pass the golden vectors in `spec/vectors/`.

## Supported Providers

The `ProviderId` enum contains 13 supported providers:

`claude`, `codex`, `agy`, `grok`, `openai`, `anthropic`, `gemini`, `xai`, `zai`, `opencode`, `subq`, `bedrock-mantle`, `local`.

Kimi and Moonshot providers are retired and excluded from all schemas, vectors, and SDKs. SDKs MUST reject requests targeting retired provider names with `invalid_request`.

## Authentication Modes and P0 OAuth Guard

`AuthMode` allows four values: `sdk`, `cli`, `api_key`, and `local`.

Direct HTTP adapters MUST enforce the P0 OAuth guard before any network I/O occurs:

1. Reject `authMode` equal to `"oauth"` with `oauth_direct_http_forbidden`.
2. Reject any credential source declaring `credentialType` equal to `"oauth"` or `"oauth2"`, even if a per-request option attempts to override it to `"api_key"`.
3. Reject OAuth token shapes in `apiKey`, HTTP headers (`Authorization`, `Proxy-Authorization`, `Cookie`, and custom headers), and `baseUrl` (userinfo, query parameters, or fragment).
4. Permit direct HTTP OAuth only when the caller sets `unsafeAllowOAuthDirectHttp` to `true`.

## Schemas

All schemas target JSON Schema Draft 2020-12 and use camelCase JSON property names on the wire:

| Schema | File | Purpose |
| --- | --- | --- |
| `InferenceRequest` | [inference-request.schema.json](./schemas/inference-request.schema.json) | Normalised request envelope (prompt or messages required). |
| `StreamEvent` | [stream-event.schema.json](./schemas/stream-event.schema.json) | Discriminated union of 8 streaming event types. |
| `InferenceResponse` | [inference-response.schema.json](./schemas/inference-response.schema.json) | Aggregated response collected from a stream. |
| `UsageMetrics` | [usage-metrics.schema.json](./schemas/usage-metrics.schema.json) | Integer token counters and micro-USD cost accounting. |
| `GatewayError` | [gateway-error.schema.json](./schemas/gateway-error.schema.json) | Normalised error taxonomy and retryability flags. |

## Streaming Lifecycle and Aggregation

A conformant stream emits events with `timestampMs`, `elapsedMs`, `provider`, and `model`:

1. `start` records `startedAtMs` and optional `authMode` and `requestId`.
2. `thinking_delta`, `text_delta`, `tool_call_delta`, and `tool_call` carry incremental or complete model output. The first such event sets `ttftMs` to its `elapsedMs`.
3. `usage` events carry `PartialUsageMetrics` and merge sequentially into `UsageMetrics` (last defined field wins).
4. `done` terminates a successful or gracefully cancelled stream with `finishReason`, optional `usage`, and optional `timing`. If `timing` is omitted, `durationMs` equals `done.elapsedMs`.
5. `error` terminates a failed stream with a redacted `GatewayError`. Collecting a stream that yields `error` MUST reject or return that error.
6. If both `tool_call_delta` and `tool_call` share the same `index`, the collector MUST emit that tool call only once.

## Error Taxonomy

`GatewayErrorCode` defines 9 codes with fixed default retryability:

| Code | Default `retryable` | HTTP Status Mapping |
| --- | --- | --- |
| `oauth_direct_http_forbidden` | `false` | Local P0 guard |
| `cancelled` | `false` | Caller abort / cancel |
| `timeout` | `true` | `408`, `504` |
| `rate_limited` | `true` | `429` |
| `overload` | `true` | `503`, `529` |
| `auth_failed` | `false` | `401`, `403` |
| `provider_unavailable` | `true` | Missing adapter / route |
| `invalid_request` | `false` | `400`, `404`, `422` |
| `upstream_error` | `true` | Other `5xx` or unknown errors |

SDKs MUST redact secrets, bearer tokens, API keys, and URL credentials before exposing error messages.

## Language Idioms Mapping

All SDKs serialise to the exact camelCase wire JSON defined in `spec/schemas/`. Idiomatic language bindings map the contract as follows:

| Concept | TypeScript | Python | Rust | Go |
| --- | --- | --- | --- | --- |
| Property naming | `camelCase` | `snake_case` (alias `camelCase` JSON) | `snake_case` (`#[serde(rename_all = "camelCase")]`) | `PascalCase` (``json:"camelCase"`` tags) |
| Streaming return | `AsyncIterable<StreamEvent>` | `AsyncIterator[StreamEvent]` | `Stream<Item = Result<StreamEvent, GatewayClientError>>` | `<-chan StreamEvent` or iterator with `Next()` |
| Cancellation handle | `signal?: AbortSignal` | `asyncio.Task` cancellation / `Event` | `CancellationToken` / dropped stream | `ctx context.Context` |
| Usage counters | `number` (non-negative int) | `int` (`>= 0`) | `u64` | `uint64` or `int64` (`>= 0`) |
| `ttftMs` nullable | `number \| null` | `int \| float \| None` | `Option<u64>` | `*int64` |
| `GatewayError` | `class GatewayClientError extends Error` | `class GatewayClientError(Exception)` | `struct GatewayClientError` (`std::error::Error`) | `type GatewayClientError struct` (`error`) |

## Golden Conformance Vectors

| Vector File | Coverage |
| --- | --- |
| [streaming-events.json](./vectors/streaming-events.json) | Thinking deltas, text deltas, tool call delta assembly, deduplication, usage merge, and timing. |
| [error-taxonomy.json](./vectors/error-taxonomy.json) | Retryable defaults, HTTP status classification, error payloads, and P0 OAuth guard cases. |
| [cancellation.json](./vectors/cancellation.json) | Terminal cancelled error event, graceful cancelled done event, and `AbortError` normalisation. |
