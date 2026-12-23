# agent-gateway Go SDK (`github.com/ergondev/agent-gateway/packages/go`)

Zero-dependency Go 1.23+ SDK implementing the `agent-gateway` cross-language inference contract (`spec/`).

## Features

- Normalised `InferenceRequest`, `StreamEvent`, `UsageMetrics` (`CostUsdMicros`), `TimingMetrics` (`TtftMs`, `DurationMs`), `InferenceResponse`, and `GatewayClientError` taxonomy.
- `context.Context` cancellation and per-request `TimeoutMs`.
- Streaming channel (`<-chan StreamEvent`), pull-based `EventIterator`, `CollectInferenceResponse`, and `Client.Generate(ctx, req)`.
- Unmodified official CLI wrappers (`AgyCLIAdapter`, `GrokCLIAdapter`, `ClaudeCLIAdapter`, `CodexCLIAdapter`) with argv-only execution, POSIX process-group cleanup (`SIGTERM` to `SIGKILL`), minimal safe env allowlist, EPIPE-safe stdin, bounded stdout/stderr buffers, and leading-dash model rejection.
- Direct HTTP adapter (`HttpApiAdapter`) for paid API keys and local endpoints only, with the hard P0 OAuth guard (rejecting `authMode: "oauth"`, OAuth `credentialType`, and OAuth tokens including `aisg_`, `ya29.`, `sk-ant-oat`, `sk-ant-ort`, `oauth_`, `oauth2_`, `gho_`, `ghu_`, and OAuth JWTs), SSRF/metadata host blocking, redirect rejection, secret redaction, and bounded SSE/error buffers.

## Testing

```bash
cd packages/go
go test -race ./...
go vet ./...
```
