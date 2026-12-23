# agent-gateway (Rust SDK)

Unified LLM and agent API gateway SDK for Rust, conforming to the cross-language `spec/` contract.

## Features

- `#![forbid(unsafe_code)]` across the entire crate.
- Normalised `InferenceRequest`, `StreamEvent`, `UsageMetrics`, `TimingMetrics`, `GatewayClientError`, and `InferenceResponse` types with camelCase JSON wire compatibility.
- Async `Stream` interface (`EventStream`) with `tokio_util::sync::CancellationToken` and drop-based cancellation, plus `collect_inference_response` / `client.generate()`.
- Unmodified official CLI wrappers (`agy`, `grok`, `claude`, `codex`) using `tokio::process::Command` with argv-only execution, no shell interpolation, process-group `SIGTERM -> SIGKILL` termination, minimal safe environment allowlist, EPIPE-safe stdin, bounded stdout/stderr buffers, and leading-dash model rejection.
- Direct HTTP adapter (`HttpApiAdapter`) for genuine paid API keys and self-hosted/local endpoints with OpenAI, Anthropic, and Gemini SSE dialects, `reqwest` `redirect::Policy::none()`, hard P0 OAuth guard (including `aisg_` token blocking), SSRF/metadata host blocking, cross-origin key isolation, secret redaction, and bounded SSE/error reads.

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
