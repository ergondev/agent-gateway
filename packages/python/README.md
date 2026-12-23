# agent-gateway (Python SDK)

Normalized Python SDK for `ergondev/agent-gateway` (Python 3.11+, fully typed).

## Design & Security Invariants

- **Official SDK wrappers**: wraps official Python SDKs (`claude-agent-sdk` / `anthropic`, `openai`, `google-genai`) via optional extras or injected clients.
- **Unmodified CLI wrappers**: wraps unmodified official CLIs (`agy`, `grok`, `codex`) using `asyncio.create_subprocess_exec` (`shell=False`, argv-only, POSIX process-group termination on cancel/timeout, minimal safe environment allowlist, EPIPE-safe stdin, bounded stdout/stderr buffers, and leading-dash model rejection).
- **Direct HTTP API adapter (`HttpApiAdapter`)**: for genuine paid API keys and self-hosted/local endpoints only.
  - Hard P0 OAuth guard rejects `auth_mode="oauth"`, OAuth `credential_type`, and OAuth tokens in API keys, headers, or URLs unless `unsafe_allow_oauth_direct_http=True`.
  - Per-request `base_url` overrides are disabled by default (`allow_per_request_base_url=False`), cloud metadata hosts are blocked, API keys are never forwarded across origins, and HTTP 3xx redirects are rejected.
  - All secrets and URL credentials are redacted from error messages; CR/LF in keys/headers is rejected; SSE line/event sizes and HTTP error bodies are bounded.
- **Kimi excluded**: Kimi / Moonshot providers are intentionally unsupported.

## Usage

```python
import asyncio
from agent_gateway import InferenceRequest, create_agent_gateway_client, HttpApiAdapterOptions, HttpProviderEndpointConfig

async def main() -> None:
    client = create_agent_gateway_client(
        http=HttpApiAdapterOptions(
            providers={
                "openai": HttpProviderEndpointConfig(api_key="sk-proj-example"),
            }
        )
    )
    response = await client.generate(
        InferenceRequest(provider="openai", model="gpt-4o-mini", prompt="Hello!")
    )
    print(response.text, response.usage.cost_usd_micros, response.timing.ttft_ms)

asyncio.run(main())
```
