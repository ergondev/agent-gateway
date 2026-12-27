# agent-gateway

<p align="center">
  <img src="./favicon.svg" alt="agent-gateway icon" width="96" height="96" />
</p>

Unified LLM and agent API gateway under **Agent Foundry**.

`agent-gateway` provides a single routing and authentication entry point for agent workloads, isolating upstream provider credentials from downstream runtime environments.

## Configuration and Operations

### `[limits]`

Configure request size, concurrency, and timeout bounds under `[limits]` in the gateway config file:

```toml
[limits]
max_body_bytes = 16777216             # Maximum request body and translated response size (bytes)
max_concurrent_requests = 256         # Global in-flight limit (held until response stream ends)
max_concurrent_requests_per_app = 128 # Per-app in-flight limit
queue_timeout_secs = 5                # Wait time for a free slot before returning 503
header_read_timeout_secs = 120        # Request head / keep-alive idle timeout
body_read_timeout_secs = 60           # Request body read timeout
response_write_timeout_secs = 60      # Client stall timeout before closing the connection
upstream_connect_timeout_secs = 10    # Upstream connect timeout
upstream_read_timeout_secs = 60       # Upstream idle timeout between chunks
upstream_total_timeout_secs = 3600    # End-to-end upstream timeout including streaming
```

### `allow_upstream_pinning`

`allow_upstream_pinning` defaults to `false`. When set to `true`, callers may select a specific enabled upstream by name using the `x-gateway-upstream` request header.

### `[voice]` and `GATEWAY_VOICE_CONFIG_PATH`

Voice and speech routes are enabled when `[voice]` is configured in the gateway config file or loaded from a separate TOML/JSON file via `GATEWAY_VOICE_CONFIG_PATH`. All limit fields under `[voice.limits]` are required (no defaults) and must be greater than `0`.

```toml
[voice]
public_headers = ["openai-beta"] # Non-secret configured headers exempt from response scrubbing

[voice.limits]
max_request_bytes = 65536
max_upload_bytes = 26214400
max_response_bytes = 26214400
max_frame_bytes = 1048576
max_message_bytes = 1048576
max_concurrent = 200
max_concurrent_per_app = 20
connect_timeout_secs = 10
response_timeout_secs = 60
idle_timeout_secs = 60
request_timeout_secs = 120
max_session_secs = 3600
max_messages_per_second = 200
budget_step_secs = 5

[[voice.routes]]
models = ["gpt-realtime-*", "whisper-1", "tts-1*"]
upstream = "openai"
```

### Pool credential encryption and OAuth refresh fallback

Account pool credentials are encrypted at rest with AEAD envelope keys. Configure the following environment variables for production deployments:

- `GATEWAY_ENVELOPE_KEYS` (or `GATEWAY_ENVELOPE_KEYS_FILE` pointing to a secret file with `0600` permissions): comma-separated key entries in `key-id:<base64-32-byte-key>` format. The first entry encrypts new credentials; all listed keys decrypt existing envelopes to support zero-downtime key rotation.
- `GATEWAY_UNSTORED_REFRESH_PATH`: optional path to a local `0600` regular file used as an encrypted fallback queue if the database is unreachable when draining in-flight OAuth token refreshes during shutdown. Pending entries are merged atomically on write and replayed into the pool store on the next startup. On Kubernetes, set `fsGroupChangePolicy: OnRootMismatch` in the pod `securityContext` so volume remounts do not alter the `0600` file mode.

### Dynamic Pricing Sync (`GATEWAY_PRICING_*`)

Model pricing is loaded dynamically at runtime from an upstream catalog (defaulting to LiteLLM's `model_prices_and_context_window.json`) with optional local disk caching and operator overlays. Self-hosted local providers (`local_llm`, `basalt`) are priced at zero cost automatically.

- `GATEWAY_PRICING_SOURCE_URL`: HTTPS URL of the upstream pricing catalog JSON. Set to `off`, `none`, `disabled`, or empty to disable remote sync (for airgapped deployments using cache/overlay files). Non-HTTPS URLs, private/metadata hosts, redirects, and URLs with embedded credentials are rejected.
- `GATEWAY_PRICING_CACHE_PATH`: optional path to a local JSON cache file written atomically with `fsync` + rename so restarts serve cached prices immediately without waiting for the network.
- `GATEWAY_PRICING_OVERLAY_PATH`: optional path to a local TOML or JSON overlay file whose entries override upstream prices. Startup fails closed if an explicitly configured overlay file cannot be read or parsed.
- `GATEWAY_PRICING_REFRESH_SECS`: positive integer refresh interval in seconds (default `86400`, 24 hours).

Inspect the active catalog via `GET /v1/admin/pricing` and trigger an immediate refresh via `POST /v1/admin/pricing/refresh` (subject to single-flight serialization and a 10-second cooldown).

### PostgreSQL TLS and Split-Owner Migrations

`agent-gateway` enforces TLS (`rustls` with hostname verification) on all non-loopback PostgreSQL connections and supports private CA bundles as well as split-owner database deployments:

- **Private CA pinning:** pass `sslrootcert=/path/to/ca.crt` in `DATABASE_URL` (with `sslmode=verify-full` or `sslmode=verify-ca`) or set `PGSSLROOTCERT`. When a CA file is configured, only that CA bundle is trusted (public WebPKI roots are excluded). Precedence: URL `sslrootcert` > `PGSSLROOTCERT`.
- **Migration-only mode (`--migrate-only` or `GATEWAY_MIGRATE_ONLY=true`):** connects with the database owner credentials in `DATABASE_URL`, applies all schema migrations (0001–0005), and exits `0` without starting the HTTP server. Intended for Kubernetes PreSync / init migration Jobs. When upgrading a deployment that previously enabled `deny_by_default_models = true` (in config) or `GATEWAY_DENY_BY_DEFAULT_MODELS=true` (env), keep that setting active for the `0005` migration Job so legacy empty-list apps stay in `allowlist` (deny-all) mode instead of backfilling to `denylist` (allow-all).
- **Runtime DDL-free mode (`GATEWAY_RUN_MIGRATIONS=false`):** skips startup DDL so the serving replicas can run with a least-privilege DML-only role. On startup, the server verifies database connectivity and checks that all required schema tables exist and are readable before marking `/readyz` ready. Combining `--migrate-only` / `GATEWAY_MIGRATE_ONLY=true` with `GATEWAY_RUN_MIGRATIONS=false` fails closed at startup.

## License

MIT - Copyright (c) 2026 Ergon. See [LICENSE](./LICENSE).
