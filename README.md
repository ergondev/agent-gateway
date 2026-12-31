<p align="center">
  <img src="./banner.png" alt="agent-gateway" width="100%" />
</p>

# agent-gateway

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
- **Migration-only mode (`--migrate-only` or `GATEWAY_MIGRATE_ONLY=true`):** connects with the database owner credentials in `DATABASE_URL`, applies all schema migrations (0001–0008), and exits `0` without starting the HTTP server. Intended for Kubernetes PreSync / init migration Jobs. When upgrading a deployment that previously enabled `deny_by_default_models = true` (in config) or `GATEWAY_DENY_BY_DEFAULT_MODELS=true` (env), keep that setting active for the `0005` migration Job so legacy empty-list apps stay in `allowlist` (deny-all) mode instead of backfilling to `denylist` (allow-all).
- **Multi-user console authentication (`[auth]`):** supports database-backed `admin` and `viewer` accounts with server-side sessions (`HttpOnly`, `SameSite=Lax`, `__Host-` prefix when `cookie_secure = true`, `X-CSRF-Token` on writes), optional Argon2id local login (`local_enabled`), standard OIDC Authorization Code + PKCE S256 (`[[auth.oidc.providers]]`), Tailscale identity (`[auth.tailscale]` with `local_api`, `api`, or `header` + `trusted_proxies`), declarative `[[auth.bootstrap_users]]`, and backward-compatible `GATEWAY_ADMIN_TOKEN` bearer authentication. When `admin_ui_enabled = true`, `GET /` redirects (`302 Found`, `Cache-Control: no-store`) to `/ui/`.
- **Runtime DDL-free mode (`GATEWAY_RUN_MIGRATIONS=false`):** skips startup DDL so the serving replicas can run with a least-privilege DML-only role. On startup, the server verifies database connectivity and checks that all required schema tables exist and are readable before marking `/readyz` ready. Combining `--migrate-only` / `GATEWAY_MIGRATE_ONLY=true` with `GATEWAY_RUN_MIGRATIONS=false` fails closed at startup.

### Forever Transcript Storage & Dual-Track Cutover

`agent-gateway` captures **both raw provider request/response payloads and unified normalised transcript records** across Direct HTTP proxy turns (Anthropic, OpenAI, Gemini, xAI — buffered, streaming, disconnected, and failed/aborted), HTTP and Realtime WebSocket voice routes (speech, transcription, voice design, and realtime client/upstream frames), Class B CLI runner turns (`start_runner_turn_recorded` / `record_runner_transcript`), and external dual-track ingestion in a single schema (`0006_transcript_storage.sql`).

- **Forever retention:** Transcript records and content-addressed blobs are append-only with no TTL, reaper, or destructive delete API.
- **Space efficiency:** Raw payloads are split with content-defined chunking (FastCDC), compressed with gzip (falling back to uncompressed storage when incompressible), and deduplicated across turns by SHA-256 digest (`transcript_blobs`). Repeated system prompts, tool definitions, and conversation prefixes are stored once. Records support cold archive tiering (`storage_tier = 'cold_archive'` with `archive_ref`) and streamed lossless NDJSON export via `GET /v1/admin/transcripts/export` (with keyset `cursor` pagination).
- **Resilience & isolation:** Background transcript persistence uses a dedicated Postgres pool with statement/lock timeouts, bounded in-memory byte budgets, transient-error retries, optional local disk spooling (`GATEWAY_TRANSCRIPT_SPOOL_DIR`), and Prometheus counters (`agent_gateway_transcripts_{persisted,spooled,dropped}_total`).
- **Auth redaction only:** Authorisation headers, API keys, cookies, and sensitive query parameters are redacted before persistence. Prompt, message, tool-call, and response payloads are preserved verbatim (NUL bytes are replaced only in PostgreSQL TEXT/JSONB normalised projections, never in raw payload bytes).
- **Admin inspection:** Query transcripts via `GET /v1/admin/transcripts` (supports keyset `cursor`), inspect unified records via `GET /v1/admin/transcripts/{id}`, download exact SHA-256-verified raw bytes via `GET /v1/admin/transcripts/{id}/raw/{request|response}`, and monitor compression/deduplication ratios per gateway via `GET /v1/admin/transcripts/stats`.
- **Dual-track side-by-side cutover:** During a partial migration where traffic runs through both `agent-gateway` and a legacy gateway simultaneously, set `GATEWAY_SOURCE_GATEWAY` (defaults to `agent-gateway`) on live replicas and ingest legacy gateway turns either continuously via `POST /v1/admin/transcripts/ingest` or in batches via `agent-gateway-migrate transcripts --input <file.ndjson> --source-gateway ergon-gateway --target-pg-url "$DATABASE_URL" --apply`. Every record is keyed by `UNIQUE (source_gateway, source_record_id)` — identical retries are idempotent no-ops, while conflicting payloads for the same key return `409 Conflict`.

### Direct-to-S3 Parquet Mode Contract (`GATEWAY_TRANSCRIPT_STORE=s3`)

When `GATEWAY_S3_BUCKET` is configured with `GATEWAY_TRANSCRIPT_STORE=s3`:

- **Storage layout:** Buffered Hive-partitioned Parquet (`transcripts/dt=YYYY-MM-DD/app=<app>/part-*.parquet` and `usage/dt=YYYY-MM-DD/app=<app>/part-*.parquet`), content-addressed FastCDC chunks (`chunks/<sha256[0..2]>/<sha256>.gz`), payload manifests (`manifests/<sha256[0..2]>/<sha256>.json`), record metadata (`records/<id>.json`), and idempotency markers (`keys/<sha256(app_id + "\0" + source_key)>.json`), with **zero Postgres `BYTEA` writes** and zero Postgres session rows.
- **Cross-replica and post-restart uniqueness (`409 Conflict`):** Before buffering a new transcript row, `agent-gateway` checks local recent/buffered/in-flight state and writes `<prefix>/keys/<sha256(app_id + "\0" + source_key)>.json` using a conditional S3 `PUT` with `If-None-Match: *`. If the marker already exists (HTTP `412`/`409`), the gateway reads the existing marker: identical content returns `inserted: false` (and repairs the Parquet row under the marker's existing `id` if not present locally, making Parquet writes at-least-once; query `transcript_records_deduped`), while conflicting content returns `409 Conflict`.
- **Listing and export scope:** Cross-replica and historical `list` and `export` are served by the Athena-style SQL query service over the partitioned Parquet tables (see `spec/sql/hoarddb_athena_tables.sql`, including the deduplicated `usage_ledger_deduped` and `transcript_records_deduped` views plus usage console reporting parity views `usage_daily_by_project`, `usage_daily_by_app`, `usage_by_session`, and `usage_unattributed_summary`). The in-process `s3` mode admin `GET /v1/admin/transcripts` and `/export` endpoints reflect only the local replica's bounded recent index; use `GATEWAY_TRANSCRIPT_STORE=dual` or Athena-style SQL for full fleet-wide listing and export.
- **Mirror bounds & shutdown durability:** In `dual` mode, the background mirror queue enforces a byte budget (`GATEWAY_S3_MAX_MIRROR_QUEUED_BYTES`, default 32 MiB) held from before enqueuing until mirror write completion; drops increment `agent_gateway_s3_mirror_dropped_total`. On shutdown, both the transcript mirror queue and usage mirror queue drain before the deadline-bounded final S3 flush, and any in-flight or buffered rows that cannot finish uploading are spilled atomically (`0600`) to `GATEWAY_TRANSCRIPT_SPOOL_DIR` (or counted in `agent_gateway_s3_parquet_dropped_rows_total`).
- **Missing objects under least-privilege S3 credentials:** `GET` treats HTTP `403` responses whose XML error body explicitly reports `<Code>NoSuchKey</Code>` as missing (`Ok(None)`), matching S3-compatible stores that return `403 NoSuchKey` for missing objects. On AWS S3, grant `s3:ListBucket` permission on the prefix so missing-object lookups return `404 NoSuchKey` rather than `403 AccessDenied`; `403 AccessDenied` intentionally fails safely as an error alongside real permission errors.

## License

MIT - Copyright (c) 2026 Ergon. See [LICENSE](./LICENSE).
