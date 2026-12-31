# gateway-migrate

`agent-gateway-migrate` moves the data of a legacy gateway to `agent-gateway`, and checks that both gateways give their clients the same contract.

Each command prints its report as JSON on standard output and as text on standard error.

| Exit code | Meaning |
|---|---|
| 0 | No row was rejected or left out because of a conflict, or every parity gate passed |
| 1 | A row was rejected, a gate failed, or the command failed |
| 2 | The command line is wrong |
| 3 | Nothing failed, but the result is incomplete: source rows are in conflict with rows that stay on the target, or a parity gate has nothing to compare yet |

## Import

```sh
# Dry run from an export directory. This is the default mode and needs no database.
agent-gateway-migrate import --source-dir ./export

# Dry run between two databases. The target transaction is read-only.
export GATEWAY_MIGRATE_SOURCE_PG_URL='postgres://…' GATEWAY_MIGRATE_TARGET_PG_URL='postgres://…'
agent-gateway-migrate import --identities-dir ./export/identities

# Write.
agent-gateway-migrate import --identities-dir ./export/identities --apply
```

Pass the URLs in the environment. Other users of the host can see command line arguments.

The importer always uses TLS. For a private certificate authority, use `--pg-ca-file`. `sslmode=disable` works only when each `host` and `hostaddr` is a loopback address, unless you add `--allow-insecure-plaintext-db`.

### Export directory

| File | Content |
|---|---|
| `gateway_apps.jsonl` | One app per line |
| `gateway_usage.jsonl` | One ledger row per line, in any order |
| `identities/<provider>.json` | The `identities.json` registry of each legacy provider, such as `claude.json` |

A `.json` file with an array works too, but it has to fit in memory. Write the tables with `psql`:

```sh
psql -At -c 'SELECT to_jsonb(t) FROM gateway_apps t' > gateway_apps.jsonl
psql -At -c 'SELECT to_jsonb(t) FROM gateway_usage t' > gateway_usage.jsonl
```

Do not use `COPY`, because it doubles backslashes. Do not filter the rows: the importer needs the superseded ones to find out what to remove, and it cannot see what an export leaves out.

The legacy database encrypts its registries, so an import from Postgres needs `--identities-dir` for accounts and pools.

### What a repeated run does

The legacy ledger has no primary key, and the legacy gateway corrects prices, projects and history after it writes a row. So the importer compares whole rows, for each time in the source:

- Equal rows stay as they are. True duplicates are all kept.
- A row that the source marks as superseded is removed, if it was imported.
- A row that somebody changed on the target gets its imported content again, if the source still has it. The importer compares the stored columns, and not only the fingerprint that it recorded.
- An imported row that the source does not have stays. It can be the old version of a corrected row, but it can also be a valid row that a partial export left out. New source rows of the same time are then **not** written, because old and new version together would count the usage twice. The report warns about both, and the exit code is 3.
- A time that the source does not have is left alone.

To apply corrections, make a full export and add `--allow-reconcile-delete`. For each time in the source, the target then gets exactly the rows of the source, and the other imported rows of that time are **deleted**. Never use it with a partial export. Do a dry run first: `removed` and `replaced` say how many rows it takes away.

One transaction holds the whole import, with the tables that it creates. The importer reads every new row back and compares the totals before it commits. A rejected row stops the commit, unless you add `--skip-rejected`.

Apps, pools and accounts that someone changed or removed on `agent-gateway` are never written again. Token hashes, credentials and cooldowns are never changed. An app, pool or account of an earlier import that the source no longer has stays as it is, and the report names it: disable it yourself if it must not work any more.

### Mapping

The report lists every column. These points need attention:

- `usage_ledger.input_tokens` holds uncached input **and cache writes**. `cached_tokens` holds cache reads and is not a part of it. So `input + output + cached` is the legacy total, and `input + output` is what the legacy daily cap counts.
- `usage_ledger` has no column for the cost of a model call or for the account. Both are in `legacy_import_usage`, by `ledger_id`. A `NULL` cost means that the legacy gateway had no price. It does not mean zero.
- Accounts arrive disabled and without credentials. OAuth accounts get the official SDK and CLI track.

### After the import

1. Run the last import when the legacy gateway has stopped and has written its buffered usage rows. Use the full ledger and `--allow-reconcile-delete`, so late corrections arrive too.
2. Sign in to each account on `agent-gateway`, and enable it.
3. Check `app_settings_not_imported` in the report: `agent-gateway` has no per-app provider, account pin, pool route, reserve or default project. A warning names each app that loses a pin, a route, a reserve or a default project. Nothing enforces them any more, so decide on each app before you issue its token.
4. Issue a token for each app. A legacy token cannot work, because the two gateways hash tokens in different ways:

   ```sh
   printf 'header = "Authorization: Bearer %s"\n' "$GATEWAY_ADMIN_TOKEN" |
     curl --config - -X PUT "$GATEWAY/v1/admin/apps/<app>" -d '{"rotate": true, "overlap_secs": 0}'
   ```

   `curl` reads the admin token from standard input, because other users of the host can see command line arguments. `printf` is a part of the shell, so it does not show the token either.

To undo an import of usage rows:

```sql
BEGIN;
DELETE FROM usage_ledger WHERE id IN (SELECT ledger_id FROM legacy_import_usage);
DELETE FROM legacy_import_usage;
COMMIT;
```

## Parity

```sh
# The recorded suite, against the code of this build.
agent-gateway-migrate parity

# The same, plus a comparison of two running gateways.
agent-gateway-migrate parity --legacy-url http://legacy:8080 --candidate-url http://candidate:8080
```

The recorded suite runs the real router, guard and importer in process. It compares them with [`fixtures/parity/scenarios.json`](fixtures/parity/scenarios.json), which records what the legacy gateway does. Use `--fixtures <file>` for another one. A difference between the gateways fails its gate, unless the file declares it with a reason. The report lists the declared differences.

A gate is `UNSUPPORTED` when `agent-gateway` has nothing to compare yet. That is not a pass: `passed` is `false` and the exit code is 3.

| Gate | Checks |
|---|---|
| `health_readiness` | `/healthz` and `/readyz`, while serving and while draining |
| `guard_direct_http` | OAuth credentials are refused on direct HTTP |
| `guard_oauth_track` | Paid API keys are refused on the official SDK and CLI track |
| `route_selection` | The imported apps, accounts and pools, on the only track the guard allows. Which account serves an app is `UNSUPPORTED`: accounts arrive disabled, and an app has no column for its provider, pin or pool route |
| `app_auth`, `token_rotation` | App tokens, the overlap of a rotation, and the first token of an imported app |
| `usage_attribution` | Totals by app and project, and the attribution headers |
| `metrics` | Every metric, and the counterpart of each legacy metric |
| `live_probes`, `live_app_auth`, `live_metrics`, `live_version` | The same questions for the two URLs |

The live gates send no credentials and no model request that a gateway may accept. The legacy gateway gets `GET` requests only. Use internal addresses, because a public host can hide `/metrics`.

`live_app_auth` sends requests without a valid token to `/v1/messages` and `/v1/admin/apps`, and expects 401. A route that the build does not have (404), or that is off because the gateway has no admin token (503), is `UNSUPPORTED`.

The URLs must not have credentials, a query or a fragment. The hosts of model providers and of their logins are refused, because one probe sends a made-up token in the shape of an OAuth token. An answer of `/v1/meta` may have 64 KiB, and one of `/metrics` 1 MiB. A longer one fails its gate.

The report ends with what it does not cover. Read that list before a cutover.

## Direct-to-S3 / HoardDB Parquet Backfill and Parity

To backfill historical usage and transcripts directly into Hive-partitioned S3 Parquet without writing historical usage rows or `BYTEA` blobs to Postgres, use the S3 target flags (for `usage-s3` and `verify-usage-parity`, `GATEWAY_S3_*` environment variables are also read; for `transcripts`, pass `--target-s3` or an explicit `--s3-*` flag so ambient `GATEWAY_S3_*` variables never override `--target-pg-url`):

```sh
# 1. Dry-run historical usage backfill from an export directory
agent-gateway-migrate usage-s3 \
  --source-dir ./export \
  --s3-endpoint https://s3.us-east-1.amazonaws.com \
  --s3-bucket my-gateway-archive \
  --s3-prefix agent-gateway

# 2. Apply backfill (idempotent: deterministic ledger_id + deterministic part filenames)
agent-gateway-migrate usage-s3 --source-dir ./export --s3-bucket my-gateway-archive --apply

# 3. Verify legacy totals match deduplicated S3 Parquet (`usage_ledger_deduped` semantics, grouped by ICT day)
agent-gateway-migrate verify-usage-parity --source-dir ./export --s3-bucket my-gateway-archive

# 4. Backfill NDJSON transcripts directly to S3 Parquet + content-addressed FastCDC chunks
agent-gateway-migrate transcripts \
  --input ./legacy_transcripts.ndjson \
  --source-gateway legacy-gw \
  --s3-bucket my-gateway-archive \
  --apply
```

Credentials are read only from environment variables (`GATEWAY_S3_ACCESS_KEY_ID` / `AWS_ACCESS_KEY_ID`, `GATEWAY_S3_SECRET_ACCESS_KEY` / `AWS_SECRET_ACCESS_KEY`, optional `GATEWAY_S3_SESSION_TOKEN`).

For reporting parity in Athena, Trino, DuckDB, or HoardDB, load [`spec/sql/hoarddb_athena_tables.sql`](../../../spec/sql/hoarddb_athena_tables.sql), which defines:

- `usage_ledger_deduped` and `transcript_records_deduped` (deduplication views)
- `usage_daily_by_project` (daily rollups by project, app, provider, model)
- `usage_daily_by_app` (daily rollups by app and provider)
- `usage_by_session` (session-level drill-down summary)
- `usage_unattributed_summary` (daily breakdown where `project IS NULL`)

### Operational notes

- **Memory sizing:** `usage-s3` and `verify-usage-parity` hold active legacy rows and deduplicated Parquet candidates in memory. Size host/pod memory for the export batch, or split large historical backfills by date range (when splitting, use a dedicated `--s3-prefix` per split for per-split parity checks, or run `verify-usage-parity` against the full combined export when sharing a prefix).
- **Prefix isolation for parity:** `verify-usage-parity` scans the entire `<prefix>/usage/` subtree. Run it before live gateway traffic shares the same prefix, or backfill into a dedicated prefix.
- **Re-importing mutated exports:** Part filenames hash the encoded Parquet content and mapping version so corrected mappings never silently collide with stale parts. After changing an export or mapping, remove stale `part-import-*.parquet` objects under the affected partition prefix before running parity.
