# gateway-migrate

`agent-gateway-migrate` moves the data of a legacy gateway to `agent-gateway`, and checks that both gateways give their clients the same contract.

Each command prints its report as JSON on standard output and as text on standard error.

| Exit code | Meaning |
|---|---|
| 0 | Every row was accepted, or every parity gate passed |
| 1 | A row was rejected, a gate failed, or the command failed |
| 2 | The arguments are wrong |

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

The importer always uses TLS. For a private certificate authority, use `--pg-ca-file`. `sslmode=disable` works for a local server only, unless you add `--allow-insecure-plaintext-db`.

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

Do not use `COPY`, because it doubles backslashes. Do not filter the rows: the importer needs the superseded ones to find out what to remove.

The legacy database encrypts its registries, so an import from Postgres needs `--identities-dir` for accounts and pools.

### What a repeated run does

The legacy ledger has no primary key, and the legacy gateway corrects prices, projects and history after it writes a row. So the importer compares whole rows. For each time in the source, it makes the imported rows equal to the source rows:

- Equal rows stay as they are. True duplicates are all kept.
- A corrected row replaces the old one.
- A row that the legacy ledger no longer counts is removed.
- A time that the source no longer has is left alone, so a partial export never deletes data.

One transaction holds the whole import. The importer reads every row back and compares the totals before it commits. A rejected row stops the commit, unless you add `--skip-rejected`.

Apps, pools and accounts that someone changed or removed on `agent-gateway` are never written again. Token hashes, credentials and cooldowns are never changed.

### Mapping

The report lists every column. These points need attention:

- `usage_ledger.input_tokens` holds uncached input **and cache writes**. `cached_tokens` holds cache reads and is not a part of it. So `input + output + cached` is the legacy total, and `input + output` is what the legacy daily cap counts.
- `usage_ledger` has no column for the cost of a model call or for the account. Both are in `legacy_import_usage`, by `ledger_id`. A `NULL` cost means that the legacy gateway had no price. It does not mean zero.
- Accounts arrive disabled and without credentials. OAuth accounts get the official SDK and CLI track.

### After the import

1. Run the last import when the legacy gateway has stopped and has written its buffered usage rows.
2. Sign in to each account on `agent-gateway`, and enable it.
3. Check `app_settings_not_imported` in the report: `agent-gateway` has no per-app provider, account pin, reserve or default project.
4. Issue a token for each app. A legacy token cannot work, because the two gateways hash tokens in different ways:

   ```sh
   curl -X PUT "$GATEWAY/v1/admin/apps/<app>" -H "Authorization: Bearer $GATEWAY_ADMIN_TOKEN" \
     -d '{"rotate": true, "overlap_secs": 0}'
   ```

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

| Gate | Checks |
|---|---|
| `health_readiness` | `/healthz` and `/readyz`, while serving and while draining |
| `guard_direct_http` | OAuth credentials are refused on direct HTTP |
| `guard_oauth_track` | Paid API keys are refused on the official SDK and CLI track |
| `route_selection` | Each app reaches the same accounts, on the only track the guard allows |
| `app_auth`, `token_rotation` | App tokens, the overlap of a rotation, and the first token of an imported app |
| `usage_attribution` | Totals by app and project, and the attribution headers |
| `metrics` | Every metric, and the counterpart of each legacy metric |
| `live_probes`, `live_app_auth`, `live_metrics`, `live_version` | The same questions for the two URLs |

The live gates send no credentials and no model request that a gateway may accept. The legacy gateway gets `GET` requests only. Use internal addresses, because a public host can hide `/metrics`.

The report ends with what it does not cover. Read that list before a cutover.
