# Workers 2026 migration

This branch migrates the runtime from Cloudflare Pages Functions to a Cloudflare Workers module with Static Assets.

## What changed

- Added `wrangler.jsonc` with a Workers entrypoint and Static Assets binding.
- Added `src/index.ts`, preserving the existing DNS wire-format implementation and routing behavior. It has since been split; see [Source layout](#source-layout-v24).
- Added `public/index.html` as the static asset entrypoint.
- Added `package.json` for Wrangler/TypeScript tooling.
- Added Worker environment controls for upstreams, DoH token, debug mode, query-type blocking and selective ECS.
- Updated CI to Node 24 and current checkout/setup-node actions.

## Source layout (v2.4)

`src/` compiles with TypeScript `strict`.

| File | Contents |
| --- | --- |
| `index.ts` | Entry point: routing and access tokens |
| `config.ts` | Every variable the Worker reads (`Env`), its default, and the timeout/size limits |
| `state.ts` | What one isolate remembers between requests |
| `doh.ts` | `/dns-query`: request checks, local policy, response headers |
| `resolver.ts` | Upstream requests: Gateway, circuit breaker, fail-open, ECS, geo-bypass |
| `dns-wire.ts` | Reading and building DNS messages |
| `dns-rewrite.ts` | EDNS Client Subnet and redirect rewriting |
| `routes.ts` | `/health`, `/debug`, `/apple` |
| `gateway-mode.ts`, `gateway-circuit.ts` | Gateway settings checks, token comparison, circuit breaker |
| `rules-engine.ts`, `rules-binary-format.ts`, `bundled-rules.ts` | Rule snapshots from R2 and the lists bundled with the Worker |

Mutable state belongs in `IsolateState`, which `index.ts` creates and passes on. The tests simulate a new isolate by importing `index.ts` again, and that does not reset variables in other modules.

## Security defaults

- No personal Cloudflare Gateway URL is embedded in the Worker.
- `DOH_TOKEN` remains optional, but production deployments should set it.
- `DEBUG_ENABLED` is disabled by default.
- `BLOCK_AAAA` and `BLOCK_HTTPS` remain false so IPv6/HTTPS DNS records are not disabled by default.
- `ECS_MODE=selective` only injects ECS for domains listed in `ECS_ALLOWLIST`; `ECS_MODE=off` disables ECS.

## ECS upstream routing

Selective ECS now uses a dedicated upstream path:

- Non-ECS queries: `UPSTREAM_PRIMARY` → `UPSTREAM_FALLBACK`.
- ECS-eligible queries: `UPSTREAM_ECS` → `UPSTREAM_ECS_FALLBACK`.
- Defaults are Google Public DNS and Quad9's ECS-enabled `dns11` endpoint for the ECS path.
- The default allowlist contains major CDN suffixes; deployments can replace it with `ECS_ALLOWLIST`.

This separation is intentional. Cloudflare 1.1.1.1 does not send ECS, while Quad9 documents `dns11.quad9.net` as its ECS-enabled service.

## Binary rules Phase 2

The branch now contains:

- `src/rules-engine.ts`: zero-copy binary lookup with longest-suffix precedence.
- `scripts/compile-rules.mjs`: deterministic compiler, ALLOW-over-BLOCK conflict resolution, SHA-256 immutable filenames, and critical-domain canaries.
- CI executes the compiler as a quality gate.
- Phase 3 adds an atomic R2 publisher using immutable SHA-256 object names and a pinned five-version history ring.
- `compiled/latest.json` is written last and acts as the single Worker snapshot pointer.

### R2 runtime state

The `RULES_BUCKET` binding changes the AD-block path from the legacy text lists to `RuleSnapshotManager`. A configured but empty bucket is therefore **not** the same as an absent binding: the Worker enters a 60-second negative cooldown and returns `PASS` until a valid `compiled/latest.json` is published. This is an intentional fail-open availability trade-off for first initialization.

The Worker never compiles the large text lists. It loads the immutable binary only after validating the manifest key, SHA-256 digest and binary format, then atomically swaps the active in-memory snapshot. A failed refresh keeps the previous valid snapshot.

### Sharded rules (v2.2)

Loading the 9.8 MB binary into each new isolate cost more than the 10 ms CPU that Workers Free allows, even when it came from the Cache API. The compiler now also writes `shards-{sha}.bin`: a 2.6 KB index followed by 64 EDNS-v1 tables. A rule goes to the table chosen by a hash of its last two labels, so every rule that can match a name is in the same table. A new isolate reads the index and one table with R2 range reads and caches each part separately.

- `latest.json` gains `shardIndexSha256`. It covers the index, and the index holds the SHA-256 of every table.
- `rules-{sha}.bin` is still published. Entries without `shardIndexSha256`, and Workers older than v2.2, load it as before, so rolling back either the Worker or the rules keeps working.
- After a rule update, an isolate answers from the previous table until the new one is read in the background.

### Phase 3 publish safety

The publisher uses the R2 S3-compatible API with bucket-scoped Object Read & Write credentials. The release order is:

1. Upload `rules-{sha}.bin`, `shards-{sha}.bin` and `stats-{sha}.json`.
2. HEAD the objects and verify exact byte lengths.
3. Write `compiled/latest.json` last.
4. Read the pointer back and verify the published SHA/key.
5. Retain exactly five unique SHA entries from the explicit history ring.
6. Delete only unpinned `rules-{sha}.bin`, `shards-{sha}.bin` and `stats-{sha}.json` objects.

Retention is deliberately **not** based on `LastModified`, because a revert can reuse an old content SHA. The SHA pinned in `latest.json.history` is the source of truth for rollback retention. R2 Lifecycle is not used for these compiled artifacts.

The publisher workflow is serialized with GitHub Actions concurrency and uses `contents: read` only. Dry-run mode compiles and validates the artifact without writing to R2.

## Deliberately not included yet

The blocklist storage migration from Git-tracked text files to R2/KV is a separate step. The current rule update workflow remains the source of truth until the R2/KV compiler and rollback mechanism are tested. This avoids replacing a working data pipeline with an untested cron job.

## Deployment

Before production cutover:

1. Create the Worker from this branch with Wrangler/Workers Builds.
2. Set `UPSTREAM_PRIMARY`, `UPSTREAM_FALLBACK`, `UPSTREAM_GEO_BYPASS` and `DOH_TOKEN` as secrets/variables.
3. Set `ECS_MODE=selective` and populate `ECS_ALLOWLIST` only with domains that genuinely need client-subnet based CDN steering.
4. Verify `/dns-query/<token>`, Apple profile generation and normal web browsing.
5. Keep the Pages deployment available until the Worker passes the production test matrix.
