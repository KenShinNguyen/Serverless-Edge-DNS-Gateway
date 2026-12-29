# 🛡️ Serverless Edge DNS Gateway
[English](README.md) | [Tiếng Việt](README_VN.md)

A DNS-over-HTTPS (DoH) resolver on **Cloudflare Workers** (Free plan). It blocks ads and trackers at the edge with a binary rule snapshot stored in R2, then forwards queries to Cloudflare Gateway (a second, security-filtering layer) or to public resolvers.

---

## ⚡ Features

*   **Runs on the Free plan**: Workers Free allows 100,000 requests/day and 10 ms CPU per request. Every DoH query is one request, so set `DOH_TOKEN` to keep strangers from spending your quota.
*   **Edge ad blocking**: ~400k domains from HaGeZi Pro, AdGuard DNS, HostsVN, PhishTank + OpenPhish, URLHaus, a Mullvad DoH privacy fork and more (sources in [rules/sources/](rules/sources)). GitHub Actions rebuilds every 6 hours, compiles to a binary and publishes it to R2; the Worker picks up a new snapshot within 5 minutes.
*   **Wildcard matching, per-level allowlist precedence**: an entry blocks the domain and everything under it; the more specific entry always wins.
*   **Gateway-required mode** (`GATEWAY_REQUIRED=true`) routes domains in `rules/mullvad_upstream.txt` through Gateway. Geo-bypass applies only when this mode is off. See the NextDNS and fail-open exceptions below.
*   **Selective ECS (RFC 7871)**: client subnet (`/24`, `/48`) is added only for CDNs in `ECS_ALLOWLIST`, through a dedicated ECS-capable upstream.
*   **Per-domain NextDNS routing**: send YouTube/Reddit (or your own list) to a NextDNS profile.
*   **Geo-bypass, private-TLD blocking, CNAME redirects, early query-type filtering** (`ANY`, `AAAA`, `PTR`, `HTTPS`).
*   **Apple `.mobileconfig`** (iOS, macOS 26) and a static landing page.
*   **Cold starts**: DNS requests wait up to 1 second for the first R2 snapshot. While it loads in the background, only the bundled fallback list applies to ad blocking at the edge. The configured upstream routing still applies. New snapshots include a copy of the shard index in `latest.json`. With empty caches, the first lookup reads the manifest and one shard (about 130 KB) in two R2 requests. Older snapshots with a separate index still work. If that shard cannot be read within the same 1 second, the fallback list covers the query. The edge cache also keeps `latest.json` for 60 seconds, so another new isolate in the same data center can skip that R2 read. It checks R2 again after 60 seconds, so updates and rollbacks still arrive within 5 minutes. With `GATEWAY_REQUIRED=true`, a query that has to wait for its rules is sent to Gateway at the same time. If the rules then block the name, the Gateway answer is dropped. A few names blocked at the edge can therefore appear in your Gateway logs.
*   **TTL-based caching**: `Cache-Control` follows the smallest record TTL (RFC 8484 §5.1, SOA MINIMUM included for negative answers, capped at 1 hour) so clients reuse answers.

---

## 🚀 Deployment

Every dashboard and GitHub step (R2 bucket, Gateway location, tokens, secrets) is in **[docs/SETUP_WORKERS.md](docs/SETUP_WORKERS.md)**. Once configured, each push to the default branch is type-checked, tested and deployed by [Deploy Worker](.github/workflows/deploy-worker.yml).

---

## ⚙️ Configuration

Plain variables live in the `vars` block of [wrangler.jsonc](wrangler.jsonc) — that is the source of truth, because every `wrangler deploy` overwrites variables set by hand in the dashboard. Secrets are set with `npx wrangler secret put <NAME>`.

| Variable | Code default | Notes |
| :--- | :--- | :--- |
| `UPSTREAM_PRIMARY` | `https://cloudflare-dns.com/dns-query` | **Secret.** In Gateway mode it must be `https://<slug>.cloudflare-gateway.com/dns-query`. |
| `UPSTREAM_FALLBACK` | `https://dns.quad9.net/dns-query` | In Gateway mode it is used only if it is also a Gateway location. |
| `GATEWAY_REQUIRED` | `true` (wrangler) | Ordinary queries go only through Gateway, never a public resolver. Two deliberate exceptions: `NEXTDNS_DOMAINS` go to NextDNS, and with `GATEWAY_FAIL_OPEN=true` a failing Gateway hands over to the fail-open resolver. |
| `GATEWAY_CIRCUIT_BREAKER` | `true` (wrangler) | In required Gateway mode, skip a location for 10 seconds after three consecutive transport errors or HTTP 408/429/5xx within 30 seconds. DNS replies (including SERVFAIL) do not count. Set to `false` to disable. |
| `GATEWAY_FAIL_OPEN` | `true` (wrangler) | Only retry transport failures, HTTP 408/429/5xx and plain or network-only SERVFAIL. Preserve policy replies. After all Gateway locations fail, use only the NextDNS profile in the Worker/Pages secret `GATEWAY_FAIL_OPEN_UPSTREAM`. Unset/invalid profile or `false`: return SERVFAIL; no public fallback. Every forwarded answer carries `X-Upstream` (`Gateway`, `Gateway-Fallback`, `NextDNS-FailOpen`, `Gateway-Failed`, ...); each fail-open is logged as `gateway_fail_open` with the reason per location. The CI health check fails if the Worker answers through fail-open. |
| `UPSTREAM_ECS` / `UPSTREAM_ECS_FALLBACK` | Google / `dns11.quad9.net` | Upstreams for ECS-eligible domains. |
| `ECS_MODE` | `selective` | `selective` \| `off`. |
| `ECS_ALLOWLIST` | major CDNs | Comma-separated suffixes. |
| `UPSTREAM_GEO_BYPASS` | `dns10.quad9.net` | Non-ECS resolver used when the answer is loopback. Off in Gateway mode. |
| `GEO_BYPASS_MODE` | `allowlist` | `allowlist` \| `disabled` \| `legacy-loopback`. |
| `UPSTREAM_NEXTDNS` | *(empty, off)* | **Secret.** `https://dns.nextdns.io/<id>`. |
| `NEXTDNS_DOMAINS` | YouTube + Reddit | Domains sent to NextDNS. If NextDNS is unreachable or returns a plain or network-only SERVFAIL, the query takes the normal path, without the profile's filtering. |
| `DOH_TOKEN` | *(empty)* | **Secret.** When set, every route needs the token in the path: `/dns-query/<token>`, `/apple/<token>`, `/debug/<token>`. |
| `DOH_ACCESS_TOKEN` | *(empty)* | **Secret.** Bearer token for `/health`, `/metrics` and `/dns-query` (used by the CI health check). Set it to a different value from `DOH_TOKEN`: if only this one is set, it is also the path token on every device. |
| `BLOCK_ANY` / `BLOCK_AAAA` / `BLOCK_PTR` / `BLOCK_HTTPS` | `true` / `false` / `false` / `false` | Answer NODATA at the edge. This saves upstream queries, not Workers quota: a query that reached the Worker already counts. `BLOCK_HTTPS` also drops DNS-delivered HTTP/3/ECH hints. |
| `BLOCK_PRIVATE_TLD` | `true` | NXDOMAIN for `.lan`, `.home`, `.internal`. |
| `CORS_ORIGIN` | *(empty)* | Only needed when a website calls the endpoint from JavaScript. |
| *(fixed)* | 2 s / upstream, 4.5 s / query, ≤ 4 KB, 1 question | Time and size limits; out of time → SERVFAIL, malformed → 400/413, wrong `Content-Type` → 415, Opcode other than QUERY → NOTIMP. |
| `DEBUG_ENABLED` | *(empty)* | `true` enables `/debug`. |

> [!WARNING]
> **Never commit a Gateway URL or NextDNS ID.** The repo is public; anyone who forks it would share your account. If one leaks into git history, create a new location/profile and delete the old one.

---

## 🛠 Rules

| File | Edited by | Role |
| :--- | :--- | :--- |
| [rules/sources/*.txt](rules/sources) | You | Source URLs, grouped. Which groups feed the edge, Gateway and allowlist is set in [config.env](config.env). |
| [rules/custom_allowlists.txt](rules/custom_allowlists.txt) | You | Your own allowlist. Edit this to unblock permanently. |
| [rules/critical_domains.txt](rules/critical_domains.txt) | You | Domains that must never be blocked (banks, public services, Apple, Microsoft, Google…). It is only a check and does not unblock anything. |
| `rules/blocklists.txt`, `rules/allowlists.txt` | Workflow | Generated — do not edit. Allowlist = your list + AdGuard's banks list; allowlisted domains are removed from the blocklist. |
| `rules/private_tlds.txt`, `rules/redirect_rules.txt`, `rules/mullvad_upstream.txt` | You | Keep in sync with [src/bundled-rules.ts](src/bundled-rules.ts) — the Worker uses the bundled copy. |

[update_lists.sh](update_lists.sh) keeps a last known good copy per block feed URL in `.cache/feeds`. On download failure, zero extracted domains, a drop above 20% or growth above 50% (of at least 1,000 domains), the workflow warns and reuses a SHA-256 checked copy **under 24 hours old**. Other feeds can still update. HTTP 304 renews the verification timestamp. Fallback use never renews it.

- Set the GitHub Actions variable `LKG_MAX_AGE_HOURS` in whole hours, or use `0` to disable fallback. The manual `max_drop_percent` applies to each feed and the combined list.
- A feed that suddenly grows stays on its old copy for up to 24 hours, then the workflow fails. If you have checked the feed and it is right, run once by hand with a higher `max_growth_percent`. Growth of the combined list above 10% only raises a warning.
- If a feed blocks a domain in `rules/critical_domains.txt`, the update stops, the live list stays as it is, and the error names the rule and the feed. If the feed is wrong, add the domain to `rules/custom_allowlists.txt`.
- The summary page of each Update DNS Blocklists run has a table per feed: status, domain count, change, and the domains only that feed blocks (they would be unblocked without it).
- Updates stop if a required fallback is missing, corrupt or expired, all block feeds fail, or an allowlist download fails. A first run or cache eviction requires all sources to succeed.
- The combined list must still meet the 50,000 domain minimum (`MIN_DOMAINS`), drop limit and 25 MiB size cap. GitHub Actions saves the cache only on job success. The age on `/health` covers the combined snapshot. See Update DNS Blocklists warnings for individual fallback ages.

Rule flow: `Update DNS Blocklists` (every 6 h) → commit → dispatch `Compile and Publish Rules to R2` → `compiled/latest.json` points at `rules-<sha256>.bin` → the Worker loads it and verifies its SHA-256 first. Roll back by running the R2 workflow with `action=rollback`.

---

## 🧱 Layer 2: Cloudflare Gateway

```
Device ──DoH──▶ Worker (layer 1: ads/tracking, ECS, NextDNS)
                  │
                  ▼
        Cloudflare Gateway (layer 2: HaGeZi TIF mini, Phishing Army, ShadowWhisperer Malware, Stalkerware Indicators via CGPS
                  │          + Zero Trust Security Categories)
                  ▼
             Internet DNS
```

[Update Gateway Security Lists](.github/workflows/Update_Gateway_Security_Lists.yml) uses [CGPS](https://github.com/mrrfv/cloudflare-gateway-pihole-scripts) (pinned commit) to push the `threat-intel` group to Gateway, minus the same allowlist as layer 1. It runs daily as a check and writes to Gateway only on a manual `apply` run or when the Actions variable `GATEWAY_AUTO_APPLY=true`. Before applying, [scripts/gateway_quota.py](scripts/gateway_quota.py) checks existing lists and enforces the lower of 300,000 entries and the configured `CLOUDFLARE_LIST_ITEM_LIMIT`.

Gateway sync stops if the final domain count drops by more than 20% from the live CGPS lists. Actions warns at 80%, 90% and 95% of domain or list capacity. Set `PAGES_HEALTHCHECK_ENDPOINT` to check standby Pages daily. [Setup and recovery](docs/SETUP_WORKERS.md).

> [!WARNING]
> If another CGPS instance runs on the same account, the two overwrite each other's lists. In that case use the built-in Security Categories (free, outside the quota) instead. Keep Gateway's default block response (`0.0.0.0`), not `127.0.0.1`.

---

## 📱 Device setup

*   **Apple (iOS / macOS)**: open `https://<worker>/apple/<token>` in Safari, download the profile and install it in Settings.
*   **Browsers**: Settings → Security → Secure DNS → Custom → `https://<worker>/dns-query/<token>`.
*   **Android**: Private DNS only speaks DoT, so use a DoH-capable app (Intra, RethinkDNS…) with the URL above.

---

## 🔎 Endpoints

| Endpoint | Description |
| :--- | :--- |
| `/dns-query` | RFC 8484 DoH, `POST` (`application/dns-message`) or `GET` (`?dns=<base64url>`). Malformed queries get `400` before any upstream request. |
| `/health` | JSON status of the R2 snapshot and Gateway config; `503` until ready. Needs the Bearer token when `DOH_ACCESS_TOKEN` is set. |
| `/apple` | `.mobileconfig` profile, token embedded. |
| `/debug` | Masked config and snapshot state (requires `DEBUG_ENABLED=true`). |
| `/dashboard` | [DNS monitoring](docs/MONITORING.md) in Vietnamese. Enter the health-check Bearer token. No token is saved to browser storage. |
| `/metrics?minutes=60` | Private JSON for this isolate, 15 or 60 minute buckets. Requires a Bearer token even when the DoH endpoint is public. Add `&scope=global` for [optional Analytics Engine reports](docs/MONITORING.md) across isolates. |

### Reading `/health`

- `rules_status` is `uninitialized`, `ready`, `stale` or `degraded`. A failed refresh leaves the verified snapshot active with status `stale`. The Worker can still report `ready: true`.
- `snapshot_age_seconds` measures time since the snapshot's `generatedAt`. `snapshot_overdue` becomes true at 24 hours. Both are null when age is unknown. Each run of `healthcheck.py` that checks Worker health warns in GitHub Actions if the snapshot is overdue or stale.
- `last_reload_success` records the latest successful load or revalidation in UTC, even when the hash stays the same. `last_reload_error` is a safe error code that clears on recovery. Background refresh results may appear on the next request.
- `rules_count` is the number of rules in the active snapshot. `rules_shards_loaded` is how many of its 64 shards this isolate holds, or `null` when it loaded the whole binary (snapshots published before v2.2).
- `rules_cache` counts rule index, shard and binary lookups per isolate. `hits` are validated cache reads, `misses` are absent entries, `read_errors` include invalid entries, and `write_errors` track failed writes. The Worker checks the embedded index against its SHA-256 digest and falls back to the separate index if needed. It reuses loaded shards with unchanged digests after a refresh. In-memory reads and embedded indexes skip the Cache API counters.
- `gateway_circuits.primary` and `.fallback` show per-isolate state, failures, skipped attempts and retry delay in milliseconds. A disabled or unconfigured location reports `null`. A `closed` circuit accepts requests. An `open` circuit skips the location. In `half_open`, the next request probes it while other requests follow the configured fallback order. A failed probe restarts the cooldown. Without a usable Gateway or authorized fail-open profile, the Worker returns SERVFAIL immediately.
- `gateway_fail_open_count` counts responses received from the fallback resolver after Gateway failure. This counter and the refresh history are local to the responding Worker isolate and reset on cold start.

---

## 🧪 Development & testing

```bash
npm ci
npm run typecheck
npm test               # node --test, no Cloudflare needed
npm run test:integration  # compile rules, bundle and test the Worker with local R2 and a mock Gateway
npm run compile-rules  # compile rules/*.txt into dist/rules/*.bin
npm run benchmark-rules  # Linux, after compile-rules. Compare local workerd CPU and wall time (p50/p95) for whole, sharded and inline index loads with a warm edge cache.
npm run deploy:dry     # wrangler deploy --dry-run
```

CI ([ci.yml](.github/workflows/ci.yml)) runs these on every PR, plus `shellcheck` and rule-file format checks.
