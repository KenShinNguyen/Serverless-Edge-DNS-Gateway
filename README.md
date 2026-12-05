# 🛡️ Serverless Edge DNS Gateway
[English](README.md) | [Tiếng Việt](README_VN.md)

A secure, high-performance DNS-over-HTTPS (DoH) proxy running on Cloudflare's global Edge via Pages Functions. Optimized for speed, geographic accuracy (ECS), and professional adblocking.

<p align="center">
  <img src="https://img.bibica.net/0Biaw3bp.webp" alt="ECS">
</p>

<p align="center">
  <a href="https://www.youtube.com/watch?v=GRUVWBHA360">
    <img src="https://img.youtube.com/vi/GRUVWBHA360/maxresdefault.jpg" alt="Watch on YouTube">
  </a>
</p>

---

## ⚡ Key Features

*   **100% Free Usage**: Fully hosted on the Cloudflare Pages Free Tier with a limit of 100,000 requests per day. Given an average consumption of 200 – 4,000 requests per device daily, a single account can comfortably support 10 – 20 devices (or even 100 – 200 devices with casual usage).
*   **Custom Domain Scaling**: Attach your own domain for a professional, short DNS endpoint. You can spread usage across multiple Cloudflare accounts to multiply your quota (100k per account) while keeping your custom domains.
*   **Smart Adblocking**: Local filtering using professional lists (AdGuard, hostsVN, HaGeZi, etc.), automatically updated **every 6 hours**.
*   **ECS Geo-Optimization (RFC 7871)**: Injects EDNS Client Subnet (IPv4 `/24`, IPv6 `/48`) to ensure CDNs (Akamai, CloudFront, Fastly, BunnyCDN, Gcore) resolve you to the nearest servers.
*   **Sequential Failover Reliability**: 
    *   **Primary/Fallback**: Tries primary DoH endpoint first, with automatic failover to a backup endpoint if it fails.
    *   **Geo-Bypass**: Automatically detects geo-blocked results (127.0.0.1) and re-resolves via **Quad9 DNS**.
*   **Early Response Filtering**: Drops unnecessary query types (`ANY`, `AAAA`, `PTR`, `HTTPS`) at the edge to save resources and improve speed.
*   **Private TLD Shield**: Prevents local/internal domain leaks (e.g., `.local`, `.lan`, router logins) by returning `NXDOMAIN` instantly.
*   **DNS Redirection (CNAME Injection)**: Redirects domain A to domain B using a CNAME record. This allows forcing a specific CDN chain or overriding resolution (e.g., Bilibili, TikTok, Medium).
*   **Zero-App Setup**: Native Apple `.mobileconfig` generation and a clean, responsive landing page included.

---

## 🚀 Deployment

### 1. Fork & Setup Actions
1. [Fork this project](../../fork) to your GitHub account.
2. Go to the **Actions** tab in your forked repository and click **I understand my workflows, go ahead and enable them**.
3. Manually select and **Enable** the following workflows: `Update DNS Blocklists` and `Delete old workflow runs`.

### 2. Deploy to Cloudflare Pages
1. Go to [Workers & Pages > Create application > Connect to Git](https://dash.cloudflare.com/?to=/:account/pages/new/provider/github).
2. Connect your GitHub and select the forked repository.
3. **Build Settings**: Leave everything as **default** (no changes needed).
4. Click **Save and Deploy**.

---

## ⚙️ Configuration (`functions/[[path]].js`)

Detailed settings are managed at the top of the [functions/[[path]].js](functions/%5B%5Bpath%5D%5D.js) file.

### Resolvers & Upstreams
Set `UPSTREAM_PRIMARY` and `UPSTREAM_FALLBACK` to your own HTTPS DoH URLs in the Pages project settings to use your Cloudflare Gateway policies. Store private location URLs as secrets, then redeploy. The defaults are public resolvers, so a fresh fork resolves correctly before you configure anything.

> [!WARNING]
> **Never commit a personal Gateway location URL to this repository.** It is public, so every fork inherits the hardcoded upstream and routes *its* DNS traffic through *your* Zero Trust account, where it also lands in your Gateway logs. If one ever leaks into git history, rotate it: create a new DNS location, update the Pages variable, then delete the old location.

| Setting | Default | Purpose |
| --- | --- | --- |
| `UPSTREAM_PRIMARY` | `https://cloudflare-dns.com/dns-query` | Primary resolver. Set this to your Gateway location to enforce your DNS policies. |
| `UPSTREAM_FALLBACK` | `https://dns.google/dns-query` | Used when the primary fails; a different provider, so failover is meaningful. |
| `UPSTREAM_GEO_BYPASS`| `dns.quad9.net` | Used when upstream returns loopback (127.0.0.1). |

### Access and tokens

By default, clients can use the public `/dns-query` endpoint. For private access, set a Pages secret named `DOH_ACCESS_TOKEN` to a long random URL-safe string and redeploy. Clients that support headers can send `Authorization: Bearer <token>`. For clients that only accept a URL, use `/dns-query/<token>`. Apple users can download the matching profile at `/apple/<token>`. The URL and profile contain the credential, so keep them out of shared logs and screenshots.

The bundled GitHub Actions workflows use GitHub’s automatic token. Only the optional cron Worker needs a Cloudflare API token. Configure its `CF_API_TOKEN` secret with **Zone → DNS → Edit** for the intended zone. Set `CF_ZONE_ID`, `CF_RECORD_ID` (an existing CNAME) and `CNAME_TARGETS` (comma- or whitespace-separated hostnames) on that Worker.

### Edge Filtering (Optimization)
| Constant | Default | Description |
| :--- | :--- | :--- |
| `BLOCK_AAAA` | `false` | Forces IPv4 routing by blocking AAAA. |
| `BLOCK_HTTPS` | `false` | Prevents Type 65 lookups (speeds up resolution). |
| `BLOCK_ANY` | `false` | Blocks resource-heavy ANY queries. |
| `BLOCK_PTR` | `false` | Blocks reverse DNS queries. |
| `BLOCK_PRIVATE_TLD` | `true` | Blocks internal/router domains. |
| `ECS_INJECTION_ENABLED` | `true` | Enables ECS Injection (Required for accurate CDN). |

---

## 🛠 Rule Management (`rules/`)

Rules are located in the `rules/` folder. When you modify and commit these files on GitHub, Cloudflare Pages will automatically sync and apply the new configuration.

Detailed rules:

*   **`blocklists.txt`** / **`allowlists.txt`**: Automatically updated **every 6 hours**. `allowlists.txt` is generated from `custom_allowlists.txt` plus the AdGuard bank list; do not edit it by hand.
    *   **Logic**: Entries match the named domain and its subdomains at DNS label boundaries. An allow entry overrides a block for the same query. Private domains still return NXDOMAIN locally.
    *   **Refresh failures**: The gateway keeps the last complete rule set and retries on the first query after one minute. A cold instance returns DNS SERVFAIL until the required lists load. Block, allow and private lists each need at least one entry when enabled.
    *   Generated blocklists include a SHA-256 header for direct lookup in the sorted text. For a hand-maintained blocklist, remove the generated header. Plain lists can be in any order.
    *   **How to configure**: Edit the matching group in [rules/sources/](rules/sources/) to add or remove blocking sources. To unblock a domain, edit `rules/custom_allowlists.txt`.
*   **`private_tlds.txt`**: Add your custom local domains or router URLs here.
*   **`redirect_rules.txt`**: Redirects domain A to domain B using a CNAME record. Perfect for forcing specific CDN results.
    *   **Format**: `source-domain target-domain`
    *   **Example**: `www.bilibili.tv www.bilibili.tv.w.cdngslb.com`
    *   **Effect**: If `www.bilibili.tv` randomly returns multiple CDNs (e.g., GSLB or Akamai), this rule forces it to always use `www.bilibili.tv.w.cdngslb.com`.

---

## 📱 Setup Instructions

### Browsers (Chrome / Edge / Firefox)
1.  Go to **Settings** > **Privacy and Security** > **Security**.
2.  Enable **"Use secure DNS"** and select **"Custom"**.
3.  Paste your endpoint: `https://your-project.pages.dev/dns-query`

### Apple (iOS / macOS)
1.  Open your project URL in **Safari**.
2.  Click **Download Apple Profile** and install via system settings.

### Android (Intra App)
1.  Open Intra > **Configure custom server URL**.
2.  Paste your `/dns-query` endpoint and toggle ON.

---

## 🔎 API & Endpoints

| Endpoint | Description |
| :--- | :--- |
| `/dns-query` | The DoH resolver endpoint. |
| `/debug` | Returns a JSON summary of config, stats, and rule counts. |
| `/apple` | Generates a native Apple `.mobileconfig` profile for iOS/macOS. |

---


## Edge and Cloudflare Gateway synchronization

- Edit feed URLs in `rules/sources/*.txt` and layer assignments in `config.env`. Both layers currently use the Vietnamese malware feed. Edge enforces its 50,000-domain minimum and the 25 MiB Pages asset limit.
- Keep personal exceptions in `rules/custom_allowlists.txt`. Edge combines them with the allowlist feed group into `rules/allowlists.txt`. Gateway reads the same personal file and feed group and removes conflicting entries from the managed list. Independent Cloudflare Malware/Phishing policies have their own ordering and exceptions.
- Scheduled Gateway runs default to preflight. For writes, set Actions secrets `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`, and `GATEWAY_DOH_ENDPOINT`. Set the `HEALTHCHECK_ENDPOINT` variable to the Pages origin and `GATEWAY_CANARY_DOMAIN` to a domain you control with a public A record, outside the Edge blocklist. For authenticated Pages, set the Actions secret `DOH_ACCESS_TOKEN`.
- Set `GATEWAY_REQUIRED=true` in Pages and point `UPSTREAM_PRIMARY` to the Gateway location. Use `UPSTREAM_FALLBACK` only for another Gateway location with the same policy. Dispatch the Gateway workflow with `apply` before setting `GATEWAY_AUTO_APPLY=true`. Disable any fork workflow writing to the same Gateway account.
- CGPS chunks at 1,000 domains per list. Preflight budgets against 100 list slots, including existing lists. The optional `CLOUDFLARE_LIST_ITEM_LIMIT` can lower the domain ceiling.
