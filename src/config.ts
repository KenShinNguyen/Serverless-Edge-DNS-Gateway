// Worker configuration. This is the only place that turns Worker vars and
// secrets into settings: `Env` lists every variable the code reads, and
// `loadConfig` applies defaults and parses values.
import type { GatewayEnv } from './gateway-mode.ts';

export interface Env extends GatewayEnv {
  RULES_BUCKET?: R2Bucket;
  DNS_ANALYTICS?: AnalyticsEngineDataset;
  DNS_ANALYTICS_ACCOUNT_ID?: string;
  DNS_ANALYTICS_READ_TOKEN?: string;
  UPSTREAM_ECS?: string;
  UPSTREAM_ECS_FALLBACK?: string;
  UPSTREAM_GEO_BYPASS?: string;
  UPSTREAM_GEO_BYPASS_FALLBACK?: string;
  UPSTREAM_NEXTDNS?: string;
  NEXTDNS_DOMAINS?: string;
  GEO_BYPASS_MODE?: string;
  GEO_BYPASS_ALLOWLIST?: string;
  ECS_MODE?: string;
  ECS_ALLOWLIST?: string;
  DOH_TOKEN?: string;
  DOH_ACCESS_TOKEN?: string;
  CORS_ORIGIN?: string;
  DEBUG_ENABLED?: string;
  BLOCK_ANY?: string;
  BLOCK_AAAA?: string;
  BLOCK_PTR?: string;
  BLOCK_HTTPS?: string;
  BLOCK_PRIVATE_TLD?: string;
  // Set by deploy-worker.yml, and by Cloudflare Pages.
  GIT_SHA?: string;
  CF_PAGES?: string;
  CF_PAGES_COMMIT_SHA?: string;
}

export interface Config {
  upstreams: {
    primary: string;
    fallback: string;
    ecs: string;
    ecsFallback: string;
    geoBypass: string;
    geoBypassFallback: string;
    // '' turns the per-domain NextDNS route off.
    nextDns: string;
  };
  nextDnsDomains: ReadonlySet<string>;
  geoBypassMode: string; // 'allowlist' | 'disabled' | 'legacy-loopback'
  geoBypassAllowlist: ReadonlySet<string>;
  ecsMode: string; // 'selective' | 'off' | any other value: every domain
  ecsAllowlist: ReadonlySet<string>;
  // When set, every function route requires the token as a path segment:
  // /dns-query/<token>, /apple/<token>, /debug/<token>. Untokened paths return
  // 404. This is a lightweight abuse barrier for the public endpoint, not full
  // authentication.
  dohToken: string;
  // Empty = no CORS headers (default). Browser/OS native DoH does not need
  // CORS; set to '*' only if you really want arbitrary websites to be able to
  // query this endpoint via JS.
  corsOrigin: string;
  debug: boolean;
  // Answer these query types at the edge. This saves upstream queries only: the
  // query has already reached the Worker, so it still counts against the quota.
  blockTypes: { ANY: boolean; AAAA: boolean; PTR: boolean; HTTPS: boolean };
  blockPrivateTld: boolean;
}

// Thời gian chờ tối đa cho MỘT upstream, và cho TOÀN BỘ một truy vấn DNS.
// Các upstream được thử lần lượt (Gateway chính → Gateway phụ → fail-open), nên
// không có trần tổng thì 3 upstream × 5 s = 15 s — lâu hơn nhiều so với lúc
// client DoH (iOS, trình duyệt) đã bỏ cuộc. Hết ngân sách thì trả SERVFAIL ngay.
export const UPSTREAM_TIMEOUT = 2000;
export const DNS_DEADLINE_MS = 4500;
// Thời gian giữ lại cho hồ sơ NextDNS fail-open: hai Gateway chậm không được
// dùng hết hạn chờ trước khi tới lượt nó.
export const GATEWAY_FAIL_OPEN_RESERVE_MS = 1000;
// RFC 8484 không đặt trần, nhưng một truy vấn DNS thật hiếm khi quá vài trăm
// byte. Chặn sớm để payload rác không tốn CPU phân tích.
export const MAX_QUERY_BYTES = 4096;
// Upper bound on the Cache-Control max-age we advertise, regardless of what an
// upstream claims. Some resolvers hand out multi-day TTLs; honouring those
// would keep a client pinned to a stale answer long after a CDN moved.
export const MAX_RESPONSE_TTL = 3600; // 1 hour
// Locally synthesised answers (blocked, private TLD, blocked QTYPE) have no
// upstream TTL. Short enough that a list change takes effect quickly, long
// enough that a chatty client is not re-asking about the same ad domain.
export const LOCAL_RESPONSE_TTL = 300; // 5 minutes

// Upstreams are meant to be configured per-deployment via environment
// variables (wrangler.jsonc `vars`, or `wrangler secret put` for secrets):
//   UPSTREAM_PRIMARY, UPSTREAM_FALLBACK, UPSTREAM_GEO_BYPASS
// Never commit a personal Cloudflare Gateway URL here — this repo is public,
// and anyone who forks it would route their DNS traffic through your account.
// The defaults below are public resolvers so a fresh fork works out of the box.
// Keep all three DIFFERENT: primary/fallback on separate providers so failover
// survives one provider going down, and geo-bypass on a third that does not
// honour ECS. A Cloudflare Gateway endpoint always carries the account slug
// (https://<slug>.cloudflare-gateway.com/dns-query) — the bare apex is not a
// resolver, so it can never be a working default here; set your own slug URL
// through the UPSTREAM_PRIMARY environment variable instead.
const DEFAULT_UPSTREAMS: Config['upstreams'] = {
  primary: 'https://cloudflare-dns.com/dns-query',
  fallback: 'https://dns.quad9.net/dns-query',
  // ECS-capable path is intentionally separate from the privacy-first path.
  // 1.1.1.1 explicitly does not send ECS, while Quad9 exposes a dedicated
  // ECS-enabled endpoint at dns11.quad9.net. Selective ECS must therefore
  // choose its upstream after the domain policy is evaluated.
  ecs: 'https://dns.google/dns-query',
  ecsFallback: 'https://dns11.quad9.net/dns-query',
  geoBypass: 'https://dns10.quad9.net/dns-query',
  geoBypassFallback: 'https://dns.quad9.net/dns-query',
  // Per-domain NextDNS route. Queries for NEXTDNS_DOMAINS and their subdomains
  // go to that NextDNS profile instead of the normal path, so the profile's own
  // blocking applies to them. The URL carries a personal profile ID: set it with
  // `wrangler secret put`, never commit it.
  nextDns: ''
};
const DEFAULT_NEXTDNS_DOMAINS = [
  'youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com',
  'youtubei.googleapis.com', 'youtube-nocookie.com',
  'reddit.com', 'redd.it', 'redditmedia.com', 'redditstatic.com'
];
const DEFAULT_ECS_ALLOWLIST = [
  'akamai.net', 'akamaiedge.net', 'akamaihd.net', 'cloudfront.net',
  'fastly.net', 'cdn77.org', 'b-cdn.net', 'gcore.lu', 'googlevideo.com',
  'fbcdn.net', 'tiktokcdn.com', 'bilivideo.com', 'edgesuite.net',
  'edgekey.net', 'llnwd.net', 'hwcdn.net', 'stackpathcdn.com', 'cdninstagram.com'
];

// Only an https NextDNS endpoint is accepted, so a typo cannot send queries
// to an arbitrary host.
export function isNextDnsLocation(value: string | undefined): value is string {
  if (!value) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' &&
      /(^|\.)nextdns\.io$/.test(url.hostname) &&
      !url.username && !url.password;
  } catch {
    return false;
  }
}

// A list variable replaces the default list; an empty variable keeps it.
function domainSet(value: string | undefined, fallback: readonly string[]): ReadonlySet<string> {
  if (!value) return new Set(fallback);
  return new Set(value.split(',').map(v => v.trim().toLowerCase()).filter(Boolean));
}

// Only the exact string 'true' turns a switch on.
function flag(value: string | undefined, fallback: boolean): boolean {
  return value === undefined ? fallback : value === 'true';
}

export function loadConfig(env: Env): Config {
  return {
    upstreams: {
      primary: env.UPSTREAM_PRIMARY || DEFAULT_UPSTREAMS.primary,
      fallback: env.UPSTREAM_FALLBACK || DEFAULT_UPSTREAMS.fallback,
      ecs: env.UPSTREAM_ECS || DEFAULT_UPSTREAMS.ecs,
      ecsFallback: env.UPSTREAM_ECS_FALLBACK || DEFAULT_UPSTREAMS.ecsFallback,
      geoBypass: env.UPSTREAM_GEO_BYPASS || DEFAULT_UPSTREAMS.geoBypass,
      geoBypassFallback: env.UPSTREAM_GEO_BYPASS_FALLBACK || DEFAULT_UPSTREAMS.geoBypassFallback,
      nextDns: isNextDnsLocation(env.UPSTREAM_NEXTDNS) ? env.UPSTREAM_NEXTDNS : DEFAULT_UPSTREAMS.nextDns
    },
    nextDnsDomains: domainSet(env.NEXTDNS_DOMAINS, DEFAULT_NEXTDNS_DOMAINS),
    geoBypassMode: env.GEO_BYPASS_MODE || 'allowlist',
    geoBypassAllowlist: domainSet(env.GEO_BYPASS_ALLOWLIST, []),
    ecsMode: env.ECS_MODE || 'selective',
    ecsAllowlist: domainSet(env.ECS_ALLOWLIST, DEFAULT_ECS_ALLOWLIST),
    dohToken: env.DOH_TOKEN || env.DOH_ACCESS_TOKEN || '',
    corsOrigin: env.CORS_ORIGIN || '',
    debug: env.DEBUG_ENABLED === 'true',
    blockTypes: {
      ANY: flag(env.BLOCK_ANY, false),
      AAAA: flag(env.BLOCK_AAAA, false),
      PTR: flag(env.BLOCK_PTR, false),
      HTTPS: flag(env.BLOCK_HTTPS, false)
    },
    blockPrivateTld: flag(env.BLOCK_PRIVATE_TLD, true)
  };
}
