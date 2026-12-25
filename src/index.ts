import { gatewayRequired, hasBearerToken, isGatewayLocation } from './gateway-mode.ts';
import { GatewayCircuit } from './gateway-circuit.ts';
import { RuleSnapshotManager } from './rules-engine.ts';
import {
  PRIVATE_TLD_ENTRIES,
  REDIRECT_RULE_ENTRIES,
  GEO_BYPASS_DOMAINS,
  FALLBACK_BLOCK_DOMAINS,
} from './bundled-rules.ts';

const ruleSnapshotManager = new RuleSnapshotManager();

// ==================== CONFIG ====================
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
let UPSTREAM_PRIMARY = 'https://cloudflare-dns.com/dns-query';
let UPSTREAM_FALLBACK = 'https://dns.quad9.net/dns-query';
// ECS-capable path is intentionally separate from the privacy-first path.
// 1.1.1.1 explicitly does not send ECS, while Quad9 exposes a dedicated
// ECS-enabled endpoint at dns11.quad9.net. Selective ECS must therefore
// choose its upstream after the domain policy is evaluated.
let UPSTREAM_ECS = 'https://dns.google/dns-query';
let UPSTREAM_ECS_FALLBACK = 'https://dns11.quad9.net/dns-query';
let UPSTREAM_GEO_BYPASS = 'https://dns10.quad9.net/dns-query';
let UPSTREAM_GEO_BYPASS_FALLBACK = 'https://dns.quad9.net/dns-query';
// Per-domain NextDNS route (env: UPSTREAM_NEXTDNS, NEXTDNS_DOMAINS). When
// UPSTREAM_NEXTDNS is set, queries for the listed domains and their subdomains
// go to that NextDNS profile instead of the normal path, so the profile's own
// blocking applies to them. Off when UPSTREAM_NEXTDNS is empty. The URL carries
// a personal profile ID: set it with `wrangler secret put`, never commit it.
let UPSTREAM_NEXTDNS = '';
const DEFAULT_NEXTDNS_DOMAINS = [
  'youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com',
  'youtubei.googleapis.com', 'youtube-nocookie.com',
  'reddit.com', 'redd.it', 'redditmedia.com', 'redditstatic.com'
];
let NEXTDNS_DOMAINS = new Set(DEFAULT_NEXTDNS_DOMAINS);
let GEO_BYPASS_MODE = 'allowlist'; // 'allowlist' | 'disabled' | 'legacy-loopback'
let GEO_BYPASS_ALLOWLIST = new Set();
// Thời gian chờ tối đa cho MỘT upstream, và cho TOÀN BỘ một truy vấn DNS.
// Các upstream được thử lần lượt (Gateway chính → Gateway phụ → fail-open), nên
// không có trần tổng thì 3 upstream × 5 s = 15 s — lâu hơn nhiều so với lúc
// client DoH (iOS, trình duyệt) đã bỏ cuộc. Hết ngân sách thì trả SERVFAIL ngay.
const UPSTREAM_TIMEOUT = 2000;
const DNS_DEADLINE_MS = 4500;
// Thời gian giữ lại cho hồ sơ NextDNS fail-open: hai Gateway chậm không được
// dùng hết hạn chờ trước khi tới lượt nó.
const GATEWAY_FAIL_OPEN_RESERVE_MS = 1000;
// RFC 8484 không đặt trần, nhưng một truy vấn DNS thật hiếm khi quá vài trăm
// byte. Chặn sớm để payload rác không tốn CPU phân tích.
const MAX_QUERY_BYTES = 4096;

// Optional access token (env: DOH_TOKEN). When set, every function route
// requires the token as a path segment: /dns-query/<token>, /apple/<token>,
// /debug/<token>. Untokened paths return 404. This is a lightweight abuse
// barrier for the public endpoint, not full authentication.
let DOH_TOKEN = '';

// CORS origin (env: CORS_ORIGIN). Empty = no CORS headers (default).
// Browser/OS native DoH does not need CORS; set to '*' only if you really
// want arbitrary websites to be able to query this endpoint via JS.
let CORS_ORIGIN = '';

// Upper bound on the Cache-Control max-age we advertise, regardless of what an
// upstream claims. Some resolvers hand out multi-day TTLs; honouring those
// would keep a client pinned to a stale answer long after a CDN moved.
const MAX_RESPONSE_TTL = 3600; // 1 hour
// Locally synthesised answers (blocked, private TLD, blocked QTYPE) have no
// upstream TTL. Short enough that a list change takes effect quickly, long
// enough that a chatty client is not re-asking about the same ad domain.
const LOCAL_RESPONSE_TTL = 300; // 5 minutes

const AD_BLOCK_ENABLED = true;
let ECS_INJECTION_ENABLED = true;
let ECS_MODE = 'selective';
const DEFAULT_ECS_ALLOWLIST = [
  'akamai.net', 'akamaiedge.net', 'akamaihd.net', 'cloudfront.net',
  'fastly.net', 'cdn77.org', 'b-cdn.net', 'gcore.lu', 'googlevideo.com',
  'fbcdn.net', 'tiktokcdn.com', 'bilivideo.com', 'edgesuite.net',
  'edgekey.net', 'llnwd.net', 'hwcdn.net', 'stackpathcdn.com', 'cdninstagram.com'
];
let ECS_ALLOWLIST = new Set(DEFAULT_ECS_ALLOWLIST);
const ECS_PREFIX_V4 = 24;
const ECS_PREFIX_V6 = 48;

// Answer these query types at the edge. This saves upstream queries only: the
// query has already reached the Worker, so it still counts against the quota.
let BLOCK_ANY = false;    // TYPE 255 — ANY queries
let BLOCK_AAAA = false;   // TYPE 28  — IPv6 queries
let BLOCK_PTR = false;    // TYPE 12  — Reverse DNS
let BLOCK_HTTPS = false;  // TYPE 65  — HTTPS record queries

// Block private/internal TLDs and router domains
let BLOCK_PRIVATE_TLD = true;

// DNS redirect/rewrite (local CNAME overrides)
const DNS_REDIRECT_ENABLED = true;

// Dedicated no-ECS geo-bypass domains (bundled in bundled-rules.ts)
const GEO_BYPASS_ENABLED = true;

// /debug endpoint — enable via env DEBUG_ENABLED=true only when needed
let DEBUG_ENABLED = false;

// Apply per-deployment overrides from Worker vars/secrets (once per isolate)
let envApplied = false;
function applyEnvConfig(env) {
  if (envApplied || !env) return;
  if (env.UPSTREAM_PRIMARY) UPSTREAM_PRIMARY = env.UPSTREAM_PRIMARY;
  if (env.UPSTREAM_FALLBACK) UPSTREAM_FALLBACK = env.UPSTREAM_FALLBACK;
  if (env.UPSTREAM_ECS) UPSTREAM_ECS = env.UPSTREAM_ECS;
  if (env.UPSTREAM_ECS_FALLBACK) UPSTREAM_ECS_FALLBACK = env.UPSTREAM_ECS_FALLBACK;
  if (env.UPSTREAM_GEO_BYPASS) UPSTREAM_GEO_BYPASS = env.UPSTREAM_GEO_BYPASS;
  if (env.UPSTREAM_GEO_BYPASS_FALLBACK) UPSTREAM_GEO_BYPASS_FALLBACK = env.UPSTREAM_GEO_BYPASS_FALLBACK;
  if (isNextDnsLocation(env.UPSTREAM_NEXTDNS)) UPSTREAM_NEXTDNS = env.UPSTREAM_NEXTDNS;
  if (env.NEXTDNS_DOMAINS) NEXTDNS_DOMAINS = new Set(env.NEXTDNS_DOMAINS.split(',').map(v => v.trim().toLowerCase()).filter(Boolean));
  if (env.GEO_BYPASS_MODE) GEO_BYPASS_MODE = env.GEO_BYPASS_MODE;
  if (env.GEO_BYPASS_ALLOWLIST) GEO_BYPASS_ALLOWLIST = new Set(env.GEO_BYPASS_ALLOWLIST.split(',').map(v => v.trim().toLowerCase()).filter(Boolean));
  if (env.DOH_TOKEN || env.DOH_ACCESS_TOKEN) DOH_TOKEN = env.DOH_TOKEN || env.DOH_ACCESS_TOKEN;
  if (env.CORS_ORIGIN) CORS_ORIGIN = env.CORS_ORIGIN;
  if (env.DEBUG_ENABLED === 'true') DEBUG_ENABLED = true;
  if (env.BLOCK_ANY !== undefined) BLOCK_ANY = env.BLOCK_ANY === 'true';
  if (env.BLOCK_AAAA !== undefined) BLOCK_AAAA = env.BLOCK_AAAA === 'true';
  if (env.BLOCK_PTR !== undefined) BLOCK_PTR = env.BLOCK_PTR === 'true';
  if (env.BLOCK_HTTPS !== undefined) BLOCK_HTTPS = env.BLOCK_HTTPS === 'true';
  if (env.BLOCK_PRIVATE_TLD !== undefined) BLOCK_PRIVATE_TLD = env.BLOCK_PRIVATE_TLD === 'true';
  if (env.ECS_MODE) ECS_MODE = env.ECS_MODE;
  if (env.ECS_ALLOWLIST) ECS_ALLOWLIST = new Set(env.ECS_ALLOWLIST.split(',').map(v => v.trim().toLowerCase()).filter(Boolean));
  if (ECS_MODE === 'off') ECS_INJECTION_ENABLED = false;
  BLOCKED_QTYPES = getBlockedQtypes();
  envApplied = true;
}

// Constant-time-ish token comparison to avoid trivial timing probes
function tokenMatches(provided, expected) {
  if (!provided || provided.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= provided.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

// Mask upstream hostnames in /debug output so a personal Gateway URL is
// never exposed verbatim (first hostname label truncated to 3 chars)
function maskUpstream(url) {
  try {
    const u = new URL(url);
    const labels = u.hostname.split('.');
    labels[0] = labels[0].length > 3 ? labels[0].slice(0, 3) + '***' : '***';
    return `${u.protocol}//${labels.join('.')}${u.pathname}`;
  } catch { return '***'; }
}

// Deterministic UUID (v5-style, SHA-1 based) derived from the deployment
// hostname — keeps the Apple profile identity stable across downloads so a
// reinstall replaces the existing profile instead of stacking duplicates
async function hostUuid(host, salt) {
  const data = new TextEncoder().encode(`serverless-edge-dns-gateway:${salt}:${host}`);
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-1', data));
  hash[6] = (hash[6] & 0x0f) | 0x50; // version 5
  hash[8] = (hash[8] & 0x3f) | 0x80; // RFC 4122 variant
  const hex = [...hash.slice(0, 16)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

// Pre-compiled regex patterns for performance
const IPV4_MAPPED_REGEX = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i;
const IPV6_VALID_REGEX = /^[0-9a-f:]+$/i;
const IPV6_GROUP_REGEX = /^[0-9a-f]+$/i;

function isEcsAllowedDomain(domain) {
  if (!domain || ECS_ALLOWLIST.size === 0) return false;
  let candidate = domain.toLowerCase();
  while (true) {
    if (ECS_ALLOWLIST.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot === -1) return false;
    candidate = candidate.slice(dot + 1);
  }
}

// Only an https NextDNS endpoint is accepted, so a typo cannot send queries
// to an arbitrary host.
function isNextDnsLocation(value) {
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

function isNextDnsDomain(domain) {
  if (!UPSTREAM_NEXTDNS || !domain || NEXTDNS_DOMAINS.size === 0) return false;
  let candidate = domain.toLowerCase();
  while (true) {
    if (NEXTDNS_DOMAINS.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot === -1) return false;
    candidate = candidate.slice(dot + 1);
  }
}

function isGeoBypassAllowed(domain) {
  if (GEO_BYPASS_MODE === 'disabled') return false;
  if (GEO_BYPASS_MODE === 'legacy-loopback') return true;
  if (!domain || GEO_BYPASS_ALLOWLIST.size === 0) return false;
  let candidate = domain.toLowerCase();
  while (true) {
    if (GEO_BYPASS_ALLOWLIST.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot === -1) return false;
    candidate = candidate.slice(dot + 1);
  }
}

// ==================== STATE ====================
let privateTlds = new Set(PRIVATE_TLD_ENTRIES);
let redirectRules = new Map(REDIRECT_RULE_ENTRIES); // domain → target domain
let geoBypassDomains = new Set(GEO_BYPASS_DOMAINS);
const fallbackBlocklist = new Set(FALLBACK_BLOCK_DOMAINS);

function isFallbackDomainBlocked(domain) {
  if (!domain) return false;
  let candidate = domain.toLowerCase();
  while (true) {
    if (fallbackBlocklist.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot === -1) return false;
    candidate = candidate.slice(dot + 1);
  }
}
// ==================== DNS WIRE FORMAT ====================
// Advance past a wire-format domain name (RFC 1035 §4.1.4).
// Returns the offset just past the name, or -1 if the name runs off the end
// of the buffer. Every section walk in this file goes through here so a
// truncated message fails loudly in one place instead of silently producing
// out-of-range offsets.
function skipName(v, off) {
  while (off < v.length) {
    const len = v[off];
    if (len === 0) return off + 1;
    // A compression pointer is always the last two bytes of a name
    if ((len & 0xC0) === 0xC0) return off + 2 <= v.length ? off + 2 : -1;
    off += len + 1;
  }
  return -1;
}

// Offset just past the question section, or -1 if the message is truncated
function skipQuestions(v, qdcount) {
  let off = 12;
  for (let i = 0; i < qdcount; i++) {
    off = skipName(v, off);
    if (off < 0 || off + 4 > v.length) return -1;
    off += 4; // QTYPE + QCLASS
  }
  return off;
}

// A question name starts right after the header, so a compression pointer has
// nothing valid to point at, and the 0x40/0x80 label types are not in use
// (RFC 1035 §4.1.4, RFC 6891 §5). skipName walks over both. Accepting them
// would forward a query whose domain the rule layer could not read.
function hasPlainQuestionName(v) {
  let off = 12;
  while (off < v.length && off - 12 < 255) {
    const len = v[off];
    if (len === 0) return true;
    if (len > 63) return false;
    off += len + 1;
  }
  return false;
}

// Extract QTYPE from first question section
function extractQtype(buf) {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return null;
    const qd = (v[4] << 8) | v[5];
    if (qd === 0) return null;
    const off = skipName(v, 12);
    if (off < 0 || off + 2 > v.length) return null;
    return (v[off] << 8) | v[off + 1];
  } catch { return null; }
}

// Build set of blocked query types from config
function getBlockedQtypes() {
  const blocked = new Set();
  if (BLOCK_ANY) blocked.add(255);
  if (BLOCK_AAAA) blocked.add(28);
  if (BLOCK_PTR) blocked.add(12);
  if (BLOCK_HTTPS) blocked.add(65);
  return blocked;
}
let BLOCKED_QTYPES = getBlockedQtypes();

// Parse all question domains
function extractAllDomains(buf) {
  const domains = [];
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return domains;
    const qd = (v[4] << 8) | v[5];
    if (qd === 0) return domains;
    let off = 12;
    for (let q = 0; q < qd; q++) {
      const labels = [];
      while (off < v.length) {
        const len = v[off];
        if (len === 0) { off++; break; }
        if ((len & 0xC0) === 0xC0) { off += 2; break; }
        off++;
        if (off + len > v.length) return domains;
        let label = '';
        for (let i = 0; i < len; i++) label += String.fromCharCode(v[off + i]);
        labels.push(label);
        off += len;
      }
      if (off + 4 > v.length) break; // truncated question — drop the partial record
      off += 4; // QTYPE + QCLASS
      if (labels.length > 0) domains.push(labels.join('.').toLowerCase());
    }
  } catch { }
  return domains;
}

function hasLoopbackInAnswer(buf) {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return false;
    const qd = (v[4] << 8) | v[5];
    const an = (v[6] << 8) | v[7];
    if (an === 0) return false;

    let off = skipQuestions(v, qd);
    if (off < 0) return false;

    // Parse Answer Section
    for (let i = 0; i < an; i++) {
      off = skipName(v, off);
      if (off < 0 || off + 10 > v.length) break;
      const type = (v[off] << 8) | v[off + 1];
      const cls = (v[off + 2] << 8) | v[off + 3];
      const rdlen = (v[off + 8] << 8) | v[off + 9];
      off += 10;
      if (off + rdlen > v.length) break; // truncated rdata — stop rather than read past the end
      if (type === 1 && cls === 1 && rdlen === 4) { // Type A, Class IN, Length 4
        if (v[off] === 127 && v[off + 1] === 0 && v[off + 2] === 0 && v[off + 3] === 1) return true;
      }
      off += rdlen;
    }
  } catch { }
  return false;
}

// Smallest TTL across every resource record in a response, or null when the
// response carries none. RFC 8484 §5.1 ties the HTTP freshness lifetime of a
// DoH response to this value: cache for longer and a client keeps serving a
// record the authoritative server has already expired. For a negative answer the
// SOA MINIMUM field is a second upper bound (RFC 2308 §5).
function minResponseTtl(buf) {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return null;
    const qd = (v[4] << 8) | v[5];
    const an = (v[6] << 8) | v[7];
    const authorityEnd = an + ((v[8] << 8) | v[9]);
    const rrCount = authorityEnd + ((v[10] << 8) | v[11]);
    let off = skipQuestions(v, qd);
    if (off < 0) return null;
    let min = null;
    for (let i = 0; i < rrCount; i++) {
      off = skipName(v, off);
      if (off < 0 || off + 10 > v.length) break;
      const type = (v[off] << 8) | v[off + 1];
      let ttl = ((v[off + 4] << 24) | (v[off + 5] << 16) | (v[off + 6] << 8) | v[off + 7]) >>> 0;
      const rdlen = (v[off + 8] << 8) | v[off + 9];
      off += 10 + rdlen;
      if (off > v.length) break;
      // MINIMUM is the last 32-bit field of the SOA rdata, after two names of at
      // least one byte each and four other 32-bit fields.
      if (type === 6 && i >= an && i < authorityEnd && rdlen >= 22) {
        ttl = Math.min(ttl, ((v[off - 4] << 24) | (v[off - 3] << 16) | (v[off - 2] << 8) | v[off - 1]) >>> 0);
      }
      // OPT (RFC 6891) reuses the TTL field for flags and an extended RCODE —
      // reading it as a lifetime would pin max-age to whatever those bits spell
      if (type === 41) continue;
      if (min === null || ttl < min) min = ttl;
    }
    return min;
  } catch { return null; }
}

// Response headers for a DNS message, with the freshness lifetime derived from
// the record TTLs. Every DoH query that reaches the Worker counts against the
// Workers Free 100k/day quota, so letting the client reuse an answer for its
// TTL directly saves requests.
// `body` is either a response buffer to read TTLs out of, an explicit TTL in
// seconds for a locally synthesised answer, or null for "must not be reused".
// `private`: an answer can depend on the token and the client subnet, and
// `public` would let a shared cache store it despite the Authorization header.
function safeDiagnosticHeaders(extra = {}) {
  const safe = {};
  for (const [name, rawValue] of Object.entries(extra)) {
    const value = String(rawValue);
    // DNS labels are arbitrary wire bytes. Omit diagnostic headers when the
    // domain contains controls or non-ASCII bytes rather than throwing 500.
    if (value.length > 256 || !/^[\x20-\x7E]*$/.test(value)) continue;
    safe[name] = value;
  }
  return safe;
}

function dnsHeaders(cors, body, extra = {}) {
  const ttl = body === null || typeof body === 'number' ? body : minResponseTtl(body);
  const headers = { ...cors, ...safeDiagnosticHeaders(extra), 'Content-Type': 'application/dns-message' };
  headers['Cache-Control'] = ttl === null ? 'no-store' : `private, max-age=${Math.min(ttl, MAX_RESPONSE_TTL)}`;
  return headers;
}

// Check if domain matches private TLD list (suffix match)
function isDomainPrivate(domain) {
  if (!domain || privateTlds.size === 0) return false;

  // Exact match (e.g. query for "localhost" or "192.168.1.1")
  if (privateTlds.has(domain)) return true;

  // Suffix match: efficient with substring + indexOf
  let pos = 0;
  while ((pos = domain.indexOf('.', pos)) !== -1) {
    if (privateTlds.has(domain.substring(pos + 1))) return true;
    pos++; // Move past the dot
  }

  return false;
}

// Check if domain matches the bundled no-ECS geo-bypass list.
function isGeoBypassDomain(domain) {
  if (!domain || geoBypassDomains.size === 0) return false;
  if (geoBypassDomains.has(domain)) return true;
  let pos = 0;
  while ((pos = domain.indexOf('.', pos)) !== -1) {
    if (geoBypassDomains.has(domain.substring(pos + 1))) return true;
    pos++;
  }
  return false;
}

// Answer-less reply that echoes the question back with the given RCODE.
// Mirrors the query's ID and Opcode/AA/TC/RD flags per RFC 1035 §4.1.1, so a
// resolver can match it to the outstanding query. A query too short or too
// truncated to carry a readable question gets a bare header SERVFAIL — the
// only honest answer when we could not parse what was asked.
function buildEmptyResponse(query, rcode) {
  const v = new Uint8Array(query);
  const qEnd = v.length >= 12 ? skipQuestions(v, 1) : -1;
  if (qEnd < 0) {
    const sf = new Uint8Array(12);
    sf.set(v.subarray(0, Math.min(v.length, 2))); // keep the query ID if we have one
    sf[2] = 0x84; sf[3] = 0x82; // QR=1, AA=1, RA=1, RCODE=2 (SERVFAIL)
    return sf.buffer;           // QDCOUNT=0 — no question we could echo back
  }
  const res = new Uint8Array(qEnd);
  res.set(v.subarray(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror Opcode/AA/TC/RD from query
  res[3] = 0x80 | (rcode & 0x0F); // RA=1
  res[4] = 0; res[5] = 1;   // QDCOUNT=1
  res[6] = 0; res[7] = 0;   // ANCOUNT=0
  res[8] = 0; res[9] = 0;   // NSCOUNT=0
  res[10] = 0; res[11] = 0; // ARCOUNT=0
  return res.buffer;
}

// NXDOMAIN: the domain does not exist. Used for blocked and private-TLD names.
const buildNxdomain = (query) => buildEmptyResponse(query, 3);
// NODATA: NOERROR with ANCOUNT=0 — the name exists, but not for this QTYPE.
const buildNodata = (query) => buildEmptyResponse(query, 0);
// NOTIMP: an Opcode other than QUERY (UPDATE, NOTIFY, ...).
const buildNotimp = (query) => buildEmptyResponse(query, 4);
// SERVFAIL: we could not get an answer from any upstream.
const buildServfail = (query) => buildEmptyResponse(query, 2);

// ==================== ECS INJECTION ====================
// Inject EDNS Client Subnet (ECS) into DNS query per RFC 7871
// Adds client subnet info for geo-optimized CDN responses
function injectECS(query, clientIP, domain = '') {
  if (!ECS_INJECTION_ENABLED || (ECS_MODE === 'selective' && !isEcsAllowedDomain(domain)) || !clientIP || clientIP === 'unknown') return query;
  try {
    const v = new Uint8Array(query);
    if (v.length < 12) return query;

    // Strip existing OPT records. A null result means the message could not be
    // parsed far enough to find them — appending our own OPT on top of one we
    // failed to remove would produce two OPT records, which is a FORMERR.
    const clean = stripOPT(v);
    if (!clean) return query;

    // Handle IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)
    const ipv4Mapped = clientIP.match(IPV4_MAPPED_REGEX);
    if (ipv4Mapped) clientIP = ipv4Mapped[1];

    // Build ECS data
    let family, prefixLen, addrBytes;
    if (clientIP.includes(':')) {
      family = 2; prefixLen = ECS_PREFIX_V6;
      const allBytes = ipv6ToBytes(clientIP);
      if (!allBytes) return query; // Invalid IPv6 address, skip ECS injection
      const byteLen = Math.ceil(prefixLen / 8);
      addrBytes = allBytes.slice(0, byteLen);
    } else {
      family = 1; prefixLen = ECS_PREFIX_V4;
      const parts = clientIP.split('.');
      if (parts.length !== 4) return query;
      // Validate every octet, not just the ones we keep: a malformed tail
      // means the header is not an address at all, and Number('') is 0, so
      // unchecked input would silently ship a bogus subnet to the upstream.
      const octets = [];
      for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return query;
        const n = Number(part);
        if (n > 255) return query;
        octets.push(n);
      }
      const byteLen = Math.ceil(prefixLen / 8);
      addrBytes = octets.slice(0, byteLen);
    }

    // Mask unused trailing bits per RFC 7871 (e.g., /24 prefix → mask last byte)
    if (addrBytes.length > 0 && prefixLen % 8 !== 0) {
      const maskBits = prefixLen % 8;
      const mask = (0xFF << (8 - maskBits)) & 0xFF;
      addrBytes[addrBytes.length - 1] &= mask;
    }

    const ecsLen = 4 + addrBytes.length;
    const ecs = new Uint8Array(4 + ecsLen);
    ecs[0] = 0; ecs[1] = 8; // option code 8 (ECS)
    ecs[2] = (ecsLen >> 8) & 0xFF; ecs[3] = ecsLen & 0xFF;
    ecs[4] = (family >> 8) & 0xFF; ecs[5] = family & 0xFF;
    ecs[6] = prefixLen; ecs[7] = 0; // scope = 0
    for (let i = 0; i < addrBytes.length; i++) ecs[8 + i] = addrBytes[i];

    // OPT record
    const opt = new Uint8Array(11 + ecs.length);
    opt[0] = 0; // root
    opt[1] = 0; opt[2] = 41; // type OPT
    opt[3] = 16; opt[4] = 0; // UDP 4096
    opt[5] = 0; opt[6] = 0; opt[7] = 0; opt[8] = 0; // ext RCODE
    opt[9] = (ecs.length >> 8) & 0xFF; opt[10] = ecs.length & 0xFF;
    opt.set(ecs, 11);

    // Increment ARCOUNT to account for new OPT record
    const currentArCount = (clean[10] << 8) | clean[11];
    const newArCount = currentArCount + 1;

    const result = new Uint8Array(clean.length + opt.length);
    result.set(clean);
    result.set(opt, clean.length);
    result[10] = (newArCount >> 8) & 0xFF;
    result[11] = newArCount & 0xFF;
    return result.buffer;
  } catch { return query; }
}

// Strip existing OPT (EDNS) records from a DNS query.
// Validates rdata bounds and correctly rebuilds ARCOUNT.
// Returns null when the message is too truncated to locate the AR section, so
// the caller can leave the query alone instead of rebuilding it from garbage.
function stripOPT(view) {
  const qd = (view[4] << 8) | view[5];
  let off = skipQuestions(view, qd);
  if (off < 0) return null; // truncated question section
  const an = (view[6] << 8) | view[7];
  const ns = (view[8] << 8) | view[9];
  for (let i = 0; i < an + ns; i++) {
    off = skipName(view, off);
    if (off < 0 || off + 10 > view.length) return null;
    const rdlen = (view[off + 8] << 8) | view[off + 9];
    off += 10 + rdlen;
    if (off > view.length) return null; // rdata overruns the buffer
  }
  // Parse AR section: iterate each record, keep non-OPT, drop TYPE=41
  const ar = (view[10] << 8) | view[11];
  let arOff = off;
  const keptRecords = [];
  for (let i = 0; i < ar && arOff < view.length; i++) {
    const recStart = arOff;
    arOff = skipName(view, arOff);
    if (arOff < 0 || arOff + 10 > view.length) break;
    const type = (view[arOff] << 8) | view[arOff + 1];
    const rdlen = (view[arOff + 8] << 8) | view[arOff + 9];
    // Validate rdata length fits within buffer bounds
    if (arOff + 10 + rdlen > view.length) break;
    arOff += 10 + rdlen;
    if (type !== 41) {
      keptRecords.push(view.subarray(recStart, arOff));
    }
  }
  // Rebuild buffer without OPT records
  let totalLen = off;
  for (const rec of keptRecords) totalLen += rec.length;
  const r = new Uint8Array(totalLen);
  r.set(view.subarray(0, off));
  let writeOff = off;
  for (const rec of keptRecords) {
    r.set(rec, writeOff);
    writeOff += rec.length;
  }
  // Set ARCOUNT to number of kept additional records (excluding removed OPT)
  r[10] = (keptRecords.length >> 8) & 0xFF;
  r[11] = keptRecords.length & 0xFF;
  return r;
}

// Convert IPv6 address string to 16-byte array
// Validates format, handles :: compression, rejects invalid input
function ipv6ToBytes(ip) {
  try {
    if (!ip || typeof ip !== 'string') return null;
    if (!IPV6_VALID_REGEX.test(ip)) return null;

    const halves = ip.split('::');
    if (halves.length > 2) return null; // Multiple :: is invalid

    const left = halves[0] ? halves[0].split(':').filter(x => x) : [];
    const right = halves.length > 1 && halves[1] ? halves[1].split(':').filter(x => x) : [];
    const totalGroups = left.length + right.length;
    if (totalGroups > 8) return null;

    // Validate each group
    for (const g of [...left, ...right]) {
      if (g.length > 4 || !IPV6_GROUP_REGEX.test(g)) return null;
    }

    const missing = 8 - totalGroups;
    const full = [...left, ...Array(missing).fill('0'), ...right];
    const bytes = [];
    for (const s of full) {
      const v = parseInt(s || '0', 16);
      if (isNaN(v)) return null;
      bytes.push((v >> 8) & 0xFF, v & 0xFF);
    }
    return bytes;
  } catch { return null; }
}

// ==================== DNS REDIRECT ====================
function encodeDomainName(domain) {
  if (!domain || domain === '.') return new Uint8Array([0]);
  const parts = domain.replace(/\.$/, '').split('.');
  let totalLen = 0;
  for (const p of parts) totalLen += p.length + 1;
  const buf = new Uint8Array(totalLen + 1);
  let off = 0;
  for (const p of parts) {
    buf[off++] = p.length;
    for (let i = 0; i < p.length; i++) buf[off++] = p.charCodeAt(i);
  }
  buf[off++] = 0;
  return buf;
}

function decodeName(v, startOff) {
  let labels = [];
  let curr = startOff;
  let jumped = false;
  let nextOff = -1;
  let depth = 0;
  while (depth < 20 && curr < v.length) {
    const b = v[curr];
    if (b === 0) {
      if (!jumped) nextOff = curr + 1;
      curr++;
      break;
    }
    if ((b & 0xC0) === 0xC0) {
      if (curr + 1 >= v.length) break;
      const ptr = ((b & 0x3F) << 8) | v[curr + 1];
      if (!jumped) nextOff = curr + 2;
      jumped = true;
      curr = ptr;
      depth++;
    } else {
      const l = v[curr++];
      if (curr + l > v.length) break;
      let label = "";
      for (let i = 0; i < l; i++) label += String.fromCharCode(v[curr++]);
      labels.push(label);
    }
  }
  return { name: labels.length === 0 ? "." : labels.join('.'), nextOff: jumped ? nextOff : curr };
}

function rewriteQname(query, targetDomain) {
  const v = new Uint8Array(query);
  if (v.length < 12) return query;
  const qnameEnd = skipName(v, 12);
  if (qnameEnd < 0) return query;
  const targetWire = encodeDomainName(targetDomain);
  const afterQname = v.subarray(qnameEnd);
  const result = new Uint8Array(12 + targetWire.length + afterQname.length);
  result.set(v.subarray(0, 12));
  result.set(targetWire, 12);
  result.set(afterQname, 12 + targetWire.length);
  return result.buffer;
}

function buildRedirectResponse(originalQuery, upstreamResponse, targetDomain) {
  const uv = new Uint8Array(upstreamResponse);
  const qv = new Uint8Array(originalQuery);
  if (uv.length < 12 || qv.length < 12) return upstreamResponse;

  let uOff = 12;
  const uQd = (uv[4] << 8) | uv[5];
  for (let i = 0; i < uQd; i++) {
    uOff = decodeName(uv, uOff).nextOff + 4;
  }

  const anCount = (uv[6] << 8) | uv[7];
  const ansRecords = [];
  for (let i = 0; i < anCount && uOff < uv.length; i++) {
    const dn = decodeName(uv, uOff);
    uOff = dn.nextOff;
    if (uOff + 10 > uv.length) break;
    const type = (uv[uOff] << 8) | uv[uOff + 1];
    const cls = (uv[uOff + 2] << 8) | uv[uOff + 3];
    const ttl = ((uv[uOff + 4] << 24) | (uv[uOff + 5] << 16) | (uv[uOff + 6] << 8) | uv[uOff + 7]) >>> 0;
    const rdlen = (uv[uOff + 8] << 8) | uv[uOff + 9];
    uOff += 10;
    if (uOff + rdlen > uv.length) break;

    let rdata = uv.slice(uOff, uOff + rdlen);
    if (type === 5 || type === 2 || type === 12) { // CNAME, NS, PTR
      rdata = encodeDomainName(decodeName(uv, uOff).name);
    } else if (type === 15) { // MX
      const pref = uv.slice(uOff, uOff + 2);
      const name = encodeDomainName(decodeName(uv, uOff + 2).name);
      const combined = new Uint8Array(2 + name.length);
      combined.set(pref); combined.set(name, 2);
      rdata = combined;
    } else if (type === 33) { // SRV
      const fixed = uv.slice(uOff, uOff + 6);
      const name = encodeDomainName(decodeName(uv, uOff + 6).name);
      const combined = new Uint8Array(6 + name.length);
      combined.set(fixed); combined.set(name, 6);
      rdata = combined;
    }
    ansRecords.push({ type, cls, ttl, rdata });
    uOff += rdlen;
  }

  const oQEnd = decodeName(qv, 12).nextOff + 4;

  const targetWire = encodeDomainName(targetDomain);
  const cnameSize = 2 + 10 + targetWire.length;
  let ansSize = 0;
  for (const rec of ansRecords) ansSize += targetWire.length + 10 + rec.rdata.length;

  const res = new Uint8Array(oQEnd + cnameSize + ansSize);
  res.set(qv.subarray(0, oQEnd));
  res[2] = 0x80 | (qv[2] & 0x7F);
  res[3] = uv[3];
  res[4] = 0; res[5] = 1;
  const newAnCount = 1 + ansRecords.length;
  res[6] = (newAnCount >> 8) & 0xFF;
  res[7] = newAnCount & 0xFF;
  res[8] = 0; res[9] = 0;
  res[10] = 0; res[11] = 0;

  let off = oQEnd;
  res[off++] = 0xC0; res[off++] = 0x0C; // Pointer to original query name
  res[off++] = 0x00; res[off++] = 0x05; // TYPE CNAME
  res[off++] = 0x00; res[off++] = 0x01; // CLASS IN
  res[off++] = 0x00; res[off++] = 0x00;
  res[off++] = 0x01; res[off++] = 0x2C; // TTL 300
  res[off++] = (targetWire.length >> 8) & 0xFF;
  res[off++] = targetWire.length & 0xFF;
  res.set(targetWire, off); off += targetWire.length;

  for (const rec of ansRecords) {
    res.set(targetWire, off); off += targetWire.length;
    res[off++] = (rec.type >> 8) & 0xFF; res[off++] = rec.type & 0xFF;
    res[off++] = (rec.cls >> 8) & 0xFF; res[off++] = rec.cls & 0xFF;
    res[off++] = (rec.ttl >> 24) & 0xFF; res[off++] = (rec.ttl >> 16) & 0xFF;
    res[off++] = (rec.ttl >> 8) & 0xFF; res[off++] = rec.ttl & 0xFF;
    res[off++] = (rec.rdata.length >> 8) & 0xFF; res[off++] = rec.rdata.length & 0xFF;
    res.set(rec.rdata, off); off += rec.rdata.length;
  }
  return res.buffer;
}


// ==================== DNS FORWARDING ====================
// Lần thất bại gần nhất của đường Gateway, phơi ra ở /debug. Chỉ giữ một bản
// ghi: mục đích là chẩn đoán cấu hình, không phải nhật ký. Không chứa truy vấn
// của người dùng, và location luôn được che bằng maskUpstream.
let lastGatewayFailure = null;
// Số truy vấn đã được phục vụ qua đường fail-open trong isolate này (hiện ở /debug).
let gatewayFailOpenCount = 0;

const circuits = new Map<string, GatewayCircuit>();

function gatewayCircuit(env, location: string) {
  if (env.GATEWAY_CIRCUIT_BREAKER !== 'true') return null;
  const key = new URL(location).origin;
  let circuit = circuits.get(key);
  if (!circuit) {
    circuit = new GatewayCircuit();
    circuits.set(key, circuit);
  }
  return circuit;
}

function circuitHealth(env, location: string) {
  if (!gatewayRequired(env) || !isGatewayLocation(location)) return null;
  return gatewayCircuit(env, location)?.health() ?? null;
}

// Only a configured NextDNS profile may be used as disaster recovery.
// Reject arbitrary HTTPS URLs, bare public NextDNS and redirects. This checks
// syntax, not account ownership or reachability.
function gatewayFailOpen(env) {
  const endpoint = env?.GATEWAY_FAIL_OPEN_UPSTREAM;
  if (env?.GATEWAY_FAIL_OPEN !== 'true' || !endpoint) return false;
  try {
    const url = new URL(endpoint);
    return url.protocol === 'https:' && /^(doh3\.)?dns\.nextdns\.io$/.test(url.hostname) &&
      /^\/[a-zA-Z0-9]{6}(?:\/[^/]*)?$/.test(url.pathname) &&
      !url.port && !url.search && !url.hash && !url.username && !url.password;
  } catch {
    return false;
  }
}

// A refusal/redirect or an ambiguous response is not evidence of an outage.
class NonRetryableUpstreamError extends Error {}

// RFC 8914: a SERVFAIL can itself carry a policy or DNSSEC decision. Retry
// only a plain failure or a single, unambiguous EDNS OPT. Other answers,
// including REFUSED and NXDOMAIN, remain authoritative for this request.
function retryableServfail(data: ArrayBuffer): boolean {
  const v = new Uint8Array(data);
  if ((v[3] & 15) !== 2 || (v[2] & 2) !== 0 || v[6] || v[7] || v[8] || v[9]) return false;
  let off = skipQuestions(v, 1);
  if (off < 0) return false;
  if (v[10] === 0 && v[11] === 0) return off === v.length;
  if (v[10] !== 0 || v[11] !== 1 || off + 11 > v.length ||
      v[off] !== 0 || v[off + 1] !== 0 || v[off + 2] !== 41 ||
      v[off + 5] !== 0 || v[off + 6] !== 0) return false;
  const end = off + 11 + ((v[off + 9] << 8) | v[off + 10]);
  if (end !== v.length) return false;
  off += 11;
  while (off < end) {
    if (off + 4 > end) return false;
    const kind = (v[off] << 8) | v[off + 1];
    const size = (v[off + 2] << 8) | v[off + 3];
    off += 4;
    if (off + size > end) return false;
    // EDE 22 / 23: authority unreachable / network error. Keep all others.
    if (kind === 15) {
      if (size < 2 || v[off] !== 0 || ![22, 23].includes(v[off + 1])) return false;
    } else if (kind !== 12) return false; // EDNS padding only
    off += size;
  }
  return true;
}

let lastNextDnsFailure = null;

// Lý do một lần thử Gateway thất bại, đủ để chẩn đoán qua Observability mà
// không lộ URL location (có slug riêng) hay nội dung truy vấn.
function failureReason(error) {
  if (!(error instanceof Error)) return String(error).slice(0, 120);
  return `${error.name}: ${error.message}`.replace(/https?:\/\/\S+/g, '<url>').slice(0, 120);
}

function recordGatewayFailure(location, error) {
  lastGatewayFailure = {
    location: maskUpstream(location),
    error: error instanceof Error ? error.message : String(error),
    name: error instanceof Error ? error.name : 'unknown',
    at: new Date().toISOString()
  };
}

async function forwardQuery(query, upstream, gatewayOnly = false, deadline = Date.now() + UPSTREAM_TIMEOUT) {
  const budget = Math.min(UPSTREAM_TIMEOUT, deadline - Date.now());
  if (budget <= 0) throw new Error('DNS deadline exceeded');
  const res = await fetch(upstream, {
    method: 'POST',
    // 'manual', không phải 'error'.
    //
    // Runtime Workers từ chối redirect: 'error' trừ khi bật compatibility flag
    // fetch_redirect_error, và nó từ chối bằng cách ném TypeError TRƯỚC khi gửi
    // request. Hệ quả: mọi truy vấn qua đường Gateway chết ngay tại đây, không
    // gói tin nào rời khỏi Worker — nhìn từ ngoài giống hệt "upstream không trả
    // lời", nên nó ẩn mình sau SERVFAIL rất lâu.
    //
    // 'manual' giữ nguyên bảo đảm ban đầu: response 3xx được trả về chứ không
    // được đi theo, và `!res.ok` ngay dưới loại bỏ nó. Truy vấn DNS vẫn không
    // bao giờ bị chuyển hướng sang host khác, mà không phụ thuộc vào một flag
    // runtime phải nhớ bật.
    redirect: gatewayOnly ? 'manual' : 'follow',
    headers: { 'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message' },
    body: query,
    signal: AbortSignal.timeout(budget)
  });
  if (!res.ok) {
    if (gatewayOnly && res.status < 500 && ![408, 429].includes(res.status)) {
      throw new NonRetryableUpstreamError(`HTTP ${res.status}`);
    }
    throw new Error(`HTTP ${res.status}`);
  }
  const data = await res.arrayBuffer();
  // Không chuyển tiếp câu trả lời sai ID/câu hỏi. Trong chế độ Gateway,
  // lỗi không rõ nguyên nhân này cũng không cho phép đổi resolver.
  const invalid = invalidDnsResponse(query, data);
  if (invalid) throw new NonRetryableUpstreamError(`Invalid DNS response: ${invalid}`);
  return data;
}

// Lý do câu trả lời không khớp truy vấn đã gửi, hoặc null nếu hợp lệ. So câu
// hỏi không phân biệt hoa thường (DNS 0x20).
function invalidDnsResponse(query, response) {
  const q = new Uint8Array(query);
  const r = new Uint8Array(response);
  if (r.length < 12) return 'too short';
  if (r[0] !== q[0] || r[1] !== q[1]) return 'transaction ID mismatch';
  if ((r[2] & 0x80) === 0) return 'not a response';
  const qEnd = skipQuestions(q, 1);
  if (((r[4] << 8) | r[5]) !== 1 || qEnd < 0 || r.length < qEnd) return 'question count mismatch';
  for (let i = 12; i < qEnd; i++) {
    const a = q[i] >= 65 && q[i] <= 90 ? q[i] + 32 : q[i];
    const b = r[i] >= 65 && r[i] <= 90 ? r[i] + 32 : r[i];
    if (a !== b) return 'question mismatch';
  }
  return null;
}

// Geo-bypass always sends the original query without ECS and has an
// independent no-ECS fallback so the path survives one public resolver outage.
async function forwardGeoBypass(query, deadline = undefined) {
  try {
    return { data: await forwardQuery(query, UPSTREAM_GEO_BYPASS, false, deadline), upstream: 'Quad9-NonECS' };
  } catch {
    try {
      return { data: await forwardQuery(query, UPSTREAM_GEO_BYPASS_FALLBACK, false, deadline), upstream: 'Fallback-NonECS' };
    } catch {
      return { data: buildServfail(query), upstream: 'Geo-Bypass-Failed' };
    }
  }
}

// Resolve DNS query with fallback and geo-bypass logic.
async function resolveQuery(query, clientIP, domain = '', env = undefined, deadline = Date.now() + DNS_DEADLINE_MS) {
  if (gatewayRequired(env)) {
    if (!isGatewayLocation(env.UPSTREAM_PRIMARY)) {
      return { data: buildServfail(query), upstream: 'Gateway-Unconfigured' };
    }
    const failOpen = gatewayFailOpen(env);
    const gatewayDeadline = failOpen ? deadline - GATEWAY_FAIL_OPEN_RESERVE_MS : deadline;
    const locations = [{ url: env.UPSTREAM_PRIMARY, label: 'Gateway', role: 'primary' }];
    if (isGatewayLocation(env.UPSTREAM_FALLBACK) &&
        new URL(env.UPSTREAM_FALLBACK).origin !== new URL(env.UPSTREAM_PRIMARY).origin) {
      locations.push({ url: env.UPSTREAM_FALLBACK, label: 'Gateway-Fallback', role: 'fallback' });
    }
    // Vì sao từng location bị bỏ qua. Ghi vào log khi phải rời Gateway, để
    // biết fail-open xảy ra do timeout, HTTP lỗi, SERVFAIL hay circuit đang mở.
    const reasons = [];
    for (const { url: location, label, role } of locations) {
      if (Date.now() >= gatewayDeadline) {
        reasons.push({ location: role, reason: 'deadline' });
        break;
      }
      const circuit = gatewayCircuit(env, location);
      const ticket = circuit?.acquire(UPSTREAM_TIMEOUT + 1000);
      if (ticket === null) {
        reasons.push({ location: role, reason: 'circuit_open' });
        continue;
      }
      let data: ArrayBuffer;
      try {
        data = await forwardQuery(query, location, true, gatewayDeadline);
      } catch (error) {
        circuit?.finish(ticket, !(error instanceof NonRetryableUpstreamError));
        recordGatewayFailure(location, error);
        if (error instanceof NonRetryableUpstreamError) {
          console.error(JSON.stringify({ event: 'gateway_rejected', location: role, reason: failureReason(error) }));
          return { data: buildServfail(query), upstream: 'Gateway-Rejected' };
        }
        reasons.push({ location: role, reason: failureReason(error) });
        continue;
      }
      // Even a SERVFAIL may be specific to this domain. The endpoint replied.
      circuit?.finish(ticket, false);
      if (!retryableServfail(data)) return { data, upstream: label };
      recordGatewayFailure(location, new Error('DNS SERVFAIL'));
      reasons.push({ location: role, reason: 'SERVFAIL' });
    }
    if (failOpen) {
      try {
        const data = await forwardQuery(query, env.GATEWAY_FAIL_OPEN_UPSTREAM, true, deadline);
        gatewayFailOpenCount++;
        console.warn(JSON.stringify({ event: 'gateway_fail_open', reasons }));
        return { data, upstream: 'NextDNS-FailOpen' };
      } catch (error) {
        /* No further resolver after the configured profile. */
        reasons.push({ location: 'fail_open', reason: failureReason(error) });
      }
    }
    console.error(JSON.stringify({ event: 'gateway_unavailable', reasons }));
    return { data: buildServfail(query), upstream: 'Gateway-Failed' };
  }

  const processed = injectECS(query, clientIP, domain);
  const ecsEligible = ECS_INJECTION_ENABLED && clientIP && clientIP !== 'unknown' &&
    (ECS_MODE !== 'selective' || isEcsAllowedDomain(domain));
  const primary = ecsEligible ? UPSTREAM_ECS : UPSTREAM_PRIMARY;
  const fallback = ecsEligible ? UPSTREAM_ECS_FALLBACK : UPSTREAM_FALLBACK;
  let result;
  let upstream = ecsEligible ? 'ECS' : 'Primary';
  try {
    result = await forwardQuery(processed, primary, false, deadline);
  } catch {
    try {
      result = await forwardQuery(processed, fallback, false, deadline);
      upstream = ecsEligible ? 'ECS-Fallback' : 'Fallback';
    } catch {
      return { data: buildServfail(query), upstream: 'Upstream-Failed' };
    }
  }

  if (result && hasLoopbackInAnswer(result) && isGeoBypassAllowed(domain)) {
    const bypass = await forwardGeoBypass(query, deadline);
    if (!hasLoopbackInAnswer(bypass.data)) return bypass;
    return { data: buildNxdomain(query), upstream: 'Geo-Blocked' };
  }

  return { data: result, upstream };
}

// ==================== HANDLERS ====================
async function handleDNSQuery(request, context) {
  const clientIP = request.headers.get('CF-Connecting-IP') || 'unknown';
  // CORS is opt-in (env CORS_ORIGIN); native browser/OS DoH never needs it
  const cors: Record<string, string> = CORS_ORIGIN
    ? { 'Access-Control-Allow-Origin': CORS_ORIGIN, 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Accept' }
    : {};

  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

  let query;
  if (request.method === 'POST') {
    // RFC 8484 §4.1. A missing header is tolerated so an existing client that
    // omits it keeps resolving; a header naming another type is refused.
    const contentType = request.headers.get('Content-Type');
    if (contentType && contentType.split(';')[0].trim().toLowerCase() !== 'application/dns-message') {
      return new Response('Unsupported media type', { status: 415, headers: cors });
    }
    const declared = Number(request.headers.get('Content-Length') || 0);
    if (declared > MAX_QUERY_BYTES) return new Response('Query too large', { status: 413, headers: cors });
    query = await request.arrayBuffer();
    if (query.byteLength > MAX_QUERY_BYTES) return new Response('Query too large', { status: 413, headers: cors });
  } else if (request.method === 'GET') {
    const dns = new URL(request.url).searchParams.get('dns');
    if (!dns) return new Response('Missing dns parameter', { status: 400, headers: cors });
    // base64url: 4 ký tự cho 3 byte.
    if (dns.length > Math.ceil(MAX_QUERY_BYTES / 3) * 4) return new Response('Query too large', { status: 413, headers: cors });
    try {
      const b64 = dns.replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '=='.slice(0, (4 - b64.length % 4) % 4);
      query = Uint8Array.from(atob(padded), c => c.charCodeAt(0)).buffer;
    } catch {
      // atob throws on malformed base64 — answer 400 instead of crashing
      return new Response('Invalid dns parameter', { status: 400, headers: cors });
    }
  } else {
    return new Response('Method not allowed', { status: 405, headers: cors });
  }

  // Reject anything that is not a well-formed query before it costs an upstream
  // request: a bare header is 12 bytes, QR=0 marks a query rather than a
  // response, and a query with no question has nothing to resolve.
  //
  // Đúng MỘT câu hỏi, và câu hỏi đó phải đọc trọn được. Client DoH thật luôn
  // gửi QDCOUNT=1 (RFC 9619 coi nhiều câu hỏi là không hợp lệ); chấp nhận nhiều
  // câu hỏi thì các nhánh trả lời sớm (NextDNS, geo-bypass, redirect) chỉ xét
  // câu đầu, để lọt chính sách cho các câu sau.
  const head = new Uint8Array(query);
  if (head.length < 12 || (head[2] & 0x80) !== 0 || ((head[4] << 8) | head[5]) !== 1 ||
      skipQuestions(head, 1) < 0 || !hasPlainQuestionName(head)) {
    return new Response('Malformed DNS query', { status: 400, headers: cors });
  }
  if ((head[2] & 0x78) !== 0) {
    return new Response(buildNotimp(query), { headers: dnsHeaders(cors, null) });
  }
  const deadline = Date.now() + DNS_DEADLINE_MS;

  // Block unwanted query types early to save upstream requests
  if (BLOCKED_QTYPES.size > 0) {
    const qtype = extractQtype(query);
    if (qtype !== null && BLOCKED_QTYPES.has(qtype)) {
      return new Response(buildNodata(query), {
        headers: dnsHeaders(cors, LOCAL_RESPONSE_TTL, { 'X-Blocked-Type': String(qtype) })
      });
    }
  }

  let queryDomain = '';

  const domains = extractAllDomains(query);
  for (const domain of domains) {
      if (!domain) continue;
      if (!queryDomain) queryDomain = domain;

      // Dedicated no-ECS resolver — send the original query to avoid leaking ECS.
      if (!gatewayRequired(context.env) && GEO_BYPASS_ENABLED && isGeoBypassDomain(domain)) {
        const bypass = await forwardGeoBypass(query, deadline);
        return new Response(bypass.data, {
          headers: dnsHeaders(cors, bypass.data, { 'X-Upstream': bypass.upstream })
        });
      }

      // Private TLD check (NXDOMAIN)
      if (BLOCK_PRIVATE_TLD && isDomainPrivate(domain)) {
        return new Response(buildNxdomain(query), {
          headers: dnsHeaders(cors, LOCAL_RESPONSE_TTL, { 'X-Blocked-Private': domain })
        });
      }

      // Ad block: R2 binary snapshot. Until a snapshot is active (cold start,
      // missing binding) the small bundled fallback list still blocks the
      // worst offenders.
      const binaryDecision = AD_BLOCK_ENABLED
        ? await ruleSnapshotManager.evaluate(domain, context.env?.RULES_BUCKET, context)
        : 'PASS';
      const snapshotHealth = ruleSnapshotManager.getHealth();
      const fallbackDecision = AD_BLOCK_ENABLED && (!snapshotHealth.active || binaryDecision === 'UNAVAILABLE') &&
          isFallbackDomainBlocked(domain)
        ? 'BLOCK'
        : 'PASS';
      if (binaryDecision === 'BLOCK' || fallbackDecision === 'BLOCK') {
        return new Response(buildNxdomain(query), {
          headers: dnsHeaders(cors, LOCAL_RESPONSE_TTL, { 'X-Blocked': domain })
        });
      }

      // NextDNS route: the original query (no ECS) goes to the NextDNS profile.
      // If NextDNS fails, fall through to the normal path so the site still
      // resolves, just without the profile's filtering.
      if (isNextDnsDomain(domain)) {
        try {
          const data = await forwardQuery(query, UPSTREAM_NEXTDNS, true, deadline);
          return new Response(data, {
            headers: dnsHeaders(cors, data, { 'X-Upstream': 'NextDNS' })
          });
        } catch (error) {
          lastNextDnsFailure = {
            error: error instanceof Error ? error.message : String(error),
            at: new Date().toISOString()
          };
        }
      }

      // DNS redirect: HTTPS (TYPE 65) must not leak the original target's
      // ipv4hint/ipv6hint. Return NODATA so the client falls back to A/AAAA
      // resolution for the rewritten target instead of bypassing the redirect.
      if (!gatewayRequired(context.env) && DNS_REDIRECT_ENABLED && redirectRules.has(domain) && (extractQtype(query) === 64 || extractQtype(query) === 65)) {
        return new Response(buildNodata(query), {
          headers: dnsHeaders(cors, LOCAL_RESPONSE_TTL, { 'X-Redirected-HTTPS': domain })
        });
      }

      // DNS redirect: rewrite QNAME, forward to upstream, rebuild response with CNAME + answers
      if (!gatewayRequired(context.env) && DNS_REDIRECT_ENABLED && redirectRules.has(domain)) {
        const targetDomain = redirectRules.get(domain);
        try {
          const rewritten = rewriteQname(query, targetDomain);
          const upstreamResult = await resolveQuery(rewritten, clientIP, targetDomain, context.env, deadline);
          const redirected = buildRedirectResponse(query, upstreamResult.data, targetDomain);
          return new Response(redirected, {
            headers: dnsHeaders(cors, redirected, {
              'X-Redirected': `${domain} -> ${targetDomain}`,
              'X-Upstream': upstreamResult.upstream
            })
          });
        } catch {
          // Redirect failed, fall through to normal resolution
        }
      }
  }

  // Forward to upstream
  try {
    // X-Upstream cho biết câu trả lời đến từ đâu (Gateway, Gateway-Fallback,
    // NextDNS-FailOpen, ...). Thiếu nó thì fail-open trông y hệt Gateway.
    const { data, upstream } = await resolveQuery(query, clientIP, queryDomain, context.env, deadline);
    return new Response(data, { headers: dnsHeaders(cors, data, { 'X-Upstream': upstream }) });
  } catch {
    return new Response('Upstream error', { status: 502, headers: cors });
  }
}

// ==================== ROUTING ====================
async function handleRequest(request, context) {
  applyEnvConfig(context.env);
  const path = new URL(request.url).pathname;
  const segments = path.split('/').filter(Boolean);
  const route = segments[0] || '';

  const bearerToken = context.env?.DOH_ACCESS_TOKEN || DOH_TOKEN;
  const authorized = !bearerToken || hasBearerToken(request, bearerToken, tokenMatches);
  if (path === '/health') {
    const headers = { 'Cache-Control': 'no-store' };
    if (!authorized) {
      return new Response('Unauthorized', { status: 401, headers });
    }
    if (request.method !== 'GET') {
      return new Response('Method Not Allowed', { status: 405, headers: { ...headers, Allow: 'GET' } });
    }
    const bucket = context.env?.RULES_BUCKET;
    // A real name, so readiness covers reading a rule shard and not only the index.
    const probe = await ruleSnapshotManager.evaluate('doubleclick.net', bucket, context);
    const snapshot = ruleSnapshotManager.getHealth();
    const ready = snapshot.active && probe !== 'UNAVAILABLE' &&
      (!gatewayRequired(context.env) || isGatewayLocation(context.env?.UPSTREAM_PRIMARY));
    const ageMs = snapshot.generatedAtMs === null ? null : Date.now() - snapshot.generatedAtMs;
    const ageSeconds = ageMs === null || ageMs < 0 ? null : Math.floor(ageMs / 1000);
    // Never expose raw R2 exception messages through /health.
    const reloadError = !snapshot.error ? null
      : snapshot.error === 'R2 bucket binding unavailable' ? 'binding_unavailable'
      : snapshot.error === 'R2 latest manifest missing' ? 'manifest_missing'
      : snapshot.error === 'Invalid latest.json schema' ? 'invalid_manifest'
      : snapshot.error === 'Rule binary SHA-256 mismatch' ? 'digest_mismatch'
      : 'reload_failed';
    const blocklistHash = snapshot.sha256;
    const rulesSource = snapshot.source;
    return Response.json({
      ready,
      rules_status: snapshot.status,
      rules_count: snapshot.ruleCount,
      // Rule shards in this isolate, or null when it holds the whole binary.
      rules_shards_loaded: snapshot.shardsLoaded,
      rules_cache: ruleSnapshotManager.getCacheStats(),
      snapshot_age_seconds: ageSeconds,
      snapshot_overdue: ageSeconds === null ? null : ageSeconds >= 86400,
      last_reload_success: snapshot.checkedAtMs === null ? null : new Date(snapshot.checkedAtMs).toISOString(),
      last_reload_error: reloadError,
      gateway_fail_open_count: gatewayFailOpenCount,
      gateway_circuits: {
        primary: circuitHealth(context.env, context.env?.UPSTREAM_PRIMARY),
        fallback: circuitHealth(context.env, context.env?.UPSTREAM_FALLBACK)
      },
      blocklist_sha256: blocklistHash,
      // Hash của file nguồn đã build ra snapshot này. blocklist_sha256 ở trên
      // là hash của binary, nên không so được với rules/blocklists.txt;
      // healthcheck.py edge so với trường này.
      source_sha256: snapshot.sourceSha256,
      // Commit đã build ra bản đang chạy. Worker nhận GIT_SHA từ deploy-worker.yml;
      // Pages có thể cung cấp CF_PAGES_COMMIT_SHA. Dùng để so commit trên GitHub
      // với bản đang phục vụ và phát hiện bản dự phòng chạy code cũ.
      version: context.env?.GIT_SHA || context.env?.CF_PAGES_COMMIT_SHA || null,
      runtime: context.env?.CF_PAGES ? 'pages' : 'worker',
      gateway_required: gatewayRequired(context.env),
      gateway_upstream_configured: isGatewayLocation(context.env?.UPSTREAM_PRIMARY),
      gateway_fail_open: gatewayFailOpen(context.env),
      rules_source: rulesSource
    }, { status: ready ? 200 : 503, headers });
  }

  // Keep path-token clients working and accept Bearer on the canonical DoH route.
  if (path === '/dns-query' && bearerToken && authorized) return handleDNSQuery(request, context);

  // When DOH_TOKEN is set, every route must be /<route>/<token>.
  // Wrong or missing token → 404 (indistinguishable from unknown routes).
  if (DOH_TOKEN) {
    if (segments.length !== 2 || !tokenMatches(segments[1], DOH_TOKEN)) {
      return new Response('Not Found', { status: 404 });
    }
  } else if (segments.length > 1) {
    return new Response('Not Found', { status: 404 });
  }

  if (route === 'dns-query') return handleDNSQuery(request, context);

  if (route === 'debug') {
    if (!DEBUG_ENABLED) return new Response('Not Found', { status: 404 });
    if (context.env?.RULES_BUCKET) {
      await ruleSnapshotManager.evaluate('', context.env.RULES_BUCKET, context);
    }
    const snapshotHealth = ruleSnapshotManager.getHealth();
    return new Response(JSON.stringify({
      upstreams: {
        primary: maskUpstream(UPSTREAM_PRIMARY),
        fallback: maskUpstream(UPSTREAM_FALLBACK),
        ecs: maskUpstream(UPSTREAM_ECS),
        ecsFallback: maskUpstream(UPSTREAM_ECS_FALLBACK),
        geoBypass: maskUpstream(UPSTREAM_GEO_BYPASS)
      },
      gatewayFailure: lastGatewayFailure,
      gatewayFailOpen: {
        enabled: gatewayFailOpen(context.env),
        upstream: gatewayFailOpen(context.env) ? 'NextDNS' : null,
        servedInIsolate: gatewayFailOpenCount
      },
      nextDns: { enabled: !!UPSTREAM_NEXTDNS, upstream: UPSTREAM_NEXTDNS ? new URL(UPSTREAM_NEXTDNS).hostname : null, domains: NEXTDNS_DOMAINS.size, lastFailure: lastNextDnsFailure },
      adBlock: { enabled: AD_BLOCK_ENABLED },
      ecs: {
        enabled: ECS_INJECTION_ENABLED,
        mode: ECS_MODE,
        allowlist: ECS_ALLOWLIST.size,
        prefixV4: `/${ECS_PREFIX_V4}`,
        prefixV6: `/${ECS_PREFIX_V6}`
      },
      blockedTypes: { ANY: BLOCK_ANY, AAAA: BLOCK_AAAA, PTR: BLOCK_PTR, HTTPS: BLOCK_HTTPS },
      privateTld: { enabled: BLOCK_PRIVATE_TLD, entries: privateTlds.size },
      dnsRedirect: { enabled: DNS_REDIRECT_ENABLED, rules: redirectRules.size },
      geoBypass: { enabled: GEO_BYPASS_ENABLED, entries: geoBypassDomains.size, primary: maskUpstream(UPSTREAM_GEO_BYPASS), fallback: maskUpstream(UPSTREAM_GEO_BYPASS_FALLBACK) },
      r2Snapshot: {
        status: snapshotHealth.status,
        sha256: snapshotHealth.sha256,
        ruleCount: snapshotHealth.ruleCount,
        source: snapshotHealth.source,
        active: snapshotHealth.active,
        error: snapshotHealth.error,
        fallbackRuleCount: FALLBACK_BLOCK_DOMAINS.length
      }
    }, null, 2), { headers: { 'Content-Type': 'application/json' } });
  }

  if (route === 'apple') {
    const host = new URL(request.url).hostname;
    const dohUrl = `https://${host}/dns-query${DOH_TOKEN ? `/${DOH_TOKEN}` : ''}`;
    const profileId = `com.serverless-edge-dns-gateway.${host}`;
    const uuidProfile = await hostUuid(host, 'profile');
    const uuidPayload = await hostUuid(host, 'dns-payload');
    const profile = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>DNSSettings</key>
            <dict>
                <key>DNSProtocol</key>
                <string>HTTPS</string>
                <key>ServerURL</key>
                <string>${dohUrl}</string>
            </dict>
            <key>PayloadDescription</key>
            <string>Configures device to use Serverless Edge DNS Gateway</string>
            <key>PayloadDisplayName</key>
            <string>Serverless Edge DNS Gateway</string>
            <key>PayloadIdentifier</key>
            <string>${profileId}.dnsSettings.managed</string>
            <key>PayloadType</key>
            <string>com.apple.dnsSettings.managed</string>
            <key>PayloadUUID</key>
            <string>${uuidPayload}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>ProhibitDisablement</key>
            <false/>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>This profile enables encrypted DNS (DNS over HTTPS) on iOS, iPadOS, and macOS devices.</string>
    <key>PayloadDisplayName</key>
    <string>Serverless Edge DNS Gateway - ${host}</string>
    <key>PayloadIdentifier</key>
    <string>${profileId}</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <!-- macOS 26 (Tahoe) chỉ nhận cấu hình DNS ở phạm vi System. Không khai
         khoá này thì profile mặc định về phạm vi User và máy từ chối cài với
         thông báo gây hiểu nhầm: "The 'VPN Service' payload could not be
         installed" — dù profile không hề chứa payload VPN nào (macOS hiện
         thực DNS settings bằng một network extension giống VPN). iOS bỏ qua
         khoá này vì profile ở đó vốn đã áp cho toàn thiết bị. -->
    <key>PayloadScope</key>
    <string>System</string>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>${uuidProfile}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>`;
    return new Response(profile, {
      headers: {
        'Content-Type': 'application/x-apple-aspen-config',
        'Content-Disposition': `attachment; filename="${host}.mobileconfig"`
      }
    });
  }

  // Unknown route — return 404 (landing page served as static index.html)
  return new Response('Not Found', { status: 404 });
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, {
      request,
      env,
      waitUntil: ctx.waitUntil.bind(ctx)
    });
  }
}

// Internal helpers exposed for the test suite in test/. The Workers runtime
// only calls the default export, so this is inert at runtime.
export const __internals = {
  skipName,
  skipQuestions,
  extractQtype,
  extractAllDomains,
  hasLoopbackInAnswer,
  minResponseTtl,
  dnsHeaders,
  buildEmptyResponse,
  buildNxdomain,
  buildNodata,
  buildServfail,
  isDomainPrivate,
  isGeoBypassDomain,
  isNextDnsDomain,
  isNextDnsLocation,
  forwardGeoBypass,
  getBundledRuleCounts: () => ({ privateTld: privateTlds.size, redirect: redirectRules.size, geoBypass: geoBypassDomains.size }),
  isFallbackDomainBlocked,
  injectECS,
  invalidDnsResponse,
  DNS_DEADLINE_MS,
  GATEWAY_FAIL_OPEN_RESERVE_MS,
  UPSTREAM_TIMEOUT,
  stripOPT,
  ipv6ToBytes,
  encodeDomainName,
  decodeName,
  rewriteQname,
  buildRedirectResponse,
  maskUpstream,
  tokenMatches,
  LOCAL_RESPONSE_TTL,
  MAX_RESPONSE_TTL,
  // Test-only accessors for the module-level filter state
  __setState({ priv, redirect, geoBypass }) {
    if (priv) privateTlds = priv;
    if (redirect) redirectRules = redirect;
    if (geoBypass) geoBypassDomains = geoBypass;
  },
  __resetState() {
    privateTlds = new Set(PRIVATE_TLD_ENTRIES);
    redirectRules = new Map(REDIRECT_RULE_ENTRIES);
    geoBypassDomains = new Set(GEO_BYPASS_DOMAINS);
  }
};
