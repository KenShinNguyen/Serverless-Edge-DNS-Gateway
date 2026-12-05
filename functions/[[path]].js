// ==================== CONFIG ====================
// NEVER commit a personal Cloudflare Gateway location here. This repository is
// public: a hardcoded Gateway URL is inherited by everyone who forks it, so
// their DNS traffic is routed through — and logged against — the owner's Zero
// Trust account. Point UPSTREAM_PRIMARY / UPSTREAM_FALLBACK at your own
// locations through the Pages environment variables instead (store them as
// secrets), then redeploy. The defaults below are public resolvers so a fresh
// fork resolves correctly out of the box, and two different providers so the
// failover below is a real failover.
//
// Gateway-required mode (GATEWAY_REQUIRED=true) ignores these defaults
// entirely: it serves only from env.UPSTREAM_PRIMARY / env.UPSTREAM_FALLBACK
// and fails closed, so an unset variable there means SERVFAIL, not a silent
// downgrade to a public resolver.
const UPSTREAM_PRIMARY = 'https://cloudflare-dns.com/dns-query';
const UPSTREAM_FALLBACK = 'https://dns.google/dns-query';
const UPSTREAM_GEO_BYPASS = 'https://dns.quad9.net/dns-query'; // Re-resolve without ECS when geo-block returns loopback
const UPSTREAM_TIMEOUT = 5000;

// Refresh interval for ALL lists (blocklist, allowlists, private TLDs, redirect rules)
const ALL_LISTS_REFRESH_INTERVAL = 3600000; // 1 hour

const AD_BLOCK_ENABLED = true;
const BLOCKLIST_URL = '/rules/blocklists.txt';
const ALLOWLIST_URL = '/rules/allowlists.txt';

const ECS_INJECTION_ENABLED = true;
const ECS_PREFIX_V4 = 24;
const ECS_PREFIX_V6 = 48;

// Block query types early to save Cloudflare Pages requests
const BLOCK_ANY = false;    // TYPE 255 — ANY queries
const BLOCK_AAAA = false;   // TYPE 28  — IPv6 queries
const BLOCK_PTR = false;    // TYPE 12  — Reverse DNS
const BLOCK_HTTPS = false;  // TYPE 65  — HTTPS record queries

// Block private/internal TLDs and router domains
const BLOCK_PRIVATE_TLD = true;
const PRIVATE_TLD_URL = '/rules/private_tlds.txt';

// DNS redirect/rewrite (local CNAME overrides)
const DNS_REDIRECT_ENABLED = true;
const REDIRECT_RULES_URL = '/rules/redirect_rules.txt';

// Dedicated Quad9 Upstream Domains
const MULLVAD_UPSTREAM_ENABLED = true;
const MULLVAD_UPSTREAM_URL = '/rules/quad9_upstream.txt';

// /debug endpoint — set to true only when needed, false by default to avoid unnecessary requests
const DEBUG_ENABLED = false;

// Pre-compiled regex patterns for performance
const IPV4_MAPPED_REGEX = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i;
const IPV6_VALID_REGEX = /^[0-9a-f:]+$/i;
const IPV6_GROUP_REGEX = /^[0-9a-f]+$/i;

// ==================== STATE ====================
let adBlocklist = new Set();
let adAllowlist = new Set();
let privateTlds = new Set();
let redirectRules = new Map(); // domain → target domain
let mullvadUpstreamDomains = new Set();
let blocklistLastFetch = 0;
let nextRefreshAt = 0;
let blocklistPromise = null;
let blocklistsFetched = false; // Track if lists have been fetched at least once

// ==================== AD BLOCK ====================
async function readRuleFile(path, context) {
  const request = new Request(new URL(path, context.request.url), {
    signal: AbortSignal.timeout(15000)
  });
  const assets = context.env?.ASSETS;
  const response = assets ? await assets.fetch(request) : await fetch(request);
  if (!response.ok || response.headers.get('content-type')?.includes('text/html')) {
    throw new Error(`Cannot load ${path} (HTTP ${response.status})`);
  }
  return response;
}

// Search complete lines in the generated, bytewise-sorted ASCII list. Keeping
// the text intact avoids allocating one JS string and Set entry per domain.
class SortedDomains {
  constructor(text, size, digest) {
    this.text = text;
    this.size = size;
    this.digest = digest;
  }

  has(domain) {
    let low = 0;
    let high = this.text.length;
    while (low < high) {
      const middle = low + Math.floor((high - low) / 2);
      const start = middle === low ? low : this.text.lastIndexOf('\n', middle - 1) + 1;
      const end = this.text.indexOf('\n', start);
      const entry = this.text.slice(start, end);
      if (entry === domain) return true;
      if (entry < domain) low = end + 1;
      else high = start;
    }
    return false;
  }
}

async function fetchBlocklist(context) {
  const response = await readRuleFile(BLOCKLIST_URL, context);
  const bytes = new Uint8Array(await response.arrayBuffer());
  const decoder = new TextDecoder();
  const newline = bytes.subarray(0, 128).indexOf(10);
  if (newline !== -1 && bytes[0] === 35) {
    const header = decoder.decode(bytes.subarray(0, newline));
    if (header.startsWith('# sorted-ascii-v1 ')) {
      const meta = /^# sorted-ascii-v1 ([1-9]\d*) ([a-f0-9]{64})$/.exec(header);
      const payload = bytes.subarray(newline + 1);
      if (!meta || !payload.length || payload.at(-1) !== 10) throw new Error('Invalid generated blocklist');
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', payload));
      const hex = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
      if (hex !== meta[2]) throw new Error('Incomplete or modified generated blocklist');
      return new SortedDomains(decoder.decode(payload), Number(meta[1]), meta[2]);
    }
  }
  // Unmarked files, including older deployments, can be unordered.
  return parseList(decoder.decode(bytes), BLOCKLIST_URL, true);
}

async function fetchList(path, context, required = false) {
  const response = await readRuleFile(path, context);
  return parseList(await response.text(), path, required);
}

function parseList(text, path, required) {
  const domains = new Set();
  for (const line of text.split('\n')) {
    const domain = line.trim();
    if (!domain || domain.startsWith('#') || domain.startsWith('!')) continue;
    if (!/^[a-z0-9_.-]+$/i.test(domain)) throw new Error(`Invalid domain in ${path}`);
    domains.add(domain.toLowerCase());
  }
  if (required && !domains.size) throw new Error(`Empty rule file: ${path}`);
  return domains;
}

async function fetchRedirectRules(context) {
  const response = await readRuleFile(REDIRECT_RULES_URL, context);
  const text = await response.text();
  const rules = new Map();
  for (const line of text.split('\n')) {
    const entry = line.trim();
    if (!entry || entry.startsWith('#') || entry.startsWith('!')) continue;
    const parts = entry.toLowerCase().split(/\s+/);
    if (parts.length !== 2) throw new Error('Invalid redirect rule');
    rules.set(parts[0], parts[1]);
  }
  return rules;
}

async function refreshBlocklists(context) {
  try {
    const [block, allow, privateList, redirects, dedicated] = await Promise.all([
      AD_BLOCK_ENABLED && fetchBlocklist(context),
      AD_BLOCK_ENABLED && fetchList(ALLOWLIST_URL, context, true),
      BLOCK_PRIVATE_TLD && fetchList(PRIVATE_TLD_URL, context, true),
      DNS_REDIRECT_ENABLED && fetchRedirectRules(context),
      MULLVAD_UPSTREAM_ENABLED && fetchList(MULLVAD_UPSTREAM_URL, context)
    ]);
    // Publish a complete generation so allow and block rules always agree.
    if (AD_BLOCK_ENABLED) { adBlocklist = block; adAllowlist = allow; }
    if (BLOCK_PRIVATE_TLD) privateTlds = privateList;
    if (DNS_REDIRECT_ENABLED) redirectRules = redirects;
    if (MULLVAD_UPSTREAM_ENABLED) mullvadUpstreamDomains = dedicated;
    blocklistsFetched = true;
    blocklistLastFetch = Date.now();
    nextRefreshAt = blocklistLastFetch + ALL_LISTS_REFRESH_INTERVAL;
  } catch (error) {
    nextRefreshAt = Date.now() + 60000;
    console.warn('DNS rule refresh failed:', error.message);
  } finally {
    blocklistPromise = null;
  }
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
const BLOCKED_QTYPES = getBlockedQtypes();

// A standard DNS query has one question. The first QNAME has no prior name to reference.
function readQuestion(buffer) {
  const bytes = new Uint8Array(buffer);
  if (bytes.length < 17 || bytes.length > 65535 || (bytes[2] & 0x80) ||
      bytes[4] !== 0 || bytes[5] !== 1) return null;
  const labels = [];
  let offset = 12;
  while (offset < bytes.length) {
    const length = bytes[offset++];
    if (offset - 12 + length > 255) return null;
    if (length === 0) {
      if (offset + 4 > bytes.length) return null;
      return { domain: labels.join('.').toLowerCase(), type: bytes[offset] * 256 + bytes[offset + 1] };
    }
    if (length > 63 || offset + length > bytes.length) return null;
    const label = String.fromCharCode(...bytes.subarray(offset, offset + length));
    // Escape literal dots and non-printable octets in DNS presentation format.
    labels.push(label.replace(/[.\\\x00-\x20\x7f-\xff]/g, char =>
      '\\' + String(char.charCodeAt(0)).padStart(3, '0')));
    offset += length;
  }
  return null;
}

function hasLoopbackInAnswer(buf) {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return false;
    const qd = (v[4] << 8) | v[5];
    const an = (v[6] << 8) | v[7];
    if (an === 0) return false;

    let off = 12;
    // Skip Question Section
    for (let i = 0; i < qd; i++) {
      while (off < v.length) {
        const len = v[off];
        if (len === 0) { off++; break; }
        if ((len & 0xC0) === 0xC0) { off += 2; break; }
        off += len + 1;
      }
      off += 4; // Type + Class
    }

    // Parse Answer Section
    for (let i = 0; i < an; i++) {
      // Skip Name (can be compressed)
      while (off < v.length) {
        const len = v[off];
        if (len === 0) { off++; break; }
        if ((len & 0xC0) === 0xC0) { off += 2; break; }
        off += len + 1;
      }
      if (off + 10 > v.length) break;
      const type = (v[off] << 8) | v[off + 1];
      const cls = (v[off + 2] << 8) | v[off + 3];
      const rdlen = (v[off + 8] << 8) | v[off + 9];
      off += 10;
      if (type === 1 && cls === 1 && rdlen === 4) { // Type A, Class IN, Length 4
        if (v[off] === 127 && v[off + 1] === 0 && v[off + 2] === 0 && v[off + 3] === 1) return true;
      }
      off += rdlen;
    }
  } catch { }
  return false;
}

function matchesSuffix(domain, entries) {
  let start = 0;
  while (true) {
    if (entries.has(domain.slice(start))) return true;
    const dot = domain.indexOf('.', start);
    if (dot === -1) return false;
    start = dot + 1;
  }
}

// Build NXDOMAIN response (RCODE=3) - Domain does not exist
// Mirrors query flags (Opcode, AA, TC, RD) per RFC 1035
function buildNxdomain(query) {
  const v = new Uint8Array(query);
  if (v.length < 12) {
    // Malformed query → SERVFAIL
    const sf = new Uint8Array(12);
    sf[2] = 0x84; sf[3] = 0x82; // QR=1, Opcode=0, AA=1, TC=0, RD=0, RA=1, RCODE=2
    return sf.buffer;
  }
  let qEnd = 12;
  while (qEnd < v.length) {
    const len = v[qEnd];
    if (len === 0) { qEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qEnd += 2; break; }
    qEnd += len + 1;
  }
  qEnd += 4; // QTYPE + QCLASS
  const res = new Uint8Array(qEnd);
  res.set(v.slice(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror Opcode/AA/TC/RD from query
  res[3] = 0x80 | 0x03;           // RA=1, RCODE=3 (NXDOMAIN)
  res[4] = 0; res[5] = 1; // QDCOUNT=1
  res[6] = 0; res[7] = 0; // ANCOUNT=0
  res[8] = 0; res[9] = 0; // NSCOUNT=0
  res[10] = 0; res[11] = 0; // ARCOUNT=0
  return res.buffer;
}

// NODATA response: RCODE=0 (NOERROR), ANCOUNT=0 — domain exists but no records of this type
function buildNodata(query) {
  const v = new Uint8Array(query);
  if (v.length < 12) {
    const sf = new Uint8Array(12);
    sf[2] = 0x84; sf[3] = 0x80;
    return sf.buffer;
  }
  let qEnd = 12;
  while (qEnd < v.length) {
    const len = v[qEnd];
    if (len === 0) { qEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qEnd += 2; break; }
    qEnd += len + 1;
  }
  qEnd += 4;
  const res = new Uint8Array(qEnd);
  res.set(v.slice(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror flags
  res[3] = 0x80;                  // RA=1, RCODE=0 (NOERROR)
  res[4] = 0; res[5] = 1;
  res[6] = 0; res[7] = 0; // ANCOUNT=0
  res[8] = 0; res[9] = 0;
  res[10] = 0; res[11] = 0;
  return res.buffer;
}

function buildServfail(query) {
  const v = new Uint8Array(query);
  if (v.length < 12) {
    const sf = new Uint8Array(12);
    sf[2] = 0x84; sf[3] = 0x82; // QR=1, AA=1, RA=1, RCODE=2
    return sf.buffer;
  }
  let qEnd = 12;
  while (qEnd < v.length) {
    const len = v[qEnd];
    if (len === 0) { qEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qEnd += 2; break; }
    qEnd += len + 1;
  }
  qEnd += 4;
  const res = new Uint8Array(qEnd);
  res.set(v.slice(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror Opcode/AA/TC/RD
  res[3] = 0x80 | 0x02;           // RA=1, RCODE=2 (SERVFAIL)
  res[4] = 0; res[5] = 1;
  res[6] = 0; res[7] = 0;
  res[8] = 0; res[9] = 0;
  res[10] = 0; res[11] = 0;
  return res.buffer;
}

// ==================== ECS INJECTION ====================
// Inject EDNS Client Subnet (ECS) into DNS query per RFC 7871
// Adds client subnet info for geo-optimized CDN responses
function injectECS(query, clientIP) {
  if (!ECS_INJECTION_ENABLED || !clientIP || clientIP === 'unknown') return query;
  try {
    const v = new Uint8Array(query);
    if (v.length < 12) return query;

    // Strip existing OPT records
    const clean = stripOPT(v);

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
      const byteLen = Math.ceil(prefixLen / 8);
      addrBytes = parts.slice(0, byteLen).map(Number);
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

// Strip existing OPT (EDNS) records from DNS query
// Validates rdata bounds and correctly rebuilds ARCOUNT
function stripOPT(view) {
  let off = 12;
  const qd = (view[4] << 8) | view[5];
  for (let i = 0; i < qd && off < view.length; i++) {
    while (off < view.length) {
      const l = view[off];
      if (l === 0) { off++; break; }
      if ((l & 0xC0) === 0xC0) { off += 2; break; }
      off += l + 1;
    }
    off += 4;
  }
  const an = (view[6] << 8) | view[7];
  const ns = (view[8] << 8) | view[9];
  for (let i = 0; i < an + ns && off < view.length; i++) {
    while (off < view.length) {
      const l = view[off];
      if (l === 0) { off++; break; }
      if ((l & 0xC0) === 0xC0) { off += 2; break; }
      off += l + 1;
    }
    if (off + 10 > view.length) break;
    off += 10 + ((view[off + 8] << 8) | view[off + 9]);
  }
  // Parse AR section: iterate each record, keep non-OPT, drop TYPE=41
  const ar = (view[10] << 8) | view[11];
  let arOff = off;
  const keptRecords = [];
  for (let i = 0; i < ar && arOff < view.length; i++) {
    const recStart = arOff;
    // Skip Name
    while (arOff < view.length) {
      const l = view[arOff];
      if (l === 0) { arOff++; break; }
      if ((l & 0xC0) === 0xC0) { arOff += 2; break; }
      arOff += l + 1;
    }
    if (arOff + 10 > view.length) break;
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
  let qnameEnd = 12;
  while (qnameEnd < v.length) {
    const len = v[qnameEnd];
    if (len === 0) { qnameEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qnameEnd += 2; break; }
    qnameEnd += len + 1;
  }
  const targetWire = encodeDomainName(targetDomain);
  const afterQname = v.subarray(qnameEnd);
  const result = new Uint8Array(12 + targetWire.length + afterQname.length);
  result.set(v.subarray(0, 12));
  result.set(targetWire, 12);
  result.set(afterQname, 12 + targetWire.length);
  return result.buffer;
}

function buildRedirectResponse(originalQuery, upstreamResponse, originalDomain, targetDomain) {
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

  let oQEnd = 12;
  oQEnd = decodeName(qv, 12).nextOff + 4;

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
async function forwardQuery(query, upstream) {
  const res = await fetch(upstream, {
    method: 'POST',
    headers: { 'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message' },
    body: query,
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT)
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return await res.arrayBuffer();
}

function gatewayMode(env) {
  return env.GATEWAY_REQUIRED === 'true';
}

function gatewayLocation(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && /^[a-z0-9-]+\.cloudflare-gateway\.com$/.test(url.hostname) &&
      url.pathname === '/dns-query' && !url.port && !url.search && !url.hash &&
      !url.username && !url.password;
  } catch {
    return false;
  }
}

// Resolve DNS query with fallback and geo-bypass logic
// Returns SERVFAIL on upstream errors, NXDOMAIN for geo-blocked domains
async function resolveQuery(query, clientIP, env) {
  if (gatewayMode(env)) {
    if (!gatewayLocation(env.UPSTREAM_PRIMARY)) return buildServfail(query);
    for (const upstream of [env.UPSTREAM_PRIMARY, env.UPSTREAM_FALLBACK]) {
      if (!gatewayLocation(upstream)) continue;
      try {
        return await forwardQuery(query, upstream);
      } catch {
        // Only a configured Gateway location may serve as the fallback.
      }
    }
    return buildServfail(query);
  }

  const processed = injectECS(query, clientIP);
  let result;
  try {
    result = await forwardQuery(processed, env.UPSTREAM_PRIMARY || UPSTREAM_PRIMARY);
  } catch {
    try {
      result = await forwardQuery(processed, env.UPSTREAM_FALLBACK || UPSTREAM_FALLBACK);
    } catch {
      // Both primary and fallback upstream failed
      return buildServfail(query);
    }
  }

  // If response contains 127.0.0.1, re-resolve via geo-bypass upstream (without ECS geo-lock)
  if (result && hasLoopbackInAnswer(result)) {
    try {
      const respMullvad = await forwardQuery(processed, UPSTREAM_GEO_BYPASS);
      if (!hasLoopbackInAnswer(respMullvad)) return respMullvad;
      // Mullvad success nhưng vẫn có loopback → geo-block thực sự
      return buildNxdomain(query);
    } catch {
      // Mullvad upstream failed (timeout or network error)
      return buildServfail(query);
    }
  }

  return result;
}

// ==================== HELPERS ====================
// Ensure blocklists are loaded (await on first load, background refresh after)
async function ensureBlocklistsLoaded(context) {
  if (Date.now() >= nextRefreshAt) {
    blocklistPromise ??= refreshBlocklists(context);
    if (blocklistsFetched) context.waitUntil(blocklistPromise);
    else await blocklistPromise;
  }
  return blocklistsFetched;
}

// ==================== HANDLERS ====================
async function handleDNSQuery(request, context) {
  const clientIP = request.headers.get('CF-Connecting-IP') || 'unknown';
  const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Accept, Authorization' };

  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

  const token = context.env?.DOH_ACCESS_TOKEN;
  if (token && !hasAccess(request, '/dns-query', token)) {
    return new Response('Unauthorized', { status: 401, headers: { ...cors, 'WWW-Authenticate': 'Bearer', 'Cache-Control': 'no-store' } });
  }
  if (token) cors['Cache-Control'] = 'private, no-store';

  let query;
  if (request.method === 'POST') {
    query = await request.arrayBuffer();
  } else if (request.method === 'GET') {
    const dns = new URL(request.url).searchParams.get('dns');
    if (!dns) return new Response('Missing dns parameter', { status: 400, headers: cors });
    if (dns.length > 87380 || !/^[A-Za-z0-9_-]+={0,2}$/.test(dns)) {
      return new Response('Invalid dns parameter', { status: 400, headers: cors });
    }
    try {
      query = Uint8Array.from(atob(dns.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)).buffer;
    } catch {
      return new Response('Invalid dns parameter', { status: 400, headers: cors });
    }
  } else {
    return new Response('Method not allowed', { status: 405, headers: cors });
  }

  const question = readQuestion(query);
  if (!question) return new Response('Invalid DNS question', { status: 400, headers: cors });
  const { domain, type } = question;
  if (BLOCKED_QTYPES.has(type)) {
    return new Response(buildNodata(query), {
      headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Blocked-Type': String(type) }
    });
  }

  if (AD_BLOCK_ENABLED || BLOCK_PRIVATE_TLD || DNS_REDIRECT_ENABLED || MULLVAD_UPSTREAM_ENABLED) {
    if (!await ensureBlocklistsLoaded(context)) {
      return new Response(buildServfail(query), {
        headers: { ...cors, 'Content-Type': 'application/dns-message', 'Cache-Control': 'no-store' }
      });
    }

    // Private TLD check (NXDOMAIN)
    if (BLOCK_PRIVATE_TLD && matchesSuffix(domain, privateTlds)) {
      return new Response(buildNxdomain(query), {
        headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Blocked-Private': domain }
      });
    }

    // Ad block check (NXDOMAIN)
    if (AD_BLOCK_ENABLED && !matchesSuffix(domain, adAllowlist) && matchesSuffix(domain, adBlocklist)) {
      return new Response(buildNxdomain(query), {
        headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Blocked': domain }
      });
    }

    // Mullvad Dedicated Upstream
    if (!gatewayMode(context.env) && MULLVAD_UPSTREAM_ENABLED && matchesSuffix(domain, mullvadUpstreamDomains)) {
      try {
        const processed = injectECS(query, clientIP);
        const data = await forwardQuery(processed, UPSTREAM_GEO_BYPASS);
        return new Response(data, {
          headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Upstream': 'Mullvad' }
        });
      } catch {
        return new Response(buildServfail(query), {
          headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Upstream': 'Mullvad-Failed' }
        });
      }
    }

    // DNS redirect: rewrite QNAME, forward to upstream, rebuild response with CNAME + answers
    if (DNS_REDIRECT_ENABLED && redirectRules.has(domain)) {
      const targetDomain = redirectRules.get(domain);
      try {
        const rewritten = rewriteQname(query, targetDomain);
        const upstreamData = await resolveQuery(rewritten, clientIP, context.env);
        const redirected = buildRedirectResponse(query, upstreamData, domain, targetDomain);
        return new Response(redirected, {
          headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Redirected': `${domain} -> ${targetDomain}` }
        });
      } catch {
        // Redirect failed, fall through to normal resolution
      }
    }
  }

  // Forward to upstream
  try {
    const data = await resolveQuery(query, clientIP, context.env);
    return new Response(data, {
      headers: { ...cors, 'Content-Type': 'application/dns-message' }
    });
  } catch {
    return new Response('Upstream error', { status: 502, headers: cors });
  }
}

// ==================== ROUTING ====================
function hasAccess(request, route, token) {
  const path = new URL(request.url).pathname;
  return path === route
    ? request.headers.get('Authorization') === `Bearer ${token}`
    : path === `${route}/${encodeURIComponent(token)}`;
}

async function handleRequest(request, context) {
  const path = new URL(request.url).pathname;

  const token = context.env?.DOH_ACCESS_TOKEN;
  if (path === '/dns-query' || (token && path.startsWith('/dns-query/'))) return handleDNSQuery(request, context);

  if (path === '/health') {
    if (token && !hasAccess(request, '/health', token)) {
      return new Response('Unauthorized', { status: 401 });
    }
    const ready = await ensureBlocklistsLoaded(context);
    return Response.json({
      ready,
      blocklist_sha256: adBlocklist.digest ?? null,
      gateway_required: gatewayMode(context.env)
    }, {
      status: ready ? 200 : 503,
      headers: { 'Cache-Control': 'no-store' }
    });
  }

  if (path === '/debug') {
    if (!DEBUG_ENABLED) return new Response('Not Found', { status: 404 });
    if (AD_BLOCK_ENABLED || BLOCK_PRIVATE_TLD || DNS_REDIRECT_ENABLED) {
      await ensureBlocklistsLoaded(context);
    }
    return new Response(JSON.stringify({
      adBlock: { enabled: AD_BLOCK_ENABLED, blocklist: adBlocklist.size, allowlist: adAllowlist.size, lastFetch: blocklistLastFetch ? new Date(blocklistLastFetch).toISOString() : 'never' },
      ecs: { enabled: ECS_INJECTION_ENABLED, prefixV4: `/${ECS_PREFIX_V4}`, prefixV6: `/${ECS_PREFIX_V6}` },
      blockedTypes: { ANY: BLOCK_ANY, AAAA: BLOCK_AAAA, PTR: BLOCK_PTR, HTTPS: BLOCK_HTTPS },
      privateTld: { enabled: BLOCK_PRIVATE_TLD, entries: privateTlds.size },
      dnsRedirect: { enabled: DNS_REDIRECT_ENABLED, rules: redirectRules.size },
      mullvadUpstream: { enabled: MULLVAD_UPSTREAM_ENABLED, entries: mullvadUpstreamDomains.size }
    }, null, 2), { headers: { 'Content-Type': 'application/json' } });
  }

  if (path === '/apple' || (token && path.startsWith('/apple/'))) {
    if (token && !hasAccess(request, '/apple', token)) {
      return new Response('Unauthorized', { status: 401, headers: { 'Cache-Control': 'no-store', 'WWW-Authenticate': 'Bearer' } });
    }
    const host = new URL(request.url).hostname;
    const dohUrl = `https://${host}/dns-query${token ? '/' + encodeURIComponent(token) : ''}`;
    const uuid1 = crypto.randomUUID();
    const uuid2 = crypto.randomUUID();
    const uuid3 = crypto.randomUUID();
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
            <string>com.cloudflare.${uuid1}.dnsSettings.managed</string>
            <key>PayloadType</key>
            <string>com.apple.dnsSettings.managed</string>
            <key>PayloadUUID</key>
            <string>${uuid3}</string>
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
    <string>com.cloudflare.${uuid2}</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>${uuid2}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>`;
    return new Response(profile, {
      headers: {
        'Content-Type': 'application/x-apple-aspen-config',
        'Cache-Control': 'private, no-store',
        'Referrer-Policy': 'no-referrer',
        'Content-Disposition': `attachment; filename="${host}.mobileconfig"`
      }
    });
  }

  // Unknown route — return 404 (landing page served as static index.html)
  return new Response('Not Found', { status: 404 });
}

export async function onRequest(context) {
  return handleRequest(context.request, context);
}
