// The DoH endpoint (RFC 8484): read the query, apply local policy, then resolve.
import {
  FALLBACK_BLOCK_DOMAINS,
  GEO_BYPASS_DOMAINS,
  PRIVATE_TLD_ENTRIES,
  REDIRECT_RULE_ENTRIES,
} from './bundled-rules.ts';
import {
  DNS_DEADLINE_MS,
  LOCAL_RESPONSE_TTL,
  MAX_QUERY_BYTES,
  MAX_RESPONSE_TTL,
  type Config,
} from './config.ts';
import { buildRedirectResponse, rewriteQname } from './dns-rewrite.ts';
import {
  buildNodata,
  buildNotimp,
  buildNxdomain,
  extractAllDomains,
  extractQtype,
  hasPlainQuestionName,
  matchesSuffix,
  minResponseTtl,
  retryableServfail,
  skipQuestions,
} from './dns-wire.ts';
import { gatewayRequired } from './gateway-mode.ts';
import { forwardGeoBypass, forwardQuery, resolveQuery, type Answer } from './resolver.ts';
import type { RequestContext } from './state.ts';

type HeaderMap = Record<string, string>;

const privateTlds: ReadonlySet<string> = new Set(PRIVATE_TLD_ENTRIES);
const redirectRules: ReadonlyMap<string, string> = new Map(REDIRECT_RULE_ENTRIES);
const geoBypassDomains: ReadonlySet<string> = new Set(GEO_BYPASS_DOMAINS);
const fallbackBlocklist: ReadonlySet<string> = new Set(FALLBACK_BLOCK_DOMAINS);

function safeDiagnosticHeaders(extra: HeaderMap): HeaderMap {
  const safe: HeaderMap = {};
  for (const [name, value] of Object.entries(extra)) {
    // DNS labels are arbitrary wire bytes. Omit diagnostic headers when the
    // domain contains controls or non-ASCII bytes rather than throwing 500.
    if (value.length > 256 || !/^[\x20-\x7E]*$/.test(value)) continue;
    safe[name] = value;
  }
  return safe;
}

// Response headers for a DNS message, with the freshness lifetime derived from
// the record TTLs. Every DoH query that reaches the Worker counts against the
// Workers Free 100k/day quota, so letting the client reuse an answer for its
// TTL directly saves requests.
// `body` is either a response buffer to read TTLs out of, an explicit TTL in
// seconds for a locally synthesised answer, or null for "must not be reused".
// `private`: an answer can depend on the token and the client subnet, and
// `public` would let a shared cache store it despite the Authorization header.
export function dnsHeaders(cors: HeaderMap, body: ArrayBuffer | number | null, extra: HeaderMap = {}): HeaderMap {
  const ttl = body === null || typeof body === 'number' ? body : minResponseTtl(body);
  return {
    ...cors,
    ...safeDiagnosticHeaders(extra),
    'Content-Type': 'application/dns-message',
    'Cache-Control': ttl === null ? 'no-store' : `private, max-age=${Math.min(ttl, MAX_RESPONSE_TTL)}`
  };
}

function isServfail(data: ArrayBuffer): boolean {
  return (new Uint8Array(data)[3] & 0x0f) === 2;
}

function isBlockedType(config: Config, qtype: number | null): boolean {
  const { ANY, AAAA, PTR, HTTPS } = config.blockTypes;
  return (ANY && qtype === 255) || (AAAA && qtype === 28) || (PTR && qtype === 12) || (HTTPS && qtype === 65);
}

/** The query bytes, or the HTTP error to answer with. */
async function readQuery(request: Request, cors: HeaderMap): Promise<ArrayBuffer | Response> {
  if (request.method === 'POST') {
    // RFC 8484 §4.1. A missing header is tolerated so an existing client that
    // omits it keeps resolving; a header naming another type is refused.
    const contentType = request.headers.get('Content-Type');
    if (contentType && contentType.split(';')[0].trim().toLowerCase() !== 'application/dns-message') {
      return new Response('Unsupported media type', { status: 415, headers: cors });
    }
    const declared = Number(request.headers.get('Content-Length') || 0);
    if (declared > MAX_QUERY_BYTES) return new Response('Query too large', { status: 413, headers: cors });
    const query = await request.arrayBuffer();
    if (query.byteLength > MAX_QUERY_BYTES) return new Response('Query too large', { status: 413, headers: cors });
    return query;
  }
  if (request.method === 'GET') {
    const dns = new URL(request.url).searchParams.get('dns');
    if (!dns) return new Response('Missing dns parameter', { status: 400, headers: cors });
    // base64url: 4 ký tự cho 3 byte. Chặn sớm để không giải mã chuỗi quá dài;
    // làm tròn lên nên vẫn lọt tối đa 2 byte, phải kiểm lại sau khi giải mã.
    if (dns.length > Math.ceil(MAX_QUERY_BYTES / 3) * 4) return new Response('Query too large', { status: 413, headers: cors });
    try {
      const b64 = dns.replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '=='.slice(0, (4 - b64.length % 4) % 4);
      const decoded = atob(padded);
      if (decoded.length > MAX_QUERY_BYTES) return new Response('Query too large', { status: 413, headers: cors });
      return Uint8Array.from(decoded, c => c.charCodeAt(0)).buffer;
    } catch {
      // atob throws on malformed base64 — answer 400 instead of crashing
      return new Response('Invalid dns parameter', { status: 400, headers: cors });
    }
  }
  return new Response('Method not allowed', { status: 405, headers: cors });
}

/** The answer that local policy gives for `domain`, or null to resolve it normally. */
async function applyDomainPolicy(
  query: ArrayBuffer,
  domain: string,
  clientIP: string,
  cors: HeaderMap,
  ctx: RequestContext,
  deadline: number
): Promise<Response | null> {
  const { env, config, state } = ctx;
  const gatewayMode = gatewayRequired(env);
  const local = (body: ArrayBuffer, name: string, value: string) =>
    new Response(body, { headers: dnsHeaders(cors, LOCAL_RESPONSE_TTL, { [name]: value }) });

  // Dedicated no-ECS resolver — send the original query to avoid leaking ECS.
  if (!gatewayMode && matchesSuffix(geoBypassDomains, domain)) {
    const bypass = await forwardGeoBypass(query, config, deadline);
    ctx.servfail = isServfail(bypass.data);
    return new Response(bypass.data, { headers: dnsHeaders(cors, bypass.data, { 'X-Upstream': bypass.upstream }) });
  }

  if (config.blockPrivateTld && matchesSuffix(privateTlds, domain)) {
    ctx.block = 'private';
    return local(buildNxdomain(query), 'X-Blocked-Private', domain);
  }

  // Ad block: R2 binary snapshot. Until a snapshot is active (cold start,
  // missing binding) the small bundled fallback list still blocks the
  // worst offenders.
  const decision = await state.rules.evaluate(domain, env.RULES_BUCKET, ctx);
  const rulesMissing = state.rules.getLoadedVersion() === null || decision === 'UNAVAILABLE';
  if (decision === 'BLOCK' || (rulesMissing && matchesSuffix(fallbackBlocklist, domain))) {
    ctx.block = 'domain';
    return local(buildNxdomain(query), 'X-Blocked', domain);
  }

  // NextDNS route: the original query (no ECS) goes to the NextDNS profile.
  // If NextDNS fails, or answers with a SERVFAIL that carries no policy or
  // DNSSEC decision, fall through to the normal path so the site still
  // resolves, just without the profile's filtering.
  if (config.upstreams.nextDns && matchesSuffix(config.nextDnsDomains, domain)) {
    try {
      const data = await forwardQuery(query, config.upstreams.nextDns, true, deadline);
      if (retryableServfail(data)) throw new Error('DNS SERVFAIL');
      ctx.servfail = isServfail(data);
      return new Response(data, { headers: dnsHeaders(cors, data, { 'X-Upstream': 'NextDNS' }) });
    } catch (error) {
      state.lastNextDnsFailure = {
        error: error instanceof Error ? error.message : String(error),
        at: new Date().toISOString()
      };
    }
  }

  const target = gatewayMode ? undefined : redirectRules.get(domain);
  if (target === undefined) return null;

  // DNS redirect: SVCB/HTTPS (TYPE 64/65) must not leak the original target's
  // ipv4hint/ipv6hint. Return NODATA so the client falls back to A/AAAA
  // resolution for the rewritten target instead of bypassing the redirect.
  const qtype = extractQtype(query);
  if (qtype === 64 || qtype === 65) return local(buildNodata(query), 'X-Redirected-HTTPS', domain);

  // Rewrite QNAME, forward to upstream, rebuild response with CNAME + answers.
  try {
    const answer = await resolveQuery(rewriteQname(query, target), clientIP, target, ctx, deadline);
    const redirected = buildRedirectResponse(query, answer.data, target);
    ctx.servfail = isServfail(redirected);
    return new Response(redirected, {
      headers: dnsHeaders(cors, redirected, {
        'X-Redirected': `${domain} -> ${target}`,
        'X-Upstream': answer.upstream
      })
    });
  } catch {
    return null; // Redirect failed, fall through to normal resolution
  }
}

interface EarlyQuery {
  ctx: RequestContext;
  answer: Promise<Answer>;
}

// In a new isolate the rules for `domain` may still have to come from R2. Ask
// Gateway at the same time instead of after it, so the client waits for the
// slower of the two and not for their sum. The rules still decide: a blocked
// name gets the local answer and the Gateway reply is dropped. Gateway mode
// only, so no public resolver ever sees a name the rules would have blocked.
function startEarly(query: ArrayBuffer, domain: string, clientIP: string, ctx: RequestContext, deadline: number): EarlyQuery | null {
  const { env, config, state } = ctx;
  if (!gatewayRequired(env) || !state.rules.mustLoad(domain, env.RULES_BUCKET)) return null;
  // Names that do not go to Gateway, or that are almost certainly blocked.
  if ((config.blockPrivateTld && matchesSuffix(privateTlds, domain)) || matchesSuffix(fallbackBlocklist, domain) ||
      (config.upstreams.nextDns && matchesSuffix(config.nextDnsDomains, domain))) return null;
  // Its own context: a dropped query must not add to this request's metrics.
  const own = { ...ctx };
  const answer = resolveQuery(query, clientIP, domain, own, deadline);
  answer.catch(() => {}); // Handled when awaited; a dropped one has no reader.
  return { ctx: own, answer };
}

export async function handleDNSQuery(request: Request, ctx: RequestContext): Promise<Response> {
  const start = Date.now();
  const { config } = ctx;
  const clientIP = request.headers.get('CF-Connecting-IP') || 'unknown';
  // CORS is opt-in (env CORS_ORIGIN); native browser/OS DoH never needs it
  const cors: HeaderMap = config.corsOrigin
    ? { 'Access-Control-Allow-Origin': config.corsOrigin, 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Accept' }
    : {};

  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

  const query = await readQuery(request, cors);
  if (query instanceof Response) return query;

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
  const response = await answerQuestion(query, clientIP, cors, ctx);
  ctx.state.metrics.record(ctx, start, Date.now(), ctx.env.DNS_ANALYTICS);
  return response;
}

async function answerQuestion(query: ArrayBuffer, clientIP: string, cors: HeaderMap, ctx: RequestContext): Promise<Response> {
  const { config } = ctx;
  const arrivedAt = Date.now();
  const deadline = arrivedAt + DNS_DEADLINE_MS;

  // Block unwanted query types early to save upstream requests
  const qtype = extractQtype(query);
  if (isBlockedType(config, qtype)) {
    ctx.block = 'type';
    return new Response(buildNodata(query), {
      headers: dnsHeaders(cors, LOCAL_RESPONSE_TTL, { 'X-Blocked-Type': String(qtype) })
    });
  }

  // Empty for a query about the root zone, which no rule can match.
  const domain = extractAllDomains(query)[0] ?? '';
  const early = domain ? startEarly(query, domain, clientIP, ctx, deadline) : null;
  const handled = domain ? await applyDomainPolicy(query, domain, clientIP, cors, ctx, deadline) : null;
  if (handled) {
    if (early) {
      early.ctx.discarded = true;
      // Let the attempt finish so that its circuit breaker ticket is returned.
      ctx.waitUntil(early.answer.catch(() => {}));
    }
    return handled;
  }

  try {
    // X-Upstream cho biết câu trả lời đến từ đâu (Gateway, Gateway-Fallback,
    // NextDNS-FailOpen, ...). Thiếu nó thì fail-open trông y hệt Gateway.
    const { data, upstream } = await (early?.answer ?? resolveQuery(query, clientIP, domain, ctx, deadline));
    if (early) {
      ctx.gatewayErrors = early.ctx.gatewayErrors;
      ctx.failOpen = early.ctx.failOpen;
    }
    ctx.servfail = isServfail(data);
    // Gateway answers only: elsewhere the answer can depend on the client subnet.
    if (gatewayRequired(ctx.env) && !ctx.failOpen && !ctx.servfail) {
      ctx.state.repeats.record(query, data, arrivedAt, Date.now());
    }
    return new Response(data, { headers: dnsHeaders(cors, data, { 'X-Upstream': upstream }) });
  } catch {
    return new Response('Upstream error', { status: 502, headers: cors });
  }
}
