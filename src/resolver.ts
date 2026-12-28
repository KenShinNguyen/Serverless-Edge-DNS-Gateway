// Sending a query upstream: Cloudflare Gateway with circuit breaker and fail-open,
// or the public resolvers with ECS and geo-bypass.
import { GATEWAY_FAIL_OPEN_RESERVE_MS, UPSTREAM_TIMEOUT, type Config } from './config.ts';
import {
  buildNxdomain,
  buildServfail,
  hasLoopbackInAnswer,
  invalidDnsResponse,
  matchesSuffix,
  retryableServfail,
} from './dns-wire.ts';
import { injectECS } from './dns-rewrite.ts';
import { GatewayCircuit } from './gateway-circuit.ts';
import { gatewayFailOpen, gatewayRequired, isGatewayLocation } from './gateway-mode.ts';
import type { IsolateState, RequestContext } from './state.ts';

// `upstream` is reported to the client in the X-Upstream header.
export interface Answer {
  data: ArrayBuffer;
  upstream: string;
}

// Mask upstream hostnames in /debug output so a personal Gateway URL is
// never exposed verbatim (first hostname label truncated to 3 chars)
export function maskUpstream(url: string): string {
  try {
    const u = new URL(url);
    const labels = u.hostname.split('.');
    labels[0] = labels[0].length > 3 ? labels[0].slice(0, 3) + '***' : '***';
    return `${u.protocol}//${labels.join('.')}${u.pathname}`;
  } catch { return '***'; }
}

function gatewayCircuit({ env, state }: RequestContext, location: string): GatewayCircuit | null {
  if (env.GATEWAY_CIRCUIT_BREAKER !== 'true') return null;
  const key = new URL(location).origin;
  let circuit = state.circuits.get(key);
  if (!circuit) {
    circuit = new GatewayCircuit();
    state.circuits.set(key, circuit);
  }
  return circuit;
}

export function circuitHealth(ctx: RequestContext, location: string | undefined) {
  if (!gatewayRequired(ctx.env) || !isGatewayLocation(location)) return null;
  return gatewayCircuit(ctx, location)?.health() ?? null;
}

// A refusal/redirect or an ambiguous response is not evidence of an outage.
class NonRetryableUpstreamError extends Error {}

// Lý do một lần thử Gateway thất bại, đủ để chẩn đoán qua Observability mà
// không lộ URL location (có slug riêng) hay nội dung truy vấn.
function failureReason(error: unknown): string {
  if (!(error instanceof Error)) return String(error).slice(0, 120);
  return `${error.name}: ${error.message}`.replace(/https?:\/\/\S+/g, '<url>').slice(0, 120);
}

function recordGatewayFailure(state: IsolateState, location: string, error: unknown): void {
  state.lastGatewayFailure = {
    location: maskUpstream(location),
    error: error instanceof Error ? error.message : String(error),
    name: error instanceof Error ? error.name : 'unknown',
    at: new Date().toISOString()
  };
}

export async function forwardQuery(
  query: ArrayBuffer,
  upstream: string,
  gatewayOnly: boolean,
  deadline: number
): Promise<ArrayBuffer> {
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

// Geo-bypass always sends the original query without ECS and has an
// independent no-ECS fallback so the path survives one public resolver outage.
export async function forwardGeoBypass(query: ArrayBuffer, config: Config, deadline: number): Promise<Answer> {
  try {
    return { data: await forwardQuery(query, config.upstreams.geoBypass, false, deadline), upstream: 'Quad9-NonECS' };
  } catch {
    try {
      return { data: await forwardQuery(query, config.upstreams.geoBypassFallback, false, deadline), upstream: 'Fallback-NonECS' };
    } catch {
      return { data: buildServfail(query), upstream: 'Geo-Bypass-Failed' };
    }
  }
}

function isGeoBypassAllowed(config: Config, domain: string): boolean {
  if (config.geoBypassMode === 'disabled') return false;
  if (config.geoBypassMode === 'legacy-loopback') return true;
  return matchesSuffix(config.geoBypassAllowlist, domain);
}

// Resolve DNS query with fallback and geo-bypass logic.
export async function resolveQuery(
  query: ArrayBuffer,
  clientIP: string,
  domain: string,
  ctx: RequestContext,
  deadline: number
): Promise<Answer> {
  const { env, config, state } = ctx;
  if (gatewayRequired(env)) {
    const primary = env.UPSTREAM_PRIMARY;
    if (!isGatewayLocation(primary)) {
      return { data: buildServfail(query), upstream: 'Gateway-Unconfigured' };
    }
    const failOpen = gatewayFailOpen(env) ? env.GATEWAY_FAIL_OPEN_UPSTREAM : undefined;
    const gatewayDeadline = failOpen ? deadline - GATEWAY_FAIL_OPEN_RESERVE_MS : deadline;
    const locations = [{ url: primary, label: 'Gateway', role: 'primary' }];
    if (isGatewayLocation(env.UPSTREAM_FALLBACK) &&
        new URL(env.UPSTREAM_FALLBACK).origin !== new URL(primary).origin) {
      locations.push({ url: env.UPSTREAM_FALLBACK, label: 'Gateway-Fallback', role: 'fallback' });
    }
    // Vì sao từng location bị bỏ qua. Ghi vào log khi phải rời Gateway, để
    // biết fail-open xảy ra do timeout, HTTP lỗi, SERVFAIL hay circuit đang mở.
    const reasons: Array<{ location: string; reason: string }> = [];
    for (const { url: location, label, role } of locations) {
      if (Date.now() >= gatewayDeadline) {
        reasons.push({ location: role, reason: 'deadline' });
        break;
      }
      const circuit = gatewayCircuit(ctx, location);
      const ticket = circuit ? circuit.acquire(UPSTREAM_TIMEOUT + 1000) : 0;
      if (ticket === null) {
        reasons.push({ location: role, reason: 'circuit_open' });
        continue;
      }
      let data: ArrayBuffer;
      try {
        data = await forwardQuery(query, location, true, gatewayDeadline);
      } catch (error) {
        circuit?.finish(ticket, !(error instanceof NonRetryableUpstreamError));
        ctx.gatewayErrors = (ctx.gatewayErrors ?? 0) + 1;
        recordGatewayFailure(state, location, error);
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
      ctx.gatewayErrors = (ctx.gatewayErrors ?? 0) + 1;
      recordGatewayFailure(state, location, new Error('DNS SERVFAIL'));
      reasons.push({ location: role, reason: 'SERVFAIL' });
    }
    if (failOpen) {
      try {
        const data = await forwardQuery(query, failOpen, true, deadline);
        ctx.failOpen = true;
        state.gatewayFailOpenCount++;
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

  // ECS_MODE 'off' never attaches a subnet, 'selective' only for the allowlist.
  const useEcs = clientIP !== 'unknown' && config.ecsMode !== 'off' &&
    (config.ecsMode !== 'selective' || matchesSuffix(config.ecsAllowlist, domain));
  const processed = useEcs ? injectECS(query, clientIP) : query;
  const primary = useEcs ? config.upstreams.ecs : config.upstreams.primary;
  const fallback = useEcs ? config.upstreams.ecsFallback : config.upstreams.fallback;
  let result: ArrayBuffer;
  let upstream = useEcs ? 'ECS' : 'Primary';
  try {
    result = await forwardQuery(processed, primary, false, deadline);
  } catch {
    try {
      result = await forwardQuery(processed, fallback, false, deadline);
      upstream = useEcs ? 'ECS-Fallback' : 'Fallback';
    } catch {
      return { data: buildServfail(query), upstream: 'Upstream-Failed' };
    }
  }

  if (hasLoopbackInAnswer(result) && isGeoBypassAllowed(config, domain)) {
    const bypass = await forwardGeoBypass(query, config, deadline);
    if (!hasLoopbackInAnswer(bypass.data)) return bypass;
    return { data: buildNxdomain(query), upstream: 'Geo-Blocked' };
  }

  return { data: result, upstream };
}
