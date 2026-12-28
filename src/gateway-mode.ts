export interface GatewayEnv {
  GATEWAY_REQUIRED?: string;
  GATEWAY_CIRCUIT_BREAKER?: string;
  GATEWAY_FAIL_OPEN?: string;
  GATEWAY_FAIL_OPEN_UPSTREAM?: string;
  UPSTREAM_PRIMARY?: string;
  UPSTREAM_FALLBACK?: string;
}

export function gatewayRequired(env: GatewayEnv): boolean {
  return env.GATEWAY_REQUIRED === 'true';
}

export function isGatewayLocation(value: string | undefined): value is string {
  if (!value) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' &&
      /^[a-z0-9-]+\.cloudflare-gateway\.com$/.test(url.hostname) &&
      url.pathname === '/dns-query' &&
      !url.port && !url.search && !url.hash && !url.username && !url.password;
  } catch {
    return false;
  }
}

// Only a configured NextDNS profile may be used as disaster recovery.
// Reject arbitrary HTTPS URLs, bare public NextDNS and redirects. This checks
// syntax, not account ownership or reachability.
export function gatewayFailOpen(env: GatewayEnv): boolean {
  const endpoint = env.GATEWAY_FAIL_OPEN_UPSTREAM;
  if (env.GATEWAY_FAIL_OPEN !== 'true' || !endpoint) return false;
  try {
    const url = new URL(endpoint);
    return url.protocol === 'https:' && /^(doh3\.)?dns\.nextdns\.io$/.test(url.hostname) &&
      /^\/[a-zA-Z0-9]{6}(?:\/[^/]*)?$/.test(url.pathname) &&
      !url.port && !url.search && !url.hash && !url.username && !url.password;
  } catch {
    return false;
  }
}

// Constant-time-ish token comparison to avoid trivial timing probes
export function tokenMatches(provided: string, expected: string): boolean {
  if (!provided || provided.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= provided.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

export function hasBearerToken(request: Request, token: string): boolean {
  const authorization = request.headers.get('Authorization');
  return !!authorization?.startsWith('Bearer ') && tokenMatches(authorization.slice(7), token);
}

// Validate configuration once per isolate. Retain only the current plan and
// rebuild if bindings change (also covers rotations and fail-open being disabled).
export function gatewayPlan(env: GatewayEnv) {
  const primary = env.UPSTREAM_PRIMARY;
  const fallback = env.UPSTREAM_FALLBACK;
  const locations = [];
  if (isGatewayLocation(primary)) {
    const origin = new URL(primary).origin;
    locations.push({ url: primary, origin, label: 'Gateway', role: 'primary' });
    if (isGatewayLocation(fallback) && new URL(fallback).origin !== origin) {
      locations.push({ url: fallback, origin: new URL(fallback).origin, label: 'Gateway-Fallback', role: 'fallback' });
    }
  }
  return {
    primary, fallback, locations,
    enabled: env.GATEWAY_FAIL_OPEN, profile: env.GATEWAY_FAIL_OPEN_UPSTREAM,
    failOpen: gatewayFailOpen(env) ? env.GATEWAY_FAIL_OPEN_UPSTREAM : undefined
  };
}
