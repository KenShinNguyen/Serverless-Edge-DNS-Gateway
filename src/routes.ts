// The routes that are not DNS: /health, /debug and the Apple profile. index.ts
// checks the tokens; /health answers 401 itself so that it stays uncached.
import { FALLBACK_BLOCK_DOMAINS, GEO_BYPASS_DOMAINS, PRIVATE_TLD_ENTRIES, REDIRECT_RULE_ENTRIES } from './bundled-rules.ts';
import type { Config } from './config.ts';
import { ECS_PREFIX_V4, ECS_PREFIX_V6 } from './dns-rewrite.ts';
import { gatewayFailOpen, gatewayRequired, isGatewayLocation } from './gateway-mode.ts';
import { circuitHealth, maskUpstream } from './resolver.ts';
import { globalMetricsEnabled } from './global-metrics.ts';
import type { RequestContext } from './state.ts';

export async function handleHealth(request: Request, ctx: RequestContext, authorized: boolean): Promise<Response> {
  const { env, state } = ctx;
  const headers = { 'Cache-Control': 'no-store' };
  if (!authorized) {
    return new Response('Unauthorized', { status: 401, headers });
  }
  if (request.method !== 'GET') {
    return new Response('Method Not Allowed', { status: 405, headers: { ...headers, Allow: 'GET' } });
  }
  // A real name, so readiness covers reading a rule shard and not only the index.
  const probe = await state.rules.evaluate('doubleclick.net', env.RULES_BUCKET, ctx);
  const snapshot = state.rules.getHealth();
  const ready = snapshot.active && probe !== 'UNAVAILABLE' &&
    (!gatewayRequired(env) || isGatewayLocation(env.UPSTREAM_PRIMARY));
  const ageMs = snapshot.generatedAtMs === null ? null : Date.now() - snapshot.generatedAtMs;
  const ageSeconds = ageMs === null || ageMs < 0 ? null : Math.floor(ageMs / 1000);
  // Never expose raw R2 exception messages through /health.
  const reloadError = !snapshot.error ? null
    : snapshot.error === 'R2 bucket binding unavailable' ? 'binding_unavailable'
    : snapshot.error === 'R2 latest manifest missing' ? 'manifest_missing'
    : snapshot.error === 'Invalid latest.json schema' ? 'invalid_manifest'
    : snapshot.error === 'Rule binary SHA-256 mismatch' ? 'digest_mismatch'
    : 'reload_failed';
  return Response.json({
    ready,
    rules_status: snapshot.status,
    rules_count: snapshot.ruleCount,
    // Rule shards in this isolate, or null when it holds the whole binary.
    rules_shards_loaded: snapshot.shardsLoaded,
    rules_cache: state.rules.getCacheStats(),
    snapshot_age_seconds: ageSeconds,
    snapshot_overdue: ageSeconds === null ? null : ageSeconds >= 86400,
    last_reload_success: snapshot.checkedAtMs === null ? null : new Date(snapshot.checkedAtMs).toISOString(),
    last_reload_error: reloadError,
    gateway_fail_open_count: state.gatewayFailOpenCount,
    gateway_circuits: {
      primary: circuitHealth(ctx, env.UPSTREAM_PRIMARY),
      fallback: circuitHealth(ctx, env.UPSTREAM_FALLBACK)
    },
    blocklist_sha256: snapshot.sha256,
    // Hash của file nguồn đã build ra snapshot này. blocklist_sha256 ở trên
    // là hash của binary, nên không so được với rules/blocklists.txt;
    // healthcheck.py edge so với trường này.
    source_sha256: snapshot.sourceSha256,
    // Commit đã build ra bản đang chạy. Worker nhận GIT_SHA từ deploy-worker.yml;
    // Pages có thể cung cấp CF_PAGES_COMMIT_SHA. Dùng để so commit trên GitHub
    // với bản đang phục vụ và phát hiện bản dự phòng chạy code cũ.
    version: env.GIT_SHA || env.CF_PAGES_COMMIT_SHA || null,
    runtime: env.CF_PAGES ? 'pages' : 'worker',
    gateway_required: gatewayRequired(env),
    gateway_upstream_configured: isGatewayLocation(env.UPSTREAM_PRIMARY),
    gateway_fail_open: gatewayFailOpen(env),
    rules_source: snapshot.source
  }, { status: ready ? 200 : 503, headers });
}

export async function handleDebug(ctx: RequestContext): Promise<Response> {
  const { env, config, state } = ctx;
  const { nextDns } = config.upstreams;
  if (env.RULES_BUCKET) {
    await state.rules.evaluate('', env.RULES_BUCKET, ctx);
  }
  const snapshotHealth = state.rules.getHealth();
  return new Response(JSON.stringify({
    upstreams: {
      primary: maskUpstream(config.upstreams.primary),
      fallback: maskUpstream(config.upstreams.fallback),
      ecs: maskUpstream(config.upstreams.ecs),
      ecsFallback: maskUpstream(config.upstreams.ecsFallback),
      geoBypass: maskUpstream(config.upstreams.geoBypass)
    },
    gatewayFailure: state.lastGatewayFailure,
    gatewayFailOpen: {
      enabled: gatewayFailOpen(env),
      upstream: gatewayFailOpen(env) ? 'NextDNS' : null,
      servedInIsolate: state.gatewayFailOpenCount
    },
    nextDns: {
      enabled: !!nextDns,
      upstream: nextDns ? new URL(nextDns).hostname : null,
      domains: config.nextDnsDomains.size,
      lastFailure: state.lastNextDnsFailure
    },
    adBlock: { enabled: true },
    ecs: {
      enabled: config.ecsMode !== 'off',
      mode: config.ecsMode,
      allowlist: config.ecsAllowlist.size,
      prefixV4: `/${ECS_PREFIX_V4}`,
      prefixV6: `/${ECS_PREFIX_V6}`
    },
    blockedTypes: config.blockTypes,
    privateTld: { enabled: config.blockPrivateTld, entries: PRIVATE_TLD_ENTRIES.length },
    dnsRedirect: { enabled: true, rules: REDIRECT_RULE_ENTRIES.length },
    geoBypass: { enabled: true, entries: GEO_BYPASS_DOMAINS.length, primary: maskUpstream(config.upstreams.geoBypass), fallback: maskUpstream(config.upstreams.geoBypassFallback) },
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

// Deterministic UUID (v5-style, SHA-1 based) derived from the deployment
// hostname — keeps the Apple profile identity stable across downloads so a
// reinstall replaces the existing profile instead of stacking duplicates
async function hostUuid(host: string, salt: string): Promise<string> {
  const data = new TextEncoder().encode(`serverless-edge-dns-gateway:${salt}:${host}`);
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-1', data));
  hash[6] = (hash[6] & 0x0f) | 0x50; // version 5
  hash[8] = (hash[8] & 0x3f) | 0x80; // RFC 4122 variant
  const hex = [...hash.slice(0, 16)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export async function handleAppleProfile(request: Request, config: Config): Promise<Response> {
  const host = new URL(request.url).hostname;
  const dohUrl = `https://${host}/dns-query${config.dohToken ? `/${config.dohToken}` : ''}`;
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

// Reading a report never issues a DNS query or touches the rule cache.
export async function handleMetrics(request: Request, ctx: RequestContext, authorized: boolean): Promise<Response> {
  const headers = { 'Cache-Control': 'private, no-store', 'Vary': 'Authorization' };
  if (!authorized) return new Response('Unauthorized', { status: 401, headers });
  if (request.method !== 'GET') return new Response('Method Not Allowed', {
    status: 405, headers: { ...headers, Allow: 'GET' }
  });
  const params = new URL(request.url).searchParams;
  const scope = params.get('scope') ?? 'isolate';
  if (scope !== 'isolate' && scope !== 'global') return new Response('Invalid scope', { status: 400, headers });
  const minutes = params.get('minutes') ?? '60';
  if (minutes !== '15' && minutes !== '60') return new Response('Expected 15 or 60 minutes', { status: 400, headers });
  const { state, env } = ctx;
  const window = minutes === '15' ? 15 : 60;
  const enabled = globalMetricsEnabled(env);
  if (scope === 'global') {
    if (!enabled) return new Response('Global metrics disabled', { status: 503, headers });
    try {
      return Response.json(await state.globalMetrics.snapshot(env, window, Date.now()), { headers });
    } catch {
      return new Response('Analytics unavailable', { status: 502, headers });
    }
  }
  const rules = state.rules.getHealth();
  return Response.json({
    ...state.metrics.snapshot(window, Date.now()),
    global_enabled: enabled,
    runtime: env.CF_PAGES ? 'pages' : 'worker',
    rules: { status: rules.status, count: rules.ruleCount, shards_loaded: rules.shardsLoaded },
    cache: state.rules.getCacheStats(),
    rules_io: state.rules.getIoStats(),
    // Gateway lookups that an answer cache in this isolate would have saved.
    dns_repeats: state.repeats.snapshot(),
    circuits: {
      primary: circuitHealth(ctx, env.UPSTREAM_PRIMARY),
      fallback: circuitHealth(ctx, env.UPSTREAM_FALLBACK)
    }
  }, { headers });
}
