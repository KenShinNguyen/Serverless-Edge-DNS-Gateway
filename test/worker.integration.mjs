// Exercise Wrangler's actual bundle with local R2 and a deterministic DoH upstream.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { unstable_readConfig } from 'wrangler';
import { query, response, rcodeOf, counts } from './helpers.mjs';

test('bundled Worker serves the compiled snapshot and routes DoH', { timeout: 60000 }, async t => {
  const config = unstable_readConfig({ config: 'wrangler.jsonc' });
  const manifest = JSON.parse(await readFile('dist/rules/latest.json', 'utf8'));
  const gateway = 'https://mock.cloudflare-gateway.com/dns-query';
  const calls = [];
  let unavailable = false;
  const mf = new Miniflare(await convertV4MiniflareOptions({
    workers: [{
      modules: true,
      scriptPath: 'dist/worker/index.js',
      compatibilityDate: config.compatibility_date,
      compatibilityFlags: config.compatibility_flags,
      r2Buckets: config.r2_buckets.map(bucket => bucket.binding),
      bindings: {
        ...config.vars, UPSTREAM_PRIMARY: gateway, DOH_TOKEN: 'local-only', GIT_SHA: 'local-build'
      },
      async outboundService(request) {
        calls.push({ url: request.url, body: await request.arrayBuffer() });
        if (unavailable) return new Response(null, { status: 503 });
        return new Response(response({
          questions: [{ name: 'google.com', type: 1 }],
          answers: [{ name: 'google.com', rdata: [192, 0, 2, 1] }]
        }), { headers: { 'Content-Type': 'application/dns-message' } });
      }
    }]
  }));
  t.after(() => mf.dispose());
  const bucket = await mf.getR2Bucket('RULES_BUCKET');
  await bucket.put(manifest.key, await readFile('dist/rules/' + manifest.object));
  await bucket.put(`compiled/shards-${manifest.sha256}.bin`, await readFile('dist/rules/' + manifest.shardObject));
  await bucket.put('compiled/latest.json', JSON.stringify(manifest));

  const origin = 'https://worker.test';
  const headers = { Authorization: 'Bearer local-only' };
  assert.equal((await mf.dispatchFetch(origin + '/health')).status, 401);
  // A slow runner can exceed the one-second foreground R2 budget.
  let status;
  for (let attempt = 1; attempt <= 5; attempt++) {
    const health = await mf.dispatchFetch(origin + '/health', { headers });
    status = await health.json();
    if (health.status === 503 && status.rules_status === 'uninitialized' && attempt < 5) continue;
    assert.equal(health.status, 200, JSON.stringify(status));
    break;
  }
  assert.equal(status.ready, true);
  assert.equal(status.version, 'local-build');
  assert.equal(status.rules_source, 'r2');
  assert.equal(status.rules_count, manifest.rules);
  assert.equal(status.rules_shards_loaded, 1);
  // Only the shard should need a Cache API lookup on a fresh local binding.
  assert.equal(status.rules_cache.misses, 1);
  assert.equal(status.rules_cache.hits, 0);
  assert.equal(status.blocklist_sha256, manifest.sha256);
  assert.equal(status.source_sha256, manifest.sourceSha256);

  async function dns(name, type = 1) {
    const body = query({ questions: [{ name, type }] });
    const result = await mf.dispatchFetch(origin + '/dns-query', {
      method: 'POST', body, headers: { ...headers, 'Content-Type': 'application/dns-message' }
    });
    assert.equal(result.status, 200);
    assert.match(result.headers.get('content-type'), /^application\/dns-message/);
    const data = await result.arrayBuffer();
    return { body, data, headers: result.headers, rcode: rcodeOf(data) };
  }

  const blocked = await dns('doubleclick.net');
  assert.equal(blocked.rcode, 3);
  assert.equal(blocked.headers.get('x-blocked'), 'doubleclick.net');
  assert.equal((await dns('printer.lan')).rcode, 3);
  const any = await dns('google.com', 255);
  assert.equal(any.headers.get('x-blocked-type'), '255');
  assert.equal(counts(any.data).an, 0);
  assert.equal(calls.length, 0);
  const control = await dns('google.com');
  assert.equal(control.rcode, 0);
  assert.equal(counts(control.data).an, 1);
  assert.deepEqual(calls, [{ url: gateway, body: control.body }]);

  assert.equal((await mf.dispatchFetch(origin + '/metrics')).status, 401);
  const metrics = await (await mf.dispatchFetch(origin + '/metrics?minutes=15', { headers })).json();
  assert.equal(metrics.totals.queries, 4);
  assert.equal(metrics.totals.blocked, 3);
  assert.equal(metrics.series.length, 15);
  assert.equal(metrics.global_enabled, false);
  assert.equal(metrics.rules_io.r2_reads, metrics.cache.misses + 1);
  assert.equal(metrics.rules_io.shard_followers, 0);
  assert.equal(metrics.rules_io.manifest_cache_hits, 0);

  // No fail-open profile is bound here. An outage must not use a public DNS server.
  if (config.vars.GATEWAY_CIRCUIT_BREAKER === 'true') {
    unavailable = true;
    calls.length = 0;
    for (let i = 0; i < 4; i++) assert.equal((await dns('google.com')).rcode, 2);
    assert.deepEqual(calls.map(c => c.url), [gateway, gateway, gateway]);
    const health = await mf.dispatchFetch(origin + '/health', { headers });
    const { gateway_circuits } = await health.json();
    assert.equal(gateway_circuits.primary.state, 'open');
    assert.equal(gateway_circuits.primary.skipped, 1);
    assert.equal(gateway_circuits.fallback, null);
    const outage = await (await mf.dispatchFetch(origin + '/metrics', { headers })).json();
    assert.equal(outage.totals.servfail, 4);
    assert.equal(outage.totals.gateway_errors, 3); // The fourth query skipped the open circuit.
    assert.equal(outage.totals.fail_open, 0);
  }
});
