import assert from 'node:assert/strict';
import test from 'node:test';
import { query, rcodeOf } from './helpers.mjs';

const PRIMARY = 'https://primary.cloudflare-gateway.com/dns-query';
const FALLBACK = 'https://secondary.cloudflare-gateway.com/dns-query';

test('Pages keeps path-token clients and supports authenticated health and DoH probes', async t => {
  const { onRequest } = await import('../functions/[[path]].js?gateway');
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (new URL(url).pathname.startsWith('/rules/')) return new Response('ads.example\n');
    calls.push([url, options.redirect]);
    throw new Error('upstream unavailable');
  });
  const env = {
    DOH_TOKEN: 'legacy-token',
    DOH_ACCESS_TOKEN: 'probe-token',
    GATEWAY_REQUIRED: 'true',
    UPSTREAM_PRIMARY: PRIMARY,
    UPSTREAM_FALLBACK: 'https://dns.google/dns-query'
  };
  const call = (path, options) => onRequest({
    request: new Request('https://edge.example' + path, options),
    env, waitUntil() {}
  });
  assert.equal((await call('/health')).status, 401);
  const auth = { Authorization: 'Bearer probe-token' };
  const health = await call('/health', { headers: auth });
  assert.equal(health.status, 200);
  assert.equal(health.headers.get('cache-control'), 'no-store');
  assert.equal((await health.json()).gateway_required, true);
  for (const [path, headers] of [['/dns-query/legacy-token', {}], ['/dns-query', auth]]) {
    const result = await call(path, { method: 'POST', headers, body: query() });
    assert.equal(rcodeOf(await result.arrayBuffer()), 2);
  }
  assert.deepEqual(calls, [[PRIMARY, 'manual'], [PRIMARY, 'manual']]);
});

test('Workers and R2-bound Pages use Gateway fallback without ECS or geo-bypass', async t => {
  const { onRequest } = await import('../functions/[[path]].js');
  const env = {
    RULES_BUCKET: { async get() { return null; } },
    GATEWAY_REQUIRED: 'true',
    UPSTREAM_PRIMARY: PRIMARY,
    UPSTREAM_FALLBACK: FALLBACK,
    ECS_MODE: 'force'
  };
  const calls = [];
  const original = query({ questions: [{ name: 'x.com', type: 1 }] });
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push([url, options.redirect, options.body]);
    if (url === PRIMARY) throw new Error('primary unavailable');
    const answer = new Uint8Array(options.body.slice(0));
    answer[2] |= 0x80;
    return new Response(answer);
  });
  const health = await onRequest({ request: new Request('https://edge.example/health'), env, waitUntil() {} });
  assert.equal(health.status, 503);
  assert.equal((await health.json()).rules_source, 'embedded-fallback');

  const result = await onRequest({
    request: new Request('https://edge.example/dns-query', {
      method: 'POST', body: original, headers: { 'CF-Connecting-IP': '203.0.113.7' }
    }),
    env, waitUntil() {}
  });
  assert.equal(rcodeOf(await result.arrayBuffer()), 0);
  assert.deepEqual(calls, [[PRIMARY, 'manual', original], [FALLBACK, 'manual', original]]);
});
