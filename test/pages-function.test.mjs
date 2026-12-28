import assert from 'node:assert/strict';
import test from 'node:test';
import { query, response, makeRulesBucket } from './helpers.mjs';

// Pages phải chạy đúng mã Worker, kể cả khi thiếu binding RULES_BUCKET: không
// còn handler riêng nào có thể đi đường upstream khác.
const PRIMARY = 'https://primary.cloudflare-gateway.com/dns-query';
const SECONDARY = 'https://secondary.cloudflare-gateway.com/dns-query';
const PROFILE = 'https://dns.nextdns.io/test01';
let instance = 0;
const load = async () => (await import(`../functions/[[path]].js?pages=${instance++}`)).onRequest;

function context(env) {
  return {
    request: new Request('https://pages.example/dns-query', {
      method: 'POST', body: query(), headers: { 'Content-Type': 'application/dns-message' }
    }),
    env,
    waitUntil() {}
  };
}

for (const [name, bucket] of [['with', true], ['without', false]]) {
  test(`Pages ${name} RULES_BUCKET uses the Worker Gateway path and fail-open`, async t => {
    const onRequest = await load();
    const env = {
      GATEWAY_REQUIRED: 'true', GATEWAY_FAIL_OPEN: 'true', UPSTREAM_PRIMARY: PRIMARY,
      UPSTREAM_FALLBACK: SECONDARY, GATEWAY_FAIL_OPEN_UPSTREAM: PROFILE,
      ...(bucket ? { RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }) } : {})
    };
    const offline = new Set();
    const calls = [];
    t.mock.method(globalThis, 'fetch', async url => {
      calls.push(url);
      if (offline.has(url)) throw new Error('timeout');
      return new Response(response());
    });
    t.mock.method(console, 'warn', () => {});

    const ok = await onRequest(context(env));
    assert.equal(ok.headers.get('x-upstream'), 'Gateway');
    assert.deepEqual(calls, [PRIMARY]);

    offline.add(PRIMARY);
    calls.length = 0;
    const secondary = await onRequest(context(env));
    assert.equal(secondary.headers.get('x-upstream'), 'Gateway-Fallback');
    assert.deepEqual(calls, [PRIMARY, SECONDARY]);

    offline.add(SECONDARY);
    calls.length = 0;
    const failOpen = await onRequest(context(env));
    assert.equal(failOpen.headers.get('x-upstream'), 'NextDNS-FailOpen');
    assert.deepEqual(calls, [PRIMARY, SECONDARY, PROFILE]);

    offline.delete(PRIMARY);
    calls.length = 0;
    const recovered = await onRequest(context(env));
    assert.equal(recovered.headers.get('x-upstream'), 'Gateway');
    assert.deepEqual(calls, [PRIMARY]);
  });
}
