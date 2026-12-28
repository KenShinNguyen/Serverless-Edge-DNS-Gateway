import test from 'node:test';
import assert from 'node:assert/strict';
import { DnsMetrics } from '../src/metrics.ts';
import { query, response, makeRulesBucket, matchingAnswer, rcodeOf } from './helpers.mjs';

const primary = 'https://primary.cloudflare-gateway.com/dns-query';
const secondary = 'https://secondary.cloudflare-gateway.com/dns-query';
const profile = 'https://dns.nextdns.io/test01';
let instance = 0;
async function setup(env) {
  const worker = (await import('../src/index.ts?metrics=' + instance++)).default;
  return (path, token, method = 'GET', body) => worker.fetch(new Request('https://worker.example' + path, {
    method, body, headers: token ? { Authorization: 'Bearer ' + token, 'CF-Connecting-IP': '203.0.113.11' } : {}
  }), env, { waitUntil() {} });
}

test('metrics refuses unauthenticated access, including deployments without any secret', async () => {
  const open = await setup({});
  assert.equal((await open('/metrics')).status, 401);
  const send = await setup({ DOH_TOKEN: 'device', DOH_ACCESS_TOKEN: 'admin' });
  for (const token of [null, 'device', 'wrong']) {
    const res = await send('/metrics', token);
    assert.equal(res.status, 401);
    assert.match(res.headers.get('cache-control'), /no-store/);
  }
  assert.equal((await send('/metrics/device')).status, 404);
  assert.equal((await send('/metrics?token=admin')).status, 401);
  assert.equal((await send('/metrics', 'admin', 'POST')).status, 405);
  assert.equal((await send('/metrics?minutes=10000', 'admin')).status, 400);
  const res = await send('/metrics', 'admin');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('cache-control'), /no-store/);
  assert.equal(res.headers.get('access-control-allow-origin'), null);
  const empty = await res.json();
  assert.equal(empty.series.length, 60);
  assert.equal(empty.totals.queries, 0);
  assert.equal(empty.latency_ms.mean, null);
  assert.equal(empty.latency_ms.p95_upper, null);
});

test('minute windows expire and wrap without retaining samples or averaging percentiles', () => {
  const metrics = new DnsMetrics();
  const now = 60_000 * 100;
  for (let i = 0; i < 19; i++) metrics.record({ block: 'domain' }, now - 17, now);
  metrics.record({ servfail: true }, now + 60_000 - 5000, now + 60_000);
  const first = metrics.snapshot(15, now + 60_000);
  assert.equal(first.latency_ms.p95_upper, 20);
  assert.equal(first.latency_ms.mean, (19 * 17 + 5000) / 20);
  assert.equal(first.totals.blocked, 19);
  const later = metrics.snapshot(15, now + 15 * 60_000);
  assert.equal(later.totals.queries, 1);
  assert.equal(later.latency_ms.p95_upper, '>4500');
  assert.equal(metrics.snapshot(60, now + 15 * 60_000).totals.queries, 20);
  const end = now + 61 * 60_000;
  metrics.record({}, end, end);
  const last = metrics.snapshot(60, end);
  assert.equal(last.totals.queries, 1);
  assert.equal(last.series.at(-1).queries, 1);
  assert.equal(last.latency_ms.p50_upper, 0);
  assert.equal(last.totals.servfail, 0);
});

test('counts local policy, Gateway attempts and fail-open separately, without query metadata', async t => {
  const points = [];
  const env = { DOH_ACCESS_TOKEN: 'admin', DOH_TOKEN: 'device', RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }),
    BLOCK_ANY: 'true', BLOCK_PRIVATE_TLD: 'true', GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: primary,
    UPSTREAM_FALLBACK: secondary, GATEWAY_FAIL_OPEN: 'true', GATEWAY_FAIL_OPEN_UPSTREAM: profile,
    DNS_ANALYTICS: { writeDataPoint(point) { points.push(point); } } };
  const send = await setup(env);
  let route = secondary;
  t.mock.method(console, 'warn', () => {});
  t.mock.method(console, 'error', () => {});
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    if (url !== route) throw new Error('timeout');
    return matchingAnswer(new Response(response()), init);
  });
  const dns = (name, type = 1) => send('/dns-query', 'admin', 'POST', query({ questions: [{ name, type }] }));
  await send('/dns-query', 'admin', 'OPTIONS');
  await send('/dns-query', 'admin', 'POST', new Uint8Array(2));
  await send('/dns-query', 'wrong', 'POST', query());
  await send('/health', 'admin');
  await dns('ads.example');
  await dns('printer.lan');
  await dns('private.example', 255);
  assert.equal((await dns('private.example')).headers.get('x-upstream'), 'Gateway-Fallback');
  route = profile;
  await send('/dns-query/device', null, 'POST', query());
  route = null;
  assert.equal(rcodeOf(await (await dns('private.example')).arrayBuffer()), 2);
  const output = await (await send('/metrics?minutes=15', 'admin')).json();
  assert.equal(output.series.length, 15);
  assert.deepEqual(output.totals, { queries: 6, blocked: 3, domain: 1, private: 1, type: 1,
    gateway_errors: 5, fail_open: 1, servfail: 1, duration_ms: output.totals.duration_ms });
  assert.equal(points.length, 6);
  assert.deepEqual(points.map(p => p.doubles.slice(1)), [
    [1,0,0,0], [1,0,0,0], [1,0,0,0], [0,1,0,0], [0,2,1,0], [0,2,0,1]
  ]);
  for (const sensitive of ['ads.example', 'printer.lan', 'private.example', '203.0.113.11', 'device', 'admin', primary, profile]) {
    assert.equal(JSON.stringify({ output, points }).includes(sensitive), false);
  }
});

test('metrics reads do not fetch rules and an unavailable optional exporter cannot break DNS', async () => {
  let reads = 0;
  const send = await setup({ DOH_TOKEN: 'token', BLOCK_ANY: 'true',
    RULES_BUCKET: { get() { reads++; } }, DNS_ANALYTICS: { writeDataPoint() { throw new Error('offline'); } } });
  const res = await send('/dns-query/token', null, 'POST', query({ questions: [{ name: 'a.example', type: 255 }] }));
  assert.equal(res.status, 200);
  const info = await (await send('/metrics', 'token')).json();
  assert.equal(info.totals.type, 1);
  assert.equal(reads, 0);
});

const analyticsEnv = {
  DOH_ACCESS_TOKEN: 'admin', DOH_TOKEN: 'device', DNS_ANALYTICS_ACCOUNT_ID: 'a'.repeat(32),
  DNS_ANALYTICS_READ_TOKEN: 'analytics-secret', DNS_ANALYTICS: { writeDataPoint() {} }
};

test('global reports need separate secrets and accept only fixed windows', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', () => { throw new Error('unexpected network'); });
  for (const change of [{ DOH_TOKEN: 'admin' }, { DOH_TOKEN: '' }, { DNS_ANALYTICS: undefined },
                        { DNS_ANALYTICS_ACCOUNT_ID: 'invalid' }, { DNS_ANALYTICS_READ_TOKEN: '' }]) {
    const send = await setup({ ...analyticsEnv, ...change });
    assert.equal((await send('/metrics?scope=global', 'admin')).status, 503);
    assert.equal((await (await send('/metrics', 'admin')).json()).global_enabled, false);
  }
  const send = await setup(analyticsEnv);
  assert.equal((await send('/metrics?scope=global', 'device')).status, 401);
  assert.equal((await send('/metrics?scope=other', 'admin')).status, 400);
  assert.equal((await send('/metrics?scope=global&minutes=3', 'admin')).status, 400);
  assert.equal(fetch.mock.callCount(), 0);
});

test('global reports use weighted SQL, fill gaps and reuse only complete windows', async t => {
  let now = 1234 * 60000 + 15999;
  t.mock.method(Date, 'now', () => now);
  const send = await setup(analyticsEnv);
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    calls.push({url, opts});
    if (opts.body.includes('quantileExactWeighted')) return Response.json({ data: [{ p50: 12, p95: 42 }] });
    return Response.json({data: [{ bucket: String((Math.floor(now / 60000) - 1) * 60), queries: '10',
      blocked: 3, duration_ms: 220, gateway_errors: '2', fail_open: '1', servfail: 0 }]});
  });
  const report = () => send('/metrics?minutes=15&scope=global', 'admin');
  const res = await report();
  assert.equal(res.status, 200);
  assert.match(res.headers.get('cache-control'), /no-store/);
  const data = await res.json();
  assert.equal(data.scope, 'global');
  assert.equal(data.series.length, 15);
  assert.equal(data.series[0].queries, 0);
  assert.equal(data.series[14].queries, 10);
  assert.equal(data.totals.blocked, 3);
  assert.deepEqual(data.latency_ms, {mean: 22, p50: 12, p95: 42});
  assert.doesNotMatch(JSON.stringify(data), /secret|device|admin|api.cloudflare.com/);
  assert.equal((await report()).status, 200);
  assert.equal(calls.length, 2);
  for (const { url, opts } of calls) {
    assert.equal(url, 'https://api.cloudflare.com/client/v4/accounts/' + 'a'.repeat(32) + '/analytics_engine/sql');
    assert.equal(opts.headers.Authorization, 'Bearer analytics-secret');
    assert.equal(opts.redirect, 'manual');
    assert.match(opts.body, /_sample_interval/);
    assert.match(opts.body, /FROM edge_dns_metrics WHERE timestamp >= toDateTime\(73140\) AND timestamp < toDateTime\(74040\)/);
  }
  now += 60000;
  await report();
  assert.equal(calls.length, 4);
});

test('empty global data, API failures and malformed results never substitute local counts', async t => {
  const replies = [new Response('sensitive', {status: 403}), Response.json({data:[{bucket:'invalid'}]}), Response.json({data:[]})];
  t.mock.method(globalThis, 'fetch', async () => replies.shift());
  const send = await setup(analyticsEnv);
  const read = () => send('/metrics?scope=global', 'admin');
  for (let i = 0; i < 2; i++) {
    const res = await read();
    assert.equal(res.status, 502);
    assert.equal(await res.text(), 'Analytics unavailable');
  }
  const data = await (await read()).json();
  assert.equal(data.scope, 'global');
  assert.equal(data.totals.queries, 0);
  assert.equal(data.latency_ms, null);
  assert.equal((await send('/metrics', 'admin')).status, 200);
});
