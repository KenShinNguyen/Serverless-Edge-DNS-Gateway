// A new isolate: the edge copy of latest.json, and asking Gateway while the
// rules for the name are still being read.
import assert from 'node:assert/strict';
import test from 'node:test';
import { RuleSnapshotManager } from '../src/rules-engine.ts';
import { makeRulesBucket, query, rcodeOf, response } from './helpers.mjs';

const MANIFEST = 'compiled/latest.json';
const PRIMARY = 'https://primary.cloudflare-gateway.com/dns-query';
const FALLBACK = 'https://secondary.cloudflare-gateway.com/dns-query';
const PROFILE = 'https://dns.nextdns.io/test01';
const settle = () => new Promise(resolve => setTimeout(resolve, 5));

function context() {
  const pending = [];
  return { pending, waitUntil(p) { pending.push(p); } };
}

function useCache(t) {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  t.after(() => {
    if (previous) Object.defineProperty(globalThis, 'caches', previous);
    else delete globalThis.caches;
  });
  const stored = new Map();
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: { default: {
    async match({ url }) { return stored.get(url)?.clone(); },
    async put({ url }, res) { stored.set(url, res); },
    async delete({ url }) { return stored.delete(url); }
  } } });
  return stored;
}

/** Evaluate in a new isolate and wait for its background work. */
async function cold(bucket, name = 'ads.example') {
  const manager = new RuleSnapshotManager();
  const ctx = context();
  const decision = await manager.evaluate(name, bucket, ctx);
  await Promise.all(ctx.pending);
  return { manager, decision };
}

test('a new isolate starts from the cached manifest and checks R2 again after 60 seconds', async t => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const stored = useCache(t);
  const old = await makeRulesBucket({ block: ['ads.example'] });
  await cold(old);
  const [manifestUrl] = [...stored.keys()].filter(url => url.endsWith('latest.json'));
  assert.equal(stored.get(manifestUrl).headers.get('cache-control'), 'public, max-age=60');

  // A new snapshot is published while the edge still holds the old manifest.
  const fresh = await makeRulesBucket({ block: ['other.example'] });
  const reads = t.mock.method(fresh, 'get');
  const { manager, decision } = await cold(fresh);
  assert.equal(decision, 'BLOCK');
  assert.equal(reads.mock.callCount(), 0);
  assert.equal(manager.getIoStats().manifest_cache_hits, 1);

  now += 59_999;
  await manager.evaluate('ads.example', fresh, context());
  assert.equal(reads.mock.callCount(), 0);
  now += 1;
  const refresh = context();
  await manager.evaluate('ads.example', fresh, refresh);
  await Promise.all(refresh.pending);
  assert.equal(reads.mock.calls[0].arguments[0], MANIFEST, 'a refresh bypasses the cached manifest');
  assert.equal(await manager.evaluate('ads.example', fresh, context()), 'PASS');
  assert.equal(await manager.evaluate('other.example', fresh, context()), 'BLOCK');
});

test('an unusable cached manifest falls back to R2 in the same request', async t => {
  const stored = useCache(t);
  const bucket = await makeRulesBucket({ block: ['ads.example'] });
  await cold(bucket);
  const url = [...stored.keys()].find(key => key.endsWith('latest.json'));
  const good = await stored.get(url).clone().json();
  const gone = 'a'.repeat(64);
  for (const body of ['not json', 'null', '{}', JSON.stringify({ ...good, sha256: gone, key: `compiled/rules-${gone}.bin` })]) {
    stored.set(url, new Response(body));
    const { manager, decision } = await cold(bucket);
    assert.equal(decision, 'BLOCK', body);
    assert.equal(manager.getHealth().status, 'ready');
    assert.equal(manager.getIoStats().manifest_cache_hits, 0);
    assert.deepEqual(await stored.get(url).clone().json(), good, 'the good manifest replaces it');
  }
});

test('a manifest that cannot be activated is never cached', async t => {
  const stored = useCache(t);
  const { manager } = await cold({ async get(key) { return key === MANIFEST ? { json: async () => ({ version: 'x' }) } : null; } });
  assert.equal(manager.getHealth().status, 'degraded');
  assert.equal(stored.size, 0);
});

let instance = 0;
/** A new Worker whose R2 reads wait for `rules.resolve()`. */
async function coldWorker(t, { env: overrides, respond = () => new Response(response()) } = {}) {
  const { default: worker } = await import(`../src/index.ts?cold=${instance++}`);
  const source = await makeRulesBucket({ block: ['ads.example'] });
  const rules = Promise.withResolvers();
  const env = {
    GATEWAY_REQUIRED: 'true', GATEWAY_CIRCUIT_BREAKER: 'true', GATEWAY_FAIL_OPEN: 'true',
    UPSTREAM_PRIMARY: PRIMARY, UPSTREAM_FALLBACK: FALLBACK, GATEWAY_FAIL_OPEN_UPSTREAM: PROFILE,
    DOH_ACCESS_TOKEN: 'token', DOH_TOKEN: 'path', ...overrides,
    RULES_BUCKET: { async get(key) { await rules.promise; return source.get(key); } }
  };
  const calls = [];
  t.mock.method(globalThis, 'fetch', async url => { calls.push(url); return respond(url); });
  const ctx = context();
  const send = name => worker.fetch(new Request('https://edge.example/dns-query/path', {
    method: 'POST', body: query({ questions: [{ name, type: 1 }] })
  }), env, ctx);
  const metrics = async () => (await worker.fetch(new Request('https://edge.example/metrics', {
    headers: { Authorization: 'Bearer token' }
  }), env, ctx)).json();
  return { send, calls, rules, ctx, metrics };
}

test('a cold query reaches Gateway before its rules are read, once', async t => {
  const { send, calls, rules } = await coldWorker(t);
  let done = false;
  const pending = send('example.com').finally(() => { done = true; });
  await settle();
  assert.deepEqual(calls, [PRIMARY]);
  assert.equal(done, false, 'the rules still decide');
  rules.resolve();
  const res = await pending;
  assert.equal(res.headers.get('x-upstream'), 'Gateway');
  assert.equal(rcodeOf(await res.arrayBuffer()), 0);
  assert.deepEqual(calls, [PRIMARY]);
});

test('a blocked cold query gets the local answer, and its Gateway attempt stops and counts nothing', async t => {
  const logs = [];
  for (const level of ['warn', 'error']) t.mock.method(console, level, line => logs.push(line));
  const gateway = Promise.withResolvers();
  const { send, calls, rules, ctx, metrics } = await coldWorker(t, { respond: () => gateway.promise });
  const pending = send('ads.example');
  await settle();
  assert.deepEqual(calls, [PRIMARY]);
  rules.resolve();
  const res = await pending;
  assert.equal(res.headers.get('x-blocked'), 'ads.example');
  assert.equal(rcodeOf(await res.arrayBuffer()), 3);

  gateway.reject(new Error('network down'));
  await Promise.all(ctx.pending);
  assert.deepEqual(calls, [PRIMARY], 'no second location and no fail-open for a dropped query');
  assert.deepEqual(logs, []);
  const { totals } = await metrics();
  assert.deepEqual([totals.queries, totals.blocked, totals.gateway_errors, totals.fail_open], [1, 1, 0, 0]);

  await send('sub.ads.example');
  assert.deepEqual(calls, [PRIMARY], 'with rules in memory a blocked name stays local');
});

test('failures of an early query still count when its answer is used', async t => {
  t.mock.method(console, 'warn', () => {});
  const { send, rules, metrics } = await coldWorker(t, {
    respond: url => url === PROFILE ? new Response(response()) : new Response(null, { status: 503 })
  });
  rules.resolve();
  assert.equal((await send('example.com')).headers.get('x-upstream'), 'NextDNS-FailOpen');
  const { totals } = await metrics();
  assert.deepEqual([totals.gateway_errors, totals.fail_open], [2, 1]);
});

test('names that stay local or go elsewhere, and public-resolver mode, never query early', async t => {
  for (const [name, env] of [
    ['router.lan', {}],
    ['doubleclick.net', {}],
    ['www.youtube.com', { UPSTREAM_NEXTDNS: PROFILE, NEXTDNS_DOMAINS: 'youtube.com' }],
    ['example.com', { GATEWAY_REQUIRED: 'false', UPSTREAM_PRIMARY: 'https://dns.example/dns-query' }]
  ]) {
    const { send, calls, rules } = await coldWorker(t, { env });
    const pending = send(name);
    await settle();
    assert.deepEqual(calls, [], name);
    rules.resolve();
    await pending;
    t.mock.restoreAll();
  }
});
