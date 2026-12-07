import test from 'node:test';
import assert from 'node:assert/strict';
import { query, response, record, rcodeOf } from './helpers.mjs';

let instance = 0;
async function loadWorker() {
  return (await import(`../src/index.ts?nextdns=${instance++}`)).default;
}

const RULES = {
  '/rules/blocklists.txt': 'ads.example\n',
  '/rules/allowlists.txt': '',
  '/rules/private_tlds.txt': 'lan\n',
  '/rules/redirect_rules.txt': '',
  '/rules/mullvad_upstream.txt': ''
};

const NEXTDNS = 'https://dns.nextdns.io/abc123';
const GATEWAY = 'https://example-slug.cloudflare-gateway.com/dns-query';

function stubFetch(upstream) {
  const calls = [];
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    const path = new URL(url).pathname;
    if (path in RULES) return new Response(RULES[path], { status: 200 });
    calls.push({ url, body: init?.body });
    return upstream(url, init);
  };
  return calls;
}

async function call(worker, name, env) {
  const request = new Request('https://dns.example.workers.dev/dns-query', {
    method: 'POST',
    body: query({ questions: [{ name, type: 1 }] }),
    headers: { 'CF-Connecting-IP': '203.0.113.9' }
  });
  return worker.fetch(request, env, { waitUntil() {} });
}

const answer = () => response({ answers: [record({ ttl: 120, rdata: [93, 184, 216, 34] })] });
const ok = async () => new Response(answer(), { status: 200 });

test('a listed subdomain goes to NextDNS, even in Gateway mode', async () => {
  const worker = await loadWorker();
  const calls = stubFetch(ok);

  const res = await call(worker, 'www.youtube.com', {
    UPSTREAM_NEXTDNS: NEXTDNS, GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: GATEWAY
  });

  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-upstream'), 'NextDNS');
  assert.deepEqual(calls.map(c => c.url), [NEXTDNS]);
});

test('an unlisted domain keeps the normal upstream', async () => {
  const worker = await loadWorker();
  const calls = stubFetch(ok);

  const res = await call(worker, 'example.com', {
    UPSTREAM_NEXTDNS: NEXTDNS, GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: GATEWAY
  });

  assert.equal(res.headers.get('x-upstream'), null);
  assert.deepEqual(calls.map(c => c.url), [GATEWAY]);
});

test('without UPSTREAM_NEXTDNS the route is off', async () => {
  const worker = await loadWorker();
  const calls = stubFetch(ok);

  await call(worker, 'reddit.com', { GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: GATEWAY });

  assert.deepEqual(calls.map(c => c.url), [GATEWAY]);
});

test('a NextDNS failure falls back to the normal upstream', async () => {
  const worker = await loadWorker();
  const calls = stubFetch(async (url) => {
    if (url === NEXTDNS) throw new Error('nextdns down');
    return new Response(answer(), { status: 200 });
  });

  const res = await call(worker, 'old.reddit.com', {
    UPSTREAM_NEXTDNS: NEXTDNS, GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: GATEWAY
  });

  assert.equal(rcodeOf(await res.arrayBuffer()), 0);
  assert.deepEqual(calls.map(c => c.url), [NEXTDNS, GATEWAY]);
});

test('NEXTDNS_DOMAINS replaces the default list', async () => {
  const worker = await loadWorker();
  const calls = stubFetch(ok);
  const env = { UPSTREAM_NEXTDNS: NEXTDNS, NEXTDNS_DOMAINS: 'example.org', GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: GATEWAY };

  await call(worker, 'a.example.org', env);
  await call(worker, 'youtube.com', env);

  assert.deepEqual(calls.map(c => c.url), [NEXTDNS, GATEWAY]);
});

test('the local blocklist still wins over the NextDNS route', async () => {
  const worker = await loadWorker();
  const calls = stubFetch(ok);

  const res = await call(worker, 'ads.example', { UPSTREAM_NEXTDNS: NEXTDNS, NEXTDNS_DOMAINS: 'ads.example' });

  assert.equal(res.headers.get('x-blocked'), 'ads.example');
  assert.equal(calls.length, 0);
});

test('only an https nextdns.io URL is accepted', async () => {
  const { __internals: __test } = await import(`../src/index.ts?nextdns=${instance++}`);
  assert.equal(__test.isNextDnsLocation('https://dns.nextdns.io/abc123'), true);
  assert.equal(__test.isNextDnsLocation('https://doh3.dns.nextdns.io/abc123'), true);
  assert.equal(__test.isNextDnsLocation('http://dns.nextdns.io/abc123'), false);
  assert.equal(__test.isNextDnsLocation('https://evil.example/nextdns.io'), false);
  assert.equal(__test.isNextDnsLocation('https://nextdns.io.evil.example/x'), false);
});
