import test from 'node:test';
import assert from 'node:assert/strict';
import { isNextDnsLocation } from '../src/config.ts';
import { query, response, record, opt, rcodeOf, makeRulesBucket, matchingAnswer } from './helpers.mjs';

let instance = 0;
async function loadWorker() {
  return (await import(`../src/index.ts?nextdns=${instance++}`)).default;
}

const RULES_BUCKET = await makeRulesBucket({ block: ['ads.example'] });

const NEXTDNS = 'https://dns.nextdns.io/abc123';
const GATEWAY = 'https://example-slug.cloudflare-gateway.com/dns-query';

function stubFetch(upstream) {
  const calls = [];
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    calls.push({ url, body: init?.body });
    return matchingAnswer(await upstream(url, init), init);
  };
  return calls;
}

async function call(worker, name, env) {
  const request = new Request('https://dns.example.workers.dev/dns-query', {
    method: 'POST',
    body: query({ questions: [{ name, type: 1 }] }),
    headers: { 'CF-Connecting-IP': '203.0.113.9' }
  });
  return worker.fetch(request, { RULES_BUCKET, ...env }, { waitUntil() {} });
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

  assert.equal(res.headers.get('x-upstream'), 'Gateway');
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

test('a plain NextDNS SERVFAIL falls back to Gateway', async () => {
  const worker = await loadWorker();
  const calls = stubFetch(async (url) =>
    new Response(url === NEXTDNS ? response({ flags: 0x8182 }) : answer(), { status: 200 }));

  const res = await call(worker, 'www.youtube.com', {
    UPSTREAM_NEXTDNS: NEXTDNS, GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: GATEWAY
  });

  assert.equal(res.headers.get('x-upstream'), 'Gateway');
  assert.equal(rcodeOf(await res.arrayBuffer()), 0);
  assert.deepEqual(calls.map(c => c.url), [NEXTDNS, GATEWAY]);
});

test('NextDNS policy answers are kept: DNSSEC SERVFAIL, REFUSED and NXDOMAIN', async () => {
  // EDE 6: DNSSEC Bogus.
  const bogus = opt({ rdata: [0, 15, 0, 2, 0, 6] });
  for (const [flags, additional] of [[0x8182, [bogus]], [0x8185, []], [0x8183, []]]) {
    const worker = await loadWorker();
    const calls = stubFetch(async () => new Response(response({ flags, additional }), { status: 200 }));

    const res = await call(worker, 'www.youtube.com', {
      UPSTREAM_NEXTDNS: NEXTDNS, GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: GATEWAY
    });

    assert.equal(res.headers.get('x-upstream'), 'NextDNS');
    assert.equal(rcodeOf(await res.arrayBuffer()), flags & 15);
    assert.deepEqual(calls.map(c => c.url), [NEXTDNS]);
  }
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
  assert.equal(isNextDnsLocation('https://dns.nextdns.io/abc123'), true);
  assert.equal(isNextDnsLocation('https://doh3.dns.nextdns.io/abc123'), true);
  assert.equal(isNextDnsLocation('http://dns.nextdns.io/abc123'), false);
  assert.equal(isNextDnsLocation('https://evil.example/nextdns.io'), false);
  assert.equal(isNextDnsLocation('https://nextdns.io.evil.example/x'), false);
});
