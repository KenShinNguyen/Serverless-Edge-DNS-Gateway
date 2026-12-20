import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.ts';
import { query, response, record, counts, rcodeOf, answerTo } from './helpers.mjs';

function buildRuleBinary(entries) {
  const sorted = [...entries].sort((a, b) => Buffer.from(a[0]).compare(Buffer.from(b[0])));
  const pool = Buffer.concat(sorted.map(([domain]) => Buffer.from(domain, 'ascii')));
  const count = sorted.length;
  const bytes = new Uint8Array(16 + (count + 1) * 4 + pool.length);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, 0x534e4445, true);
  view.setUint16(4, 1, true);
  view.setUint32(8, count, true);
  view.setUint32(12, pool.length, true);
  let offset = 0;
  for (let i = 0; i < count; i++) {
    const [domain, action] = sorted[i];
    view.setUint32(16 + i * 4, offset | (action === 'ALLOW' ? 0x40000000 : 0), true);
    bytes.set(Buffer.from(domain, 'ascii'), 16 + (count + 1) * 4 + offset);
    offset += domain.length;
  }
  view.setUint32(16 + count * 4, offset, true);
  return bytes.buffer;
}

async function makeBucket(entries) {
  const binary = buildRuleBinary(entries);
  const digest = await crypto.subtle.digest('SHA-256', binary);
  const sha256 = Buffer.from(digest).toString('hex');
  const key = `compiled/rules-${sha256}.bin`;
  const manifest = {
    version: sha256,
    sha256,
    key,
    rules: entries.length,
    generatedAt: '2026-11-27T00:00:00.000Z'
  };
  const objects = new Map([
    ['compiled/latest.json', { json: async () => manifest }],
    [key, { arrayBuffer: async () => binary }]
  ]);
  return {
    get: async (requestedKey) => objects.get(requestedKey) ?? null
  };
}

function ctx() {
  return { waitUntil() {} };
}

test('Workers entrypoint loads an R2 snapshot and blocks a rule without text-list fallback', async () => {
  const bucket = await makeBucket([
    ['ads.example', 'BLOCK'],
    ['good.ads.example', 'ALLOW']
  ]);
  const calls = [];
  globalThis.fetch = async (input) => {
    calls.push(typeof input === 'string' ? input : input.url);
    return new Response(response({ answers: [record({ ttl: 60, rdata: [93, 184, 216, 34] })] }), { status: 200 });
  };

  const blocked = await worker.fetch(
    new Request('https://dns.example.workers.dev/dns-query', {
      method: 'POST',
      body: query({ questions: [{ name: 'ads.example', type: 1 }] }),
      headers: { 'CF-Connecting-IP': '203.0.113.9' }
    }),
    { RULES_BUCKET: bucket },
    ctx()
  );

  const blockedBody = await blocked.arrayBuffer();
  assert.equal(blocked.status, 200);
  assert.equal(blocked.headers.get('x-blocked'), 'ads.example');
  assert.equal(rcodeOf(blockedBody), 3);
  assert.deepEqual(counts(blockedBody), { qd: 1, an: 0, ns: 0, ar: 0 });
  assert.equal(calls.length, 0, 'R2 BLOCK decision must short-circuit upstream resolution');
});

test('Workers entrypoint honors an R2 ALLOW rule over a broader blocked apex', async () => {
  const bucket = await makeBucket([
    ['ads.example', 'BLOCK'],
    ['good.ads.example', 'ALLOW']
  ]);
  globalThis.fetch = async (_input, init) => new Response(
    answerTo(response({ answers: [record({ ttl: 60, rdata: [93, 184, 216, 34] })] }), init.body),
    { status: 200 }
  );

  const allowed = await worker.fetch(
    new Request('https://dns.example.workers.dev/dns-query', {
      method: 'POST',
      body: query({ questions: [{ name: 'good.ads.example', type: 1 }] }),
      headers: { 'CF-Connecting-IP': '203.0.113.9' }
    }),
    { RULES_BUCKET: bucket },
    ctx()
  );

  assert.equal(allowed.status, 200);
  assert.equal(allowed.headers.get('x-blocked'), null);
  assert.equal(rcodeOf(await allowed.arrayBuffer()), 0);
});

test('slow R2 leaves time for Gateway and loads rules in the background', { timeout: 3000 }, async t => {
  const { default: coldWorker } = await import('../src/index.ts?slow-r2');
  const bucket = await makeBucket([['ads.example', 'BLOCK']]);
  const resume = Promise.withResolvers();
  const started = Promise.withResolvers();
  const background = [];
  let reads = 0;
  const env = {
    GATEWAY_REQUIRED: 'true',
    UPSTREAM_PRIMARY: 'https://test.cloudflare-gateway.com/dns-query',
    RULES_BUCKET: {
      async get(key) {
        if (key === 'compiled/latest.json') {
          reads++;
          started.resolve();
          await resume.promise;
        }
        return bucket.get(key);
      }
    }
  };
  const upstream = t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(url, env.UPSTREAM_PRIMARY);
    return new Response(answerTo(response({ answers: [record({ name: 'ads.example', rdata: [192, 0, 2, 1] })] }), init.body));
  });
  function request(name) {
    return coldWorker.fetch(new Request('https://dns.example/dns-query', {
      method: 'POST', body: query({ questions: [{ name, type: 1 }] })
    }), env, { waitUntil(promise) { background.push(promise); } });
  }

  const owner = request('ads.example');
  await started.promise;
  const [forwarded, fallback] = await Promise.all([owner, request('doubleclick.net')]);
  assert.equal(rcodeOf(await forwarded.arrayBuffer()), 0);
  assert.equal(fallback.headers.get('x-blocked'), 'doubleclick.net');
  assert.equal(reads, 1);
  assert.equal(background.length, 1);

  resume.resolve();
  await background[0];
  const blocked = await request('ads.example');
  assert.equal(blocked.headers.get('x-blocked'), 'ads.example');
  assert.equal(upstream.mock.callCount(), 1);
  assert.equal(reads, 1);
});
