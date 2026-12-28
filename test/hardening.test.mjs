import test from 'node:test';
import assert from 'node:assert/strict';
import { query, response, record, rcodeOf, makeRulesBucket, answerTo } from './helpers.mjs';
import { DNS_DEADLINE_MS, UPSTREAM_TIMEOUT } from '../src/config.ts';
import { invalidDnsResponse } from '../src/dns-wire.ts';
import { RuleSnapshotManager } from '../src/rules-engine.ts';

let instance = 0;
async function loadModule() {
  return import(`../src/index.ts?hardening=${instance++}`);
}

const RULES_BUCKET = await makeRulesBucket({ block: ['ads.example'] });

function post(worker, body, env = {}, headers = {}) {
  return worker.fetch(
    new Request('https://dns.example.workers.dev/dns-query', { method: 'POST', body, headers }),
    { RULES_BUCKET, ...env },
    { waitUntil() {} }
  );
}

const good = (init) => new Response(
  answerTo(response({ answers: [record({ ttl: 60, rdata: [93, 184, 216, 34] })] }), init.body)
);

test('a query with more than one question is rejected before any upstream call', async () => {
  const { default: worker } = await loadModule();
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('must not be called'); };
  const res = await post(worker, query({ questions: [{ name: 'example.com', type: 1 }, { name: 'ads.example', type: 1 }] }));
  assert.equal(res.status, 400);
  assert.equal(calls, 0);
});

test('a truncated question is rejected', async () => {
  const { default: worker } = await loadModule();
  const full = new Uint8Array(query({ questions: [{ name: 'example.com', type: 1 }] }));
  const res = await post(worker, full.slice(0, full.length - 3).buffer);
  assert.equal(res.status, 400);
});

test('a question name with a compression pointer or reserved label type is rejected', async () => {
  const { default: worker } = await loadModule();
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('must not be called'); };
  const header = [...new Uint8Array(query()).subarray(0, 12)];
  const names = [
    [0xc0, 12],
    [3, 97, 100, 115, 0xc0, 12],
    [0x40, ...Array(64).fill(97), 0],
    [0x80, ...Array(128).fill(97), 0],
    [...Array(4).fill([63, ...Array(63).fill(97)]).flat(), 0] // 257 bytes
  ];
  for (const name of names) {
    const res = await post(worker, new Uint8Array([...header, ...name, 0, 1, 0, 1]));
    assert.equal(res.status, 400, `name starting with ${name[0]}`);
  }
  assert.equal(calls, 0);
});

test('a maximum-length name and the root name are still accepted', async () => {
  const { default: worker } = await loadModule();
  globalThis.fetch = async (_input, init) => good(init);
  const longest = [63, 63, 63, 61].map(n => 'a'.repeat(n)).join('.'); // 255 bytes on the wire
  for (const name of [longest, '.']) {
    const res = await post(worker, query({ questions: [{ name, type: 2 }] }));
    assert.equal(res.status, 200);
    assert.equal(rcodeOf(await res.arrayBuffer()), 0);
  }
});

test('an Opcode other than QUERY gets NOTIMP without an upstream call', async () => {
  const { default: worker } = await loadModule();
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('must not be called'); };
  const res = await post(worker, query({ flags: 5 << 11 }));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(rcodeOf(await res.arrayBuffer()), 4);
  assert.equal(calls, 0);
});

test('POST with another media type gets 415; parameters and a missing header are accepted', async () => {
  const { default: worker } = await loadModule();
  globalThis.fetch = async (_input, init) => good(init);
  const status = async (headers) => (await post(worker, query(), {}, headers)).status;
  assert.equal(await status({ 'Content-Type': 'text/plain' }), 415);
  assert.equal(await status({ 'Content-Type': 'application/dns-json' }), 415);
  assert.equal(await status({ 'Content-Type': 'Application/DNS-Message; charset=utf-8' }), 200);
  assert.equal(await status({}), 200);
});

test('with two different tokens, the device token cannot read /health', async () => {
  const { default: worker } = await loadModule();
  globalThis.fetch = async (_input, init) => good(init);
  const env = { RULES_BUCKET, DOH_TOKEN: 'device', DOH_ACCESS_TOKEN: 'admin' };
  const send = (path, token, init = {}) => worker.fetch(
    new Request(`https://dns.example.workers.dev${path}`, { ...init, headers: token ? { Authorization: `Bearer ${token}` } : {} }),
    env, { waitUntil() {} }
  );
  assert.equal((await send('/health', 'device')).status, 401);
  assert.equal((await send('/health', 'admin')).status, 200);
  assert.equal((await send('/dns-query/device', null, { method: 'POST', body: query() })).status, 200);
  assert.equal((await send('/dns-query/admin', null, { method: 'POST', body: query() })).status, 404);
  assert.match(await (await send('/apple/device')).text(), /\/dns-query\/device</);
});

test('oversized POST bodies and GET parameters get 413', async () => {
  const { default: worker } = await loadModule();
  const big = new Uint8Array(5000);
  big.set(new Uint8Array(query()));
  assert.equal((await post(worker, big.buffer)).status, 413);

  const res = await worker.fetch(
    new Request('https://dns.example.workers.dev/dns-query?dns=' + 'A'.repeat(6000)),
    { RULES_BUCKET },
    { waitUntil() {} }
  );
  assert.equal(res.status, 413);
});

test('GET and POST share the exact query size limit', async () => {
  const { default: worker } = await loadModule();
  globalThis.fetch = async (_url, init) => good(init);
  for (const [size, status] of [[4096, 200], [4097, 413], [4098, 413], [4099, 413]]) {
    const message = new Uint8Array(size);
    message.set(new Uint8Array(query()));
    const get = await worker.fetch(
      new Request('https://dns.example.workers.dev/dns-query?dns=' + Buffer.from(message).toString('base64url')),
      { RULES_BUCKET },
      { waitUntil() {} }
    );
    assert.equal(get.status, status, `GET ${size}`);
    assert.equal((await post(worker, message.buffer)).status, status, `POST ${size}`);
  }
});

test('an upstream answer with the wrong ID or question falls over to the next upstream', async () => {
  const { default: worker } = await loadModule();
  const hosts = [];
  globalThis.fetch = async (input, init) => {
    hosts.push(new URL(typeof input === 'string' ? input : input.url).hostname);
    if (hosts.length === 1) {
      // Câu trả lời cho một câu hỏi khác.
      return new Response(response({ id: 0x9999, questions: [{ name: 'evil.example', type: 1 }], answers: [record({ name: 'evil.example' })] }));
    }
    return good(init);
  };
  const res = await post(worker, query({ questions: [{ name: 'example.com', type: 1 }] }));
  assert.equal(rcodeOf(await res.arrayBuffer()), 0);
  assert.deepEqual(hosts, ['cloudflare-dns.com', 'dns.quad9.net']);
});

test('invalidDnsResponse accepts a matching answer regardless of 0x20 case', () => {
  const q = query({ questions: [{ name: 'Example.COM', type: 1 }] });
  const r = response({ questions: [{ name: 'example.com', type: 1 }] });
  assert.equal(invalidDnsResponse(q, r), null);
  assert.equal(invalidDnsResponse(q, response({ flags: 0x0100 })), 'not a response');
  assert.equal(invalidDnsResponse(q, response({ id: 1 })), 'transaction ID mismatch');
  assert.equal(invalidDnsResponse(q, new Uint8Array(4).buffer), 'too short');
});

test('the per-query deadline stops trying upstreams once the budget is spent', async t => {
  const { default: worker } = await loadModule();
  assert.ok(UPSTREAM_TIMEOUT * 3 > DNS_DEADLINE_MS, 'three sequential timeouts must not fit in the budget');
  const realNow = Date.now;
  let now = realNow();
  t.after(() => { Date.now = realNow; });
  Date.now = () => now;
  const calls = [];
  globalThis.fetch = async (input) => {
    calls.push(typeof input === 'string' ? input : input.url);
    now += UPSTREAM_TIMEOUT; // mỗi upstream "treo" hết thời gian của nó
    throw new Error('timeout');
  };
  const env = {
    GATEWAY_REQUIRED: 'true',
    GATEWAY_FAIL_OPEN: 'true',
    GATEWAY_FAIL_OPEN_UPSTREAM: 'https://dns.nextdns.io/test01',
    UPSTREAM_PRIMARY: 'https://a.cloudflare-gateway.com/dns-query',
    UPSTREAM_FALLBACK: 'https://b.cloudflare-gateway.com/dns-query'
  };
  const res = await post(worker, query(), env);
  assert.equal(rcodeOf(await res.arrayBuffer()), 2);
  // 2 Gateway × 2 s = 4 s; chỉ còn 0,5 s cho fail-open, sau đó dừng.
  assert.equal(calls.length, 3);
});

test('same binary, republished manifest: source_sha256 and version are refreshed', async () => {
  const base = await makeRulesBucket({ block: ['ads.example'] });
  const manifest = await (await base.get('compiled/latest.json')).json();
  let current = { ...manifest, sourceSha256: 'a'.repeat(64) };
  const bucket = {
    get: async (key) => key === 'compiled/latest.json' ? { json: async () => current } : base.get(key)
  };
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    const manager = new RuleSnapshotManager();
    await manager.evaluate('x.example', bucket, { waitUntil() {} });
    assert.equal(manager.getHealth().sourceSha256, 'a'.repeat(64));

    current = { ...manifest, version: 'v2', sourceSha256: 'b'.repeat(64) };
    now += 6 * 60 * 1000;
    let pending;
    await manager.evaluate('x.example', bucket, { waitUntil(p) { pending = p; } });
    await pending;
    assert.equal(manager.getHealth().sourceSha256, 'b'.repeat(64));
    assert.equal(manager.getLoadedVersion(), 'v2');
  } finally {
    Date.now = realNow;
  }
});
