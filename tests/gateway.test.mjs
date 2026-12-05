import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import cron from '../demo_multi_account_cron.js';

const rules = {
  'blocklists.txt': 'ads.example\nsub.safe.ads.example\ntracker.github.com',
  'allowlists.txt': 'safe.ads.example',
  'private_tlds.txt': await readFile(new URL('../rules/private_tlds.txt', import.meta.url), 'utf8'),
  'quad9_upstream.txt': 'github.com\nlan',
  'redirect_rules.txt': '# intentionally empty'
};

function question(name) {
  const parts = name.split('.').flatMap(label => [label.length, ...Buffer.from(label)]);
  return Buffer.from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...parts, 0, 0, 1, 0, 1]);
}

let instance = 0;
async function fixture(t, env = {}) {
  const { onRequest } = await import(`../functions/[[path]].js?instance=${++instance}`);
  const files = { ...rules };
  const upstreams = [];
  const pending = [];
  const reads = [];
  const ASSETS = {
    async fetch(request) {
      const file = new URL(request.url).pathname.split('/').pop();
      reads.push(file);
      const body = files[file];
      if (body instanceof Error) throw body;
      return new Response(body, { status: body === undefined ? 404 : 200 });
    }
  };
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    upstreams.push(url);
    const reply = Uint8Array.from(new Uint8Array(options.body));
    reply[2] |= 0x80;
    return new Response(reply);
  });
  function call(path, options) {
    return onRequest({
      request: new Request('https://gateway.example' + path, options),
      env: { ...env, ASSETS },
      waitUntil(promise) { pending.push(promise); }
    });
  }
  function query(name, path = '/dns-query') {
    return call(path, { method: 'POST', body: question(name) });
  }
  return { call, query, upstreams, reads, files, pending };
}

async function rcode(response) {
  assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  return new Uint8Array(await response.arrayBuffer())[3] & 15;
}

test('label boundaries, allow precedence, and private/dedicated routes', async t => {
  const f = await fixture(t, { UPSTREAM_PRIMARY: 'https://primary.example/dns-query' });
  for (const domain of ['ads.example', 'a.B.ADS.example', 'tracker.github.com', 'router.lan', 'x.home.arpa']) {
    assert.equal(await rcode(await f.query(domain)), 3, domain);
  }
  assert.equal(f.upstreams.length, 0);
  for (const domain of ['safe.ads.example', 'sub.safe.ads.example', 'notads.example', 'home.arpa.example']) {
    assert.equal(await rcode(await f.query(domain)), 0, domain);
    assert.equal(f.upstreams.at(-1), 'https://primary.example/dns-query');
  }
  assert.equal(await rcode(await f.query('www.github.com')), 0);
  assert.equal(f.upstreams.at(-1), 'https://dns.quad9.net/dns-query');
  assert.equal(f.reads.length, 5);
});

test('malformed GET/POST rejected before rule or upstream requests', async t => {
  const f = await fixture(t);
  for (const value of ['', '%25', 'a', 'a+b', 'AA']) {
    assert.equal((await f.call('/dns-query?dns=' + value)).status, 400);
  }
  assert.equal((await f.call('/dns-query', { method: 'POST', body: new Uint8Array(12) })).status, 400);
  assert.equal(f.reads.length, 0);
  assert.equal(f.upstreams.length, 0);
  assert.equal(await rcode(await f.call('/dns-query?dns=' + question('ads.example').toString('base64url'))), 3);
});

test('cold failures return SERVFAIL, concurrent loads coalesce, stale rules survive refresh', async t => {
  const f = await fixture(t);
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  delete f.files['private_tlds.txt'];
  const responses = await Promise.all([f.query('router.lan'), f.query('test.lan')]);
  for (const response of responses) assert.equal(await rcode(response), 2);
  assert.equal(f.reads.length, 5);
  assert.equal(await rcode(await f.query('ads.example')), 2);
  assert.equal(f.reads.length, 5);

  now += 60_000;
  f.files['private_tlds.txt'] = rules['private_tlds.txt'];
  assert.equal(await rcode(await f.query('a.ads.example')), 3);
  now += 3_600_000;
  f.files['blocklists.txt'] = 'different.example';
  for (const failure of ['# empty', new Error('network'), '<html>Missing</html>']) {
    f.files['allowlists.txt'] = failure;
    assert.equal(await rcode(await f.query('a.ads.example')), 3);
    await Promise.all(f.pending.splice(0));
    assert.equal(await rcode(await f.query('a.ads.example')), 3);
    now += 60_000;
  }
  f.files['allowlists.txt'] = 'safe.example';
  await f.query('a.ads.example');
  await Promise.all(f.pending);
  assert.equal(await rcode(await f.query('a.different.example')), 3);
  assert.equal(f.upstreams.length, 0);
  assert.equal(await rcode(await f.query('a.ads.example')), 0);
});

test('private DoH supports header and URL clients and protects the Apple profile', async t => {
  const f = await fixture(t, { DOH_ACCESS_TOKEN: 'test-only' });
  for (const path of ['/dns-query', '/dns-query/wrong', '/apple', '/apple/wrong']) {
    const response = await f.call(path);
    assert.equal(response.status, 401);
    assert.doesNotMatch(await response.text(), /test-only/);
  }
  assert.equal(f.reads.length, 0);
  const preflight = await f.call('/dns-query', { method: 'OPTIONS' });
  assert.equal(preflight.status, 204);
  assert.match(preflight.headers.get('Access-Control-Allow-Headers'), /Authorization/);
  const header = await f.call('/dns-query', {
    method: 'POST', headers: { Authorization: 'Bearer test-only' }, body: question('ads.example')
  });
  assert.equal(await rcode(header), 3);
  const url = await f.query('ads.example', '/dns-query/test-only');
  assert.match(url.headers.get('Cache-Control'), /no-store/);
  assert.equal(await rcode(url), 3);
  const profile = await f.call('/apple/test-only');
  assert.match(profile.headers.get('Cache-Control'), /no-store/);
  assert.match(await profile.text(), /https:\/\/gateway\.example\/dns-query\/test-only</);
});

test('public Apple profile and fallback resolver remain available', async t => {
  const f = await fixture(t);
  assert.match(await (await f.call('/apple')).text(), /https:\/\/gateway\.example\/dns-query</);
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push(url);
    if (calls.length === 1) return new Response('', { status: 503 });
    return new Response(options.body);
  });
  assert.equal((await f.query('public.example')).status, 200);
  // With no UPSTREAM_* variables set, the built-in defaults must be public
  // resolvers from two different providers — never a personal Gateway location,
  // which would leak through every fork of this public repository.
  assert.deepEqual(calls, ['https://cloudflare-dns.com/dns-query', 'https://dns.google/dns-query']);
  assert.ok(!calls.some(url => String(url).includes('cloudflare-gateway.com')));
});

test('cron confirms PATCH before reporting success and rejects missing config', async t => {
  const env = { CF_API_TOKEN: 'demo', CF_ZONE_ID: 'zone', CF_RECORD_ID: 'record', CNAME_TARGETS: 'a.example, b.example' };
  let status = 403;
  let success = false;
  let content = 'b.example';
  const methods = [];
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    assert.equal(options.headers.Authorization, 'Bearer demo');
    methods.push(options.method || 'GET');
    if (!options.method) return Response.json({ success: true, result: { type: 'CNAME', content: 'a.example' } });
    assert.deepEqual(JSON.parse(options.body), { content: 'b.example' });
    return Response.json({ success, result: { content } }, { status });
  });
  const logs = t.mock.method(console, 'log', () => {});
  await assert.rejects(cron.scheduled(null, {}), /CF_API_TOKEN/);
  assert.equal(methods.length, 0);
  await assert.rejects(cron.scheduled(null, env), /HTTP 403/);
  status = 200;
  await assert.rejects(cron.scheduled(null, env), /HTTP 200/);
  success = true;
  content = 'old.example';
  await assert.rejects(cron.scheduled(null, env), /Unexpected CNAME/);
  assert.equal(logs.mock.callCount(), 0);
  content = 'b.example';
  await cron.scheduled(null, env);
  assert.equal(logs.mock.callCount(), 1);
  assert.deepEqual(methods.slice(-2), ['GET', 'PATCH']);
});

test('generated blocklist matches complete sorted lines and rejects an incomplete update', async t => {
  const { createHash } = await import('node:crypto');
  const entries = Array.from({ length: 73 }, (_, i) => 'a'.repeat(1 + i % 40) + i + '.example').sort();
  const payload = entries.join('\n') + '\n';
  const hash = createHash('sha256').update(payload).digest('hex');
  const file = `# sorted-ascii-v1 ${entries.length} ${hash}\n${payload}`;
  const f = await fixture(t);
  f.files['blocklists.txt'] = file;
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  for (const name of entries) assert.equal(await rcode(await f.query('x.' + name)), 3, name);
  for (const name of ['0.example', 'zz.example', ...entries.map(x => 'a-' + x)]) {
    assert.equal(await rcode(await f.query(name)), 0, name);
  }
  now += 3_600_000;
  f.files['blocklists.txt'] = file.replace(entries[0] + '\n', '');
  await f.query(entries[0]);
  await Promise.all(f.pending);
  assert.equal(await rcode(await f.query(entries[0])), 3);
});

test('Gateway-required mode keeps dedicated domains on Gateway and fails closed', async t => {
  const primary = 'https://test-location.cloudflare-gateway.com/dns-query';
  const f = await fixture(t, {
    GATEWAY_REQUIRED: 'true',
    UPSTREAM_PRIMARY: primary,
    UPSTREAM_FALLBACK: 'https://dns.google/dns-query'
  });
  assert.equal(await rcode(await f.query('www.github.com')), 0);
  assert.deepEqual(f.upstreams, [primary]);
  const calls = [];
  t.mock.method(globalThis, 'fetch', async url => {
    calls.push(url);
    throw new Error('Unavailable');
  });
  assert.equal(await rcode(await f.query('www.github.com')), 2);
  assert.deepEqual(calls, [primary]);
});
