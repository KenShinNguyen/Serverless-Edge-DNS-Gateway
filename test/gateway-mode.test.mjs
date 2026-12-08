import assert from 'node:assert/strict';
import test from 'node:test';
import { query, rcodeOf, makeRulesBucket } from './helpers.mjs';

// Các test này từng chạy trên functions/[[path]].js — runtime Pages cũ đã
// không còn phục vụ traffic nào. Nghĩa là đường Gateway, chỗ dễ hỏng nhất
// trong hệ thống, chỉ được kiểm trên mã chết: bug redirect: 'error' sống sót
// qua mọi lần CI xanh cho tới khi production SERVFAIL hàng loạt. Giờ chúng
// nhắm thẳng vào src/index.ts, thứ thật sự đang chạy.

const PRIMARY = 'https://primary.cloudflare-gateway.com/dns-query';
const FALLBACK = 'https://secondary.cloudflare-gateway.com/dns-query';

// Mỗi case một bản module riêng: cấu hình upstream và cờ "đã nạp list" đều
// nằm ở module scope và chỉ được áp đúng một lần.
let instance = 0;
async function loadWorker() {
  return (await import(`../src/index.ts?gateway=${instance++}`)).default;
}

const call = (worker, path, env, options = {}) =>
  worker.fetch(new Request('https://edge.example' + path, options), env, { waitUntil() {} });

test('gateway mode: path token, authenticated health, and DoH probes all reach Gateway', async t => {
  const worker = await loadWorker();
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push([url, options.redirect]);
    throw new Error('upstream unavailable');
  });
  const env = {
    DOH_TOKEN: 'legacy-token',
    DOH_ACCESS_TOKEN: 'probe-token',
    GATEWAY_REQUIRED: 'true',
    UPSTREAM_PRIMARY: PRIMARY,
    RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }),
    // Fallback không phải Gateway location: ở chế độ gateway nó bị bỏ qua, nên
    // chỉ PRIMARY được gọi. Chốt lại để truy vấn DNS không bao giờ rò sang
    // resolver công cộng khi Gateway là bắt buộc.
    UPSTREAM_FALLBACK: 'https://dns.google/dns-query'
  };

  assert.equal((await call(worker, '/health', env, { method: 'GET' })).status, 401);

  const auth = { Authorization: 'Bearer probe-token' };
  const health = await call(worker, '/health', env, { method: 'GET', headers: auth });
  assert.equal(health.status, 200);
  assert.equal(health.headers.get('cache-control'), 'no-store');
  assert.equal((await health.json()).gateway_required, true);

  for (const [path, headers] of [['/dns-query/legacy-token', {}], ['/dns-query', auth]]) {
    const result = await call(worker, path, env, { method: 'POST', headers, body: query() });
    assert.equal(rcodeOf(await result.arrayBuffer()), 2);
  }

  // 'manual', không phải 'error': runtime Workers từ chối 'error' bằng một
  // TypeError ném ra trước khi gửi request, và mọi truy vấn chết tại chỗ.
  assert.deepEqual(calls, [[PRIMARY, 'manual'], [PRIMARY, 'manual']]);
});

test('gateway mode with R2 binding: falls back to the second Gateway location, no ECS, no geo-bypass', async t => {
  const worker = await loadWorker();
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

  const health = await call(worker, '/health', env, { method: 'GET' });
  assert.equal(health.status, 503);
  assert.equal((await health.json()).rules_source, 'embedded-fallback');

  const result = await call(worker, '/dns-query', env, {
    method: 'POST', body: original, headers: { 'CF-Connecting-IP': '203.0.113.7' }
  });
  assert.equal(rcodeOf(await result.arrayBuffer()), 0);

  // Truy vấn gửi đi phải là bản gốc từng byte: ECS_MODE='force' không được
  // tiêm subnet của client, và geo-bypass không được chen vào, khi Gateway là
  // bắt buộc.
  assert.deepEqual(calls, [[PRIMARY, 'manual', original], [FALLBACK, 'manual', original]]);
});

test('gateway fail-open: when every Gateway location fails, 1.1.1.2 answers instead of SERVFAIL', async t => {
  const worker = await loadWorker();
  const env = {
    RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }),
    GATEWAY_REQUIRED: 'true',
    GATEWAY_FAIL_OPEN: 'true',
    UPSTREAM_PRIMARY: PRIMARY,
    UPSTREAM_FALLBACK: FALLBACK
  };
  const calls = [];
  const original = query({ questions: [{ name: 'example.com', type: 1 }] });
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push(url);
    if (url.includes('cloudflare-gateway.com')) throw new Error('gateway down');
    const answer = new Uint8Array(options.body.slice(0));
    answer[2] |= 0x80;
    return new Response(answer);
  });

  const result = await call(worker, '/dns-query', env, {
    method: 'POST', body: original, headers: { 'CF-Connecting-IP': '203.0.113.7' }
  });
  assert.equal(rcodeOf(await result.arrayBuffer()), 0);
  assert.deepEqual(calls, [PRIMARY, FALLBACK, 'https://security.cloudflare-dns.com/dns-query']);

  // Lớp chặn ở edge vẫn chạy trước, không phụ thuộc Gateway.
  calls.length = 0;
  const blocked = await call(worker, '/dns-query', env, {
    method: 'POST', body: query({ questions: [{ name: 'ads.example', type: 1 }] })
  });
  assert.equal(rcodeOf(await blocked.arrayBuffer()), 3);
  assert.deepEqual(calls, []);
});

test('gateway fail-open falls through to Quad9, then SERVFAIL when everything is down', async t => {
  const worker = await loadWorker();
  const env = {
    RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }),
    GATEWAY_REQUIRED: 'true',
    GATEWAY_FAIL_OPEN: 'true',
    UPSTREAM_PRIMARY: PRIMARY
  };
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url) => { calls.push(url); throw new Error('down'); });

  const result = await call(worker, '/dns-query', env, { method: 'POST', body: query() });
  assert.equal(rcodeOf(await result.arrayBuffer()), 2);
  assert.deepEqual(calls, [PRIMARY, 'https://security.cloudflare-dns.com/dns-query', 'https://dns.quad9.net/dns-query']);
});

test('gateway fail-open with GATEWAY_FAIL_OPEN_UPSTREAM sends everything to that resolver only', async t => {
  const worker = await loadWorker();
  const NEXTDNS = 'https://doh3.dns.nextdns.io/abc123';
  const env = {
    RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }),
    GATEWAY_REQUIRED: 'true',
    GATEWAY_FAIL_OPEN: 'true',
    GATEWAY_FAIL_OPEN_UPSTREAM: NEXTDNS,
    UPSTREAM_PRIMARY: PRIMARY
  };
  const calls = [];
  let nextDnsUp = true;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push(url);
    if (url === PRIMARY) throw new Error('gateway down');
    if (!nextDnsUp) throw new Error('down');
    const answer = new Uint8Array(options.body.slice(0));
    answer[2] |= 0x80;
    return new Response(answer);
  });

  const ok = await call(worker, '/dns-query', env, { method: 'POST', body: query() });
  assert.equal(rcodeOf(await ok.arrayBuffer()), 0);
  assert.deepEqual(calls, [PRIMARY, NEXTDNS]);

  calls.length = 0;
  nextDnsUp = false;
  const failed = await call(worker, '/dns-query', env, { method: 'POST', body: query() });
  assert.equal(rcodeOf(await failed.arrayBuffer()), 2);
  assert.deepEqual(calls, [PRIMARY, NEXTDNS], 'no public resolver after the configured one');
});
