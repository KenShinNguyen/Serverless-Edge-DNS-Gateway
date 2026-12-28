import assert from 'node:assert/strict';
import test from 'node:test';
import { GEO_BYPASS_DOMAINS } from '../src/bundled-rules.ts';
import { query, rcodeOf, makeRulesBucket, response, opt } from './helpers.mjs';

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

  for (const name of GEO_BYPASS_DOMAINS) {
    const original = query({ questions: [{ name, type: 1 }] });
    calls.length = 0;
    const result = await call(worker, '/dns-query', env, {
      method: 'POST', body: original, headers: { 'CF-Connecting-IP': '203.0.113.7' }
    });
    assert.equal(rcodeOf(await result.arrayBuffer()), 0);
    assert.deepEqual(calls, [[PRIMARY, 'manual', original], [FALLBACK, 'manual', original]], name);
  }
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

const PROFILE = 'https://dns.nextdns.io/test01';
const GATEWAY_ENV = {
  GATEWAY_REQUIRED: 'true', GATEWAY_FAIL_OPEN: 'true', UPSTREAM_PRIMARY: PRIMARY,
  UPSTREAM_FALLBACK: FALLBACK, GATEWAY_FAIL_OPEN_UPSTREAM: PROFILE
};

async function route(t, overrides, respond) {
  const worker = await loadWorker();
  const env = {
    ...GATEWAY_ENV, ...overrides, RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] })
  };
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push({ url, redirect: options.redirect, body: options.body });
    return respond(url, options);
  });
  const send = async (body = query()) => {
    calls.length = 0;
    const path = env.DOH_TOKEN ? '/dns-query/' + env.DOH_TOKEN : '/dns-query';
    const result = await call(worker, path, env, { method: 'POST', body });
    return result.arrayBuffer();
  };
  return { send, calls, worker, env };
}

test('Gateway timeout → retryable SERVFAIL → NextDNS only, without ECS, redirects or private leaks', async t => {
  const { send, calls, env, worker } = await route(t, { DEBUG_ENABLED: 'true', DOH_TOKEN: 'mock' }, url => {
    if (url === PRIMARY) throw new Error('timeout');
    return new Response(response({ flags: url === FALLBACK ? 0x8182 : 0x8180 }));
  });
  assert.equal(rcodeOf(await send()), 0);
  assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK, PROFILE]);
  for (const c of calls) {
    assert.equal(c.redirect, 'manual');
    assert.deepEqual(c.body, query());
  }
  const blocked = query({ questions: [{ name: 'ads.example', type: 1 }] });
  assert.equal(rcodeOf(await send(blocked)), 3);
  assert.deepEqual(calls, []);
  const health = await call(worker, '/health', env, { headers: { Authorization: 'Bearer mock' } });
  assert.equal((await health.json()).gateway_fail_open_count, 1);
  const debug = await call(worker, '/debug/mock', env, { method: 'GET' });
  assert.equal(debug.status, 200);
  assert.doesNotMatch(await debug.text(), /test01/);
});

test('retry plain SERVFAIL via secondary Gateway before NextDNS; refuse implicit public fallback', async t => {
  const { send, calls } = await route(t, {}, url =>
    new Response(response({ flags: url === PRIMARY ? 0x8182 : 0x8180 })));
  assert.equal(rcodeOf(await send()), 0);
  assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK]);
});

test('policy answers, ambiguous extended errors and DNSSEC failures remain terminal', async t => {
  let answer;
  const { send, calls } = await route(t, {}, () => new Response(answer));
  for (const code of [0, 3, 5]) {
    answer = response({ flags: 0x8180 | code });
    assert.deepEqual(await send(), answer);
    assert.equal(calls.length, 1);
  }
  for (const ede of [6, 15, 16, 17, 18, 99]) {
    answer = response({ flags: 0x8182, additional: [opt({ rdata: [0, 15, 0, 2, 0, ede] })] });
    assert.deepEqual(await send(), answer);
    assert.equal(calls.length, 1);
  }
});

test('SERVFAIL with an empty OPT can retry, policy in a later option cannot', async t => {
  let rdata = [];
  const { send, calls } = await route(t, {}, url => url === PRIMARY
    ? new Response(response({ flags: 0x8182, additional: [opt({ rdata })] }))
    : new Response(response()));
  for (const [data, code] of [[[], 0], [[0, 15, 0, 2, 0, 23], 0],
    [[0, 15, 0, 2, 0, 23, 0, 15, 0, 2, 0, 15], 2]]) {
    rdata = data;
    assert.equal(rcodeOf(await send()), code);
    assert.equal(calls.length, code ? 1 : 2);
  }
});

test('HTTP denial/redirect cannot be bypassed; service downtime may retry', async t => {
  let status = 403;
  const { send, calls } = await route(t, {}, url => url === PRIMARY
    ? new Response(null, { status })
    : new Response(response()));
  for (status of [302, 401, 403, 404, 451]) {
    assert.equal(rcodeOf(await send()), 2);
    assert.equal(calls.length, 1);
  }
  for (status of [408, 429, 503]) {
    assert.equal(rcodeOf(await send()), 0);
    assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK]);
  }
});

test('missing/invalid profile or disabled fail-open never sends to a public resolver', async t => {
  const { send, calls, env, worker } = await route(t, {}, () => { throw new Error('network down'); });
  for (const profile of [undefined, '', 'https://dns.nextdns.io/', 'https://dns.nextdns.io/not-a-profile',
    'https://example.org/test01', 'https://dns.nextdns.io.example.org/test01',
    'http://dns.nextdns.io/test01', PROFILE + '?bad=1', PROFILE + '#fragment',
    'https://user@dns.nextdns.io/test01', 'https://dns.nextdns.io:444/test01', PROFILE]) {
    env.GATEWAY_FAIL_OPEN_UPSTREAM = profile;
    if (profile === PROFILE) env.GATEWAY_FAIL_OPEN = 'false';
    assert.equal(rcodeOf(await send()), 2);
    assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK]);
    const health = await call(worker, '/health', env, { method: 'GET' });
    assert.equal((await health.json()).gateway_fail_open, false);
  }
});

test('ambiguous or mismatched response never triggers handoff to another resolver', async t => {
  const { send, calls } = await route(t, {}, () => new Response(new Uint8Array([0, 0])));
  assert.equal(rcodeOf(await send()), 2);
  assert.deepEqual(calls.map(c => c.url), [PRIMARY]);
});

test('an outage preserves A, SVCB and HTTPS questions on the configured profile', async t => {
  const { send, calls } = await route(t, {}, (url, options) => {
    if (url !== PROFILE) return new Response(null, { status: 503 });
    const answer = new Uint8Array(options.body.slice(0));
    answer[2] |= 0x80;
    return new Response(answer);
  });
  for (const type of [1, 64, 65]) {
    const original = query({ questions: [{ name: 'app.example', type }] });
    assert.equal(rcodeOf(await send(original)), 0);
    assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK, PROFILE]);
    assert.deepEqual(calls[2].body, original);
  }
});

test('two hanging Gateways still leave NextDNS its reserved share of the deadline', async t => {
  const budgets = {};
  const { send, calls } = await route(t, {}, (url, options) => {
    if (url === PROFILE) {
      budgets.profile = Date.now();
      return new Response(response());
    }
    return new Promise((_, reject) => {
      options.signal.addEventListener('abort', () => reject(options.signal.reason));
    });
  });
  // AbortSignal.timeout does not hold the event loop open in Node.
  const keepAlive = setTimeout(() => {}, 10_000);
  t.after(() => clearTimeout(keepAlive));
  const started = Date.now();
  assert.equal(rcodeOf(await send()), 0);
  assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK, PROFILE]);
  const left = 4500 - (budgets.profile - started);
  assert.ok(left >= 900, `NextDNS reached with only ${left} ms left`);
});

test('health separates snapshot age, refresh failures and readiness', async t => {
  const worker = await loadWorker();
  const bucket = await makeRulesBucket({ block: ['ads.example'] });
  const manifest = await (await bucket.get('compiled/latest.json')).json();
  const generated = Date.parse(manifest.generatedAt);
  let now = generated + 86400000 - 1000;
  t.mock.method(Date, 'now', () => now);
  const tasks = [];
  const env = { RULES_BUCKET: bucket };
  async function health() {
    const res = await worker.fetch(new Request('https://edge.example/health'), env,
      { waitUntil(task) { tasks.push(task); } });
    await Promise.all(tasks.splice(0));
    assert.equal(res.status, 200);
    return res.json();
  }

  const first = await health();
  assert.equal(first.snapshot_age_seconds, 86399);
  assert.equal(first.snapshot_overdue, false);
  assert.equal(first.gateway_fail_open_count, 0);
  now += 1000;
  assert.equal((await health()).snapshot_overdue, true);

  now += 360000;
  await health(); // revalidate in the background with the same SHA
  const checked = await health();
  assert.equal(checked.snapshot_age_seconds, 86760);
  assert.equal(checked.last_reload_success, new Date(now).toISOString());
  assert.equal(checked.rules_status, 'ready');

  now += 360000;
  env.RULES_BUCKET = { async get() { throw new Error('sensitive-value'); } };
  await health();
  const stale = await health();
  assert.equal(stale.ready, true);
  assert.equal(stale.rules_status, 'stale');
  assert.equal(stale.last_reload_success, checked.last_reload_success);
  assert.equal(stale.last_reload_error, 'reload_failed');
  assert.doesNotMatch(JSON.stringify(stale), /sensitive-value/);

  now += 61000;
  manifest.generatedAt = new Date(now).toISOString();
  env.RULES_BUCKET = bucket;
  await health();
  const recovered = await health();
  assert.equal(recovered.snapshot_age_seconds, 0);
  assert.equal(recovered.snapshot_overdue, false);
  assert.equal(recovered.last_reload_error, null);
  assert.equal(recovered.rules_status, 'ready');
});

test('missing R2 reports degraded health with unknown age', async () => {
  const res = await call(await loadWorker(), '/health', {});
  assert.equal(res.status, 503);
  const data = await res.json();
  assert.equal(data.rules_status, 'degraded');
  assert.equal(data.snapshot_age_seconds, null);
  assert.equal(data.snapshot_overdue, null);
  assert.equal(data.last_reload_success, null);
  assert.equal(data.last_reload_error, 'binding_unavailable');
});

const breaker = { GATEWAY_CIRCUIT_BREAKER: 'true' };

test('three transport failures bypass only the failing location, then probe and recover', async t => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  let down = true;
  const { send, calls, worker, env } = await route(t, breaker, url => {
    if (url === PRIMARY && down) throw new Error('network down');
    return new Response(response());
  });
  const health = async () => (await (await call(worker, '/health', env)).json()).gateway_circuits;
  for (let i = 0; i < 3; i++) {
    assert.equal(rcodeOf(await send()), 0);
    assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK]);
  }
  now += 9999;
  await send();
  assert.deepEqual(calls.map(c => c.url), [FALLBACK]);
  const status = await health();
  assert.deepEqual(status.primary, { state: 'open', failures: 3, skipped: 1, retry_after_ms: 1 });
  assert.equal(status.fallback.state, 'closed');
  assert.doesNotMatch(JSON.stringify(status), /cloudflare-gateway/);
  now++;
  assert.equal((await health()).primary.state, 'half_open');
  await send(); // failed probe opens another cooldown immediately
  await send();
  assert.deepEqual(calls.map(c => c.url), [FALLBACK]);
  down = false;
  now += 10000;
  await send();
  assert.deepEqual(calls.map(c => c.url), [PRIMARY]);
  assert.equal((await health()).primary.state, 'closed');
});

test('open locations still enforce the fail-open profile and local blocks', async t => {
  const { send, calls, env } = await route(t, breaker, url => url === PROFILE
    ? new Response(response()) : new Response(null, { status: 503 }));
  for (let i = 0; i < 3; i++) await send();
  assert.equal(rcodeOf(await send()), 0);
  assert.deepEqual(calls.map(c => c.url), [PROFILE]);
  assert.equal(rcodeOf(await send(query({ questions: [{ name: 'ads.example', type: 1 }] }))), 3);
  assert.deepEqual(calls, []);
  env.GATEWAY_FAIL_OPEN = 'false';
  assert.equal(rcodeOf(await send()), 2);
  assert.deepEqual(calls, []);
  env.GATEWAY_CIRCUIT_BREAKER = 'false';
  assert.equal(rcodeOf(await send()), 2);
  assert.deepEqual(calls.map(c => c.url), [PRIMARY, FALLBACK]);
});

test('policy, malformed replies and domain SERVFAIL never open a location', async t => {
  let reply;
  const { calls, send } = await route(t, breaker, url => url === PRIMARY ? reply() : new Response(response()));
  for (reply of [
    () => new Response(null, { status: 403 }),
    () => new Response(new Uint8Array([0])),
    () => new Response(response({ flags: 0x8183 })),
    () => new Response(response({ flags: 0x8182 })),
  ]) {
    for (let i = 0; i < 4; i++) {
      await send();
      assert.equal(calls[0].url, PRIMARY);
    }
  }
});

test('X-Upstream names the resolver that answered, and fail-open is logged with its reasons', async t => {
  const worker = await loadWorker();
  const env = { ...GATEWAY_ENV, RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }) };
  let down = new Set();
  t.mock.method(globalThis, 'fetch', async url => {
    if (down.has(url)) throw new Error(`connect ${url} failed`);
    return new Response(response());
  });
  const logs = [];
  t.mock.method(console, 'warn', line => logs.push(['warn', JSON.parse(line)]));
  t.mock.method(console, 'error', line => logs.push(['error', JSON.parse(line)]));
  const upstream = async () =>
    (await call(worker, '/dns-query', env, { method: 'POST', body: query() })).headers.get('x-upstream');

  assert.equal(await upstream(), 'Gateway');
  down = new Set([PRIMARY]);
  assert.equal(await upstream(), 'Gateway-Fallback');
  assert.deepEqual(logs, []);

  down = new Set([PRIMARY, FALLBACK]);
  assert.equal(await upstream(), 'NextDNS-FailOpen');
  assert.equal(logs.length, 1);
  const [level, entry] = logs[0];
  assert.equal(level, 'warn');
  assert.equal(entry.event, 'gateway_fail_open');
  assert.deepEqual(entry.reasons.map(r => r.location), ['primary', 'fallback']);
  // Lý do lỗi không được mang URL location (có slug riêng của tài khoản).
  assert.doesNotMatch(JSON.stringify(entry), /cloudflare-gateway\.com/);

  logs.length = 0;
  down = new Set([PRIMARY, FALLBACK, PROFILE]);
  assert.equal(await upstream(), 'Gateway-Failed');
  assert.equal(logs[0][0], 'error');
  assert.equal(logs[0][1].event, 'gateway_unavailable');
  assert.deepEqual(logs[0][1].reasons.map(r => r.location), ['primary', 'fallback', 'fail_open']);
});

test('an open circuit is reported as the fail-open reason', async t => {
  const worker = await loadWorker();
  const env = {
    ...GATEWAY_ENV, UPSTREAM_FALLBACK: undefined, GATEWAY_CIRCUIT_BREAKER: 'true',
    RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] })
  };
  t.mock.method(globalThis, 'fetch', async url => {
    if (url === PRIMARY) throw new Error('timeout');
    return new Response(response());
  });
  const logs = [];
  t.mock.method(console, 'warn', line => logs.push(JSON.parse(line)));
  for (let i = 0; i < 4; i++) {
    const res = await call(worker, '/dns-query', env, { method: 'POST', body: query() });
    assert.equal(res.headers.get('x-upstream'), 'NextDNS-FailOpen');
  }
  assert.deepEqual(logs.at(-1).reasons, [{ location: 'primary', reason: 'circuit_open' }]);
});

test('Gateway plan reuses validated locations but never keeps a rotated profile or a disabled route', async () => {
  const { IsolateState } = await import('../src/state.ts');
  const state = new IsolateState();
  const env = { ...GATEWAY_ENV };
  const first = state.gateway(env);
  assert.equal(state.gateway({ ...env }), first);
  assert.equal(first.locations.length, 2);
  assert.equal(first.failOpen, PROFILE);
  env.UPSTREAM_FALLBACK = PRIMARY;
  assert.equal(state.gateway(env).locations.length, 1);
  env.GATEWAY_FAIL_OPEN_UPSTREAM = 'https://dns.nextdns.io/def456';
  assert.equal(state.gateway(env).failOpen, env.GATEWAY_FAIL_OPEN_UPSTREAM);
  env.GATEWAY_FAIL_OPEN = 'false';
  assert.equal(state.gateway(env).failOpen, undefined);
  env.UPSTREAM_PRIMARY = 'https://example.org/dns-query';
  assert.equal(state.gateway(env).locations.length, 0);
});
