import test from 'node:test';
import assert from 'node:assert/strict';
import { RepeatCounter, questionHash } from '../src/repeats.ts';
import { query, response, opt, makeRulesBucket, matchingAnswer } from './helpers.mjs';

const ask = (name, type = 1, extra = {}) => query({ questions: [{ name, type }], ...extra });
const answer = (ttl) => response({ answers: ttl === null ? [] : [{ ttl }] });

test('the question hash ignores ID, letter case and EDNS size, but not type or DNSSEC bits', () => {
  const base = questionHash(ask('a.example'));
  assert.equal(questionHash(ask('A.Example', 1, { id: 7 })), base);
  assert.equal(questionHash(ask('a.example', 1, { additional: [opt({ udpSize: 1232, ttlField: 0 })] })), base);
  const others = [ask('b.example'), ask('a.example', 28), ask('a.example', 1, { flags: 0x0110 }),
    ask('a.example', 1, { additional: [opt()] })].map(questionHash);
  assert.equal(new Set([base, ...others]).size, 5);
  // Type 65 (HTTPS) is the byte for "A". Only the name may be lowercased.
  assert.notEqual(questionHash(ask('a.example', 65)), questionHash(ask('a.example', 97)));
});

test('an answer counts as reusable for its TTL, up to each limit, and a hit does not extend it', () => {
  const repeats = new RepeatCounter();
  const at = (seconds, ttl = 300) => repeats.record(ask('a.example'), answer(ttl), seconds * 1000, seconds * 1000 + 20);
  at(0);
  at(30);
  assert.deepEqual(repeats.snapshot(), { queries: 2, hits_60s: 1, hits_3600s: 1 });
  at(61); // past 60 s even though the hit at 30 s was more recent
  assert.deepEqual(repeats.snapshot(), { queries: 3, hits_60s: 1, hits_3600s: 2 });
  at(301);
  assert.deepEqual(repeats.snapshot(), { queries: 4, hits_60s: 1, hits_3600s: 2 });
});

test('concurrent queries and answers without a usable TTL are not hits', () => {
  const repeats = new RepeatCounter();
  repeats.record(ask('a.example'), answer(300), 0, 30);
  repeats.record(ask('a.example'), answer(300), 10, 40); // arrived before the first answer
  repeats.record(ask('a.example'), answer(300), 35, 60); // arrived after it
  for (const ttl of [0, null]) for (const time of [0, 100]) repeats.record(ask('b.example'), answer(ttl), time, time + 20);
  assert.deepEqual(repeats.snapshot(), { queries: 7, hits_60s: 1, hits_3600s: 1 });
});

test('only a bounded number of questions is remembered', () => {
  const repeats = new RepeatCounter();
  for (let i = 0; i <= 1000; i++) repeats.record(ask(`n${i}.example`), answer(300), i, i);
  repeats.record(ask('n1000.example'), answer(300), 2000, 2000);
  assert.equal(repeats.snapshot().hits_60s, 1);
  repeats.record(ask('n0.example'), answer(300), 2000, 2000);
  assert.equal(repeats.snapshot().hits_60s, 1);
});

test('/metrics reports repeats of Gateway answers only, and every query still goes upstream', async t => {
  const env = { DOH_ACCESS_TOKEN: 'admin', RULES_BUCKET: await makeRulesBucket({ block: ['ads.example'] }),
    GATEWAY_REQUIRED: 'true', UPSTREAM_PRIMARY: 'https://primary.cloudflare-gateway.com/dns-query',
    GATEWAY_FAIL_OPEN: 'true', GATEWAY_FAIL_OPEN_UPSTREAM: 'https://dns.nextdns.io/test01' };
  const worker = (await import('../src/index.ts?repeats')).default;
  const send = (path, body) => worker.fetch(new Request('https://worker.example' + path, {
    method: body ? 'POST' : 'GET', body, headers: { Authorization: 'Bearer admin' } }), env, { waitUntil() {} });
  let now = 1_000_000;
  t.mock.method(Date, 'now', () => now);
  t.mock.method(console, 'warn', () => {});
  let gatewayUp = true;
  const upstream = t.mock.method(globalThis, 'fetch', async (url, init) => {
    now += 20;
    if (!gatewayUp && url.includes('cloudflare-gateway')) throw new Error('down');
    return matchingAnswer(new Response(answer(300)), init);
  });
  for (const name of ['a.example', 'a.example', 'ads.example', 'ads.example', 'b.example']) await send('/dns-query', ask(name));
  gatewayUp = false;
  await send('/dns-query', ask('a.example')); // fail-open answer
  const metrics = await (await send('/metrics')).json();
  assert.deepEqual(metrics.dns_repeats, { queries: 3, hits_60s: 1, hits_3600s: 1 });
  assert.equal(upstream.mock.callCount(), 5);
  assert.doesNotMatch(JSON.stringify(metrics), /\.example/);
});
