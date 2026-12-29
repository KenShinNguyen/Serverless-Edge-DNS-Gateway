import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { RuleSnapshotManager, ZeroCopyRuleTable } from '../src/rules-engine.ts';
import { SHARD_INDEX_BYTES, parseShardIndex, shardOf } from '../src/rules-binary-format.ts';
import { buildShardFile, encodeShardIndex, shardKey, verifyShardFile } from '../scripts/shard-file.mjs';
import { projectManifestFromHistory, rollbackSnapshot, unrevokeSha } from '../scripts/r2-state.mjs';
import { buildRetainedVersions, putShardFile, verifyAndHealHistory } from '../scripts/publish-r2.mjs';
import { verifyR2State } from '../scripts/verify-r2-state.mjs';
import { buildRuleBinary, query, rcodeOf } from './helpers.mjs';

const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const table = (part) => ({ buffer: Buffer.from(buildRuleBinary([...part])) });

/** One published snapshot: whole binary, shard file and its manifest entry. */
function snapshot(rules, version = 'v1') {
  const effective = new Map(Object.entries(rules));
  const binary = table(effective).buffer;
  const sha256 = sha(binary);
  const { bytes, indexSha256 } = buildShardFile(effective, table);
  const entry = {
    sha256, version, sourceSha256: null, shardIndexSha256: indexSha256, rules: effective.size,
    key: `compiled/rules-${sha256}.bin`, stats: `compiled/stats-${sha256}.json`,
    generatedAt: '2026-12-25T00:00:00.000Z'
  };
  return { entry, binary, shards: bytes };
}

/** R2 binding with range reads. */
function bucketOf(...snapshots) {
  const objects = new Map(snapshots.flatMap(s => [[s.entry.key, s.binary], [shardKey(s.entry.sha256), s.shards]]));
  const reads = [];
  return {
    objects, reads,
    latest: snapshots[0].entry,
    async get(key, options) {
      if (key === 'compiled/latest.json') { reads.push('manifest'); const m = this.latest; return { json: async () => m }; }
      const { offset = 0, length } = options?.range ?? {};
      reads.push(!options ? 'whole' : offset === 0 ? 'index' : 'shard');
      const bytes = objects.get(key);
      if (!bytes) return null;
      const part = Uint8Array.from(length === undefined ? bytes : bytes.subarray(offset, offset + length));
      return { arrayBuffer: async () => part.buffer };
    }
  };
}

function context() {
  const pending = [];
  return { pending, waitUntil(p) { pending.push(p); } };
}

test('every suffix of two or more labels maps to one shard, whatever the case or trailing dot', () => {
  const expected = shardOf('example.com');
  for (const name of ['a.example.com', 'x.y.example.com', 'X.Example.COM', 'a.example.com.']) {
    assert.equal(shardOf(name), expected, name);
  }
  assert.ok(new Set(Array.from({ length: 500 }, (_, i) => shardOf(`site${i}.com`))).size > 50, 'names spread over the shards');
});

test('sharded lookup agrees with the whole table', async () => {
  const labels = ['a', 'ads', 'cdn', 'x1', 'shop', 'co', 'com', 'net', 'vn'];
  let seed = 7;
  const next = (n) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
  const name = (min) => Array.from({ length: min + next(3) }, () => labels[next(labels.length)]).join('.');
  const rules = { zip: 'BLOCK', 'ok.zip': 'ALLOW' };
  for (let i = 0; i < 400; i++) rules[name(2)] = next(4) ? 'BLOCK' : 'ALLOW';
  const s = snapshot(rules);
  verifyShardFile(s.shards, { indexSha256: s.entry.shardIndexSha256, rules: s.entry.rules });
  const whole = new ZeroCopyRuleTable(Uint8Array.from(s.binary).buffer);
  const bucket = bucketOf(s);
  const manager = new RuleSnapshotManager();
  const seen = new Set();
  for (const probe of ['zip', 'a.zip', 'b.ok.zip', 'com', '', ...Array.from({ length: 3000 }, () => name(1))]) {
    const decision = await manager.evaluate(probe, bucket, context());
    seen.add(decision);
    assert.equal(decision, whole.evaluate(probe), probe);
  }
  assert.deepEqual([...seen].sort(), ['ALLOW', 'BLOCK', 'PASS']);
  assert.ok(!bucket.reads.includes('whole'));
});

test('a cold query reads the manifest, the index and one shard; the next one reads nothing', async () => {
  const bucket = bucketOf(snapshot({ 'ads.example': 'BLOCK', 'good.ads.example': 'ALLOW' }));
  const manager = new RuleSnapshotManager();
  assert.equal(await manager.evaluate('x.ads.example', bucket, context()), 'BLOCK');
  assert.deepEqual(bucket.reads, ['manifest', 'index', 'shard']);
  assert.equal(await manager.evaluate('good.ads.example', bucket, context()), 'ALLOW');
  assert.equal(bucket.reads.length, 3);
  assert.equal(manager.getHealth().ruleCount, 2);
  assert.equal(manager.getHealth().shardsLoaded, 1);
});

test('inline index needs just a manifest and one range read, then no I/O', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK', 'ok.ads.example': 'ALLOW' });
  const bucket = bucketOf(s);
  bucket.latest.shardIndexBase64 = encodeShardIndex(s.shards);
  const manager = new RuleSnapshotManager();
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
  assert.equal(await manager.evaluate('ok.ads.example', bucket, context()), 'ALLOW');
  assert.deepEqual(bucket.reads, ['manifest', 'shard']);
});

test('invalid or unrelated inline data falls back to the verified index range', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK' });
  const wrong = encodeShardIndex(snapshot({ 'ads.example': 'ALLOW' }).shards);
  for (const value of [123, 'short', '!'.repeat(wrong.length), wrong]) {
    const bucket = bucketOf(s);
    bucket.latest.shardIndexBase64 = value;
    const manager = new RuleSnapshotManager();
    assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
    assert.deepEqual(bucket.reads, ['manifest', 'index', 'shard']);
  }
  s.shards[20] ^= 1;
  const manager = new RuleSnapshotManager();
  assert.equal(await manager.evaluate('ads.example', bucketOf(s), context()), 'PASS');
  assert.equal(manager.getHealth().active, false);
});

test('a verified inline index still requires matching rule counts and shard bytes', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK' });
  s.entry.shardIndexBase64 = encodeShardIndex(s.shards);
  const manager = new RuleSnapshotManager();
  const bad = bucketOf(s);
  bad.latest = { ...s.entry, rules: 2 };
  assert.equal(await manager.evaluate('ads.example', bad, context()), 'PASS');
  assert.match(manager.getHealth().error, /Rule count mismatch/);
  s.shards.fill(0, SHARD_INDEX_BYTES);
  const cold = new RuleSnapshotManager();
  assert.equal(await cold.evaluate('ads.example', bucketOf(s), context()), 'UNAVAILABLE');
  assert.match(cold.getHealth().error, /SHA-256 mismatch/);
});

test('refresh reuses an unchanged table even when an earlier shard moved its offset', async () => {
  assert.ok(shardOf('earlier.test') < shardOf('ads.example'));
  const old = snapshot({ 'ads.example': 'BLOCK' });
  const fresh = snapshot({ 'ads.example': 'BLOCK', 'earlier.test': 'ALLOW' }, 'v2');
  fresh.entry.shardIndexBase64 = encodeShardIndex(fresh.shards);
  const bucket = bucketOf(old, fresh);
  const manager = new RuleSnapshotManager();
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
  bucket.latest = fresh.entry;
  bucket.reads.length = 0;
  manager.nextCheckAt = 0;
  const ctx = context();
  await manager.evaluate('ads.example', bucket, ctx);
  await Promise.all(ctx.pending);
  assert.equal(manager.getLoadedVersion(), 'v2');
  assert.equal(manager.getHealth().shardsLoaded, 1);
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
  assert.deepEqual(bucket.reads, ['manifest']);
  assert.equal(await manager.evaluate('earlier.test', bucket, context()), 'ALLOW');
  assert.deepEqual(bucket.reads, ['manifest', 'shard']);
});

test('a manifest without a shard index still loads the whole binary', async () => {
  const bucket = bucketOf(snapshot({ 'ads.example': 'BLOCK' }));
  bucket.latest = { ...bucket.latest, shardIndexSha256: null };
  const manager = new RuleSnapshotManager();
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
  assert.deepEqual(bucket.reads, ['manifest', 'whole']);
  assert.equal(manager.getHealth().shardsLoaded, null);
});

test('a corrupt shard is not used, is not retried at once and is reported', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK' });
  s.shards[parseShardIndex(s.shards.subarray(0, SHARD_INDEX_BYTES)).shards[shardOf('ads.example')].offset + 30] ^= 1;
  const bucket = bucketOf(s);
  const manager = new RuleSnapshotManager();
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'UNAVAILABLE');
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'UNAVAILABLE');
  assert.equal(bucket.reads.filter(r => r === 'shard').length, 1);
  assert.match(manager.getHealth().error, /SHA-256 mismatch/);
  assert.equal(manager.getHealth().status, 'stale');
});

test('a corrupt index never activates the snapshot', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK' });
  s.shards[20] ^= 1;
  const manager = new RuleSnapshotManager();
  assert.equal(await manager.evaluate('ads.example', bucketOf(s), context()), 'PASS');
  assert.equal(manager.getHealth().active, false);
});

test('after an update the old shard answers until the new one is read, and stays if that fails', async () => {
  for (const broken of [false, true]) {
    const old = snapshot({ 'ads.example': 'BLOCK' }, 'v1');
    const fresh = snapshot({ 'ads.example': 'ALLOW' }, 'v2');
    const bucket = bucketOf(old, fresh);
    const manager = new RuleSnapshotManager();
    assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');

    bucket.latest = fresh.entry;
    manager.nextCheckAt = 0;
    const refresh = context();
    await manager.evaluate('ads.example', bucket, refresh);
    await Promise.all(refresh.pending);
    assert.equal(manager.getLoadedVersion(), 'v2');
    if (broken) bucket.objects.delete(shardKey(fresh.entry.sha256));

    const first = context();
    assert.equal(await manager.evaluate('ads.example', bucket, first), 'BLOCK');
    assert.equal(first.pending.length, 1);
    await Promise.all(first.pending);
    assert.equal(await manager.evaluate('ads.example', bucket, context()), broken ? 'BLOCK' : 'ALLOW');
  }
});

test('a slow shard read gives up after the cold budget and finishes in the background', { timeout: 5000 }, async () => {
  const bucket = bucketOf(snapshot({ 'ads.example': 'BLOCK' }));
  const gate = Promise.withResolvers();
  const get = bucket.get;
  bucket.get = async function (key, options) {
    if (options?.range.offset > 0) await gate.promise;
    return get.call(this, key, options);
  };
  const manager = new RuleSnapshotManager();
  const ctx = context();
  assert.equal(await manager.evaluate('ads.example', bucket, ctx), 'UNAVAILABLE');
  gate.resolve();
  await Promise.all(ctx.pending);
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
});

test('while its shard is unreadable a query uses the bundled fallback list and /health is not ready', async () => {
  const { default: worker } = await import('../src/index.ts?shards');
  const s = snapshot({ 'ads.example': 'BLOCK' });
  const bucket = bucketOf(s);
  s.shards.fill(0, SHARD_INDEX_BYTES);
  const send = (path, init) => worker.fetch(new Request(`https://dns.example${path}`, init), { RULES_BUCKET: bucket }, context());
  const blocked = await send('/dns-query', { method: 'POST', body: query({ questions: [{ name: 'doubleclick.net', type: 1 }] }) });
  assert.equal(blocked.headers.get('x-blocked'), 'doubleclick.net');
  assert.equal(rcodeOf(await blocked.arrayBuffer()), 3);
  const health = await send('/health');
  assert.equal(health.status, 503);
  const body = await health.json();
  assert.equal(body.rules_count, 1);
  assert.equal(body.rules_shards_loaded, 0);
  assert.equal(body.last_reload_error, 'digest_mismatch');
});

/** Just enough S3 for the publisher's state functions. */
function s3Of(...snapshots) {
  const manifest = projectManifestFromHistory(snapshots.map(s => s.entry));
  const objects = new Map([['compiled/latest.json', Buffer.from(JSON.stringify(manifest))]]);
  for (const { entry, binary, shards } of snapshots) {
    objects.set(entry.key, binary);
    objects.set(shardKey(entry.sha256), shards);
    objects.set(entry.stats, Buffer.from(JSON.stringify({ sha256: entry.sha256, rules: entry.rules })));
  }
  return {
    objects,
    async send({ constructor: { name }, input }) {
      if (name === 'ListObjectsV2Command') return { Contents: [...objects.keys()].map(Key => ({ Key })) };
      if (name === 'DeleteObjectsCommand') { for (const { Key } of input.Delete.Objects) objects.delete(Key); return {}; }
      if (name === 'PutObjectCommand') { objects.set(input.Key, Buffer.from(input.Body)); return {}; }
      const bytes = objects.get(input.Key);
      if (!bytes) throw Object.assign(new Error('missing'), { name: 'NotFound', $metadata: { httpStatusCode: 404 } });
      if (name === 'HeadObjectCommand') return { ContentLength: bytes.length };
      return { Body: { transformToString: async () => bytes.toString(), transformToByteArray: async () => Uint8Array.from(bytes) } };
    }
  };
}

test('rollback checks the shard file, keeps its digest and prunes the one it leaves', async () => {
  const bad = snapshot({ 'example.com': 'BLOCK' }, 'v2');
  const good = snapshot({ 'ads.example': 'BLOCK' }, 'v1');
  const s3 = s3Of(bad, good);
  await rollbackSnapshot(s3, 'b', { reason: 'test' });
  const latest = JSON.parse(s3.objects.get('compiled/latest.json'));
  assert.equal(latest.shardIndexSha256, good.entry.shardIndexSha256);
  assert.equal(latest.shardIndexBase64, encodeShardIndex(good.shards));
  assert.equal(latest.history[0].shardIndexBase64, undefined);
  await verifyR2State(s3, 'b');
  const restored = await unrevokeSha(s3, 'b', bad.entry.sha256);
  assert.equal(restored.manifest.shardIndexBase64, latest.shardIndexBase64);
  assert.ok(s3.objects.has(shardKey(good.entry.sha256)));
  assert.ok(!s3.objects.has(shardKey(bad.entry.sha256)));

  const damaged = s3Of(bad, good);
  damaged.objects.get(shardKey(good.entry.sha256))[SHARD_INDEX_BYTES + 20] ^= 1;
  await assert.rejects(rollbackSnapshot(damaged, 'b', { reason: 'test' }), /Shard \d+ SHA mismatch/);
});

test('R2 verification fails on a damaged or missing shard file', async () => {
  const ok = s3Of(snapshot({ 'ads.example': 'BLOCK' }));
  assert.equal((await verifyR2State(ok, 'b')).verified[0].sharded, true);
  const manifest = JSON.parse(ok.objects.get('compiled/latest.json'));
  manifest.shardIndexBase64 = encodeShardIndex(snapshot({ 'ads.example': 'ALLOW' }).shards);
  ok.objects.set('compiled/latest.json', Buffer.from(JSON.stringify(manifest)));
  await assert.rejects(verifyR2State(ok, 'b'), /Inline shard index/);
  const s = snapshot({ 'ads.example': 'BLOCK' });
  s.shards[s.shards.length - 1] ^= 1;
  await assert.rejects(verifyR2State(s3Of(s), 'b'), /SHA mismatch/);
  const missing = s3Of(s);
  missing.objects.delete(shardKey(s.entry.sha256));
  await assert.rejects(verifyR2State(missing, 'b'), /missing/);
});

test('publish history keeps the shard digest and drops an entry whose shard file is gone', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK' });
  const [kept] = buildRetainedVersions(null, s.entry, 1);
  assert.equal(kept.shardIndexSha256, s.entry.shardIndexSha256);
  const s3 = s3Of(s);
  assert.equal((await verifyAndHealHistory(s3, 'b', [kept])).length, 1);
  s3.objects.delete(shardKey(s.entry.sha256));
  assert.equal((await verifyAndHealHistory(s3, 'b', [kept])).length, 0);
});

test('publishing stops when R2 stored a truncated shard file', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK' });
  const s3 = s3Of(s);
  await putShardFile(s3, 'b', s.entry.sha256, s.shards);
  const send = s3.send;
  s3.send = async (command) => command.constructor.name === 'HeadObjectCommand' ? { ContentLength: 10 } : send(command);
  await assert.rejects(putShardFile(s3, 'b', s.entry.sha256, s.shards), /Shard ContentLength mismatch/);
});

test('concurrent cold requests read a single shard, with a separate owner for each shard', async () => {
  const s = snapshot({ 'ads.example': 'BLOCK', 'earlier.test': 'ALLOW' });
  const bucket = bucketOf(s);
  const manager = new RuleSnapshotManager();
  await manager.evaluate('', bucket, context());
  const requests = Array.from({ length: 32 }, () => manager.evaluate('ads.example', bucket, context()));
  assert.equal(await manager.evaluate('earlier.test', bucket, context()), 'ALLOW');
  assert.deepEqual(await Promise.all(requests), Array(32).fill('BLOCK'));
  assert.deepEqual(bucket.reads, ['manifest', 'index', 'shard', 'shard']);
  assert.deepEqual(manager.getIoStats(), { r2_reads: 4, shard_followers: 31, manifest_cache_hits: 0 });
});

test('a stalled shard owner can be replaced and its late failure cannot poison the table', async t => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const bucket = bucketOf(snapshot({ 'ads.example': 'BLOCK' }));
  const manager = new RuleSnapshotManager();
  await manager.evaluate('', bucket, context());
  const get = bucket.get.bind(bucket);
  const gate = Promise.withResolvers();
  bucket.get = () => gate.promise;
  const stalled = manager.evaluate('ads.example', bucket, context());
  bucket.get = get;
  now += 251;
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
  gate.reject(new Error('late failure'));
  assert.equal(await stalled, 'BLOCK');
  assert.equal(manager.getHealth().status, 'ready');
  assert.equal(manager.getHealth().error, null);
});

test('a successful shard retry clears its own health error without hiding other failures', async t => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const s = snapshot({ 'ads.example': 'BLOCK', 'earlier.test': 'ALLOW' });
  const bucket = bucketOf(s);
  const manager = new RuleSnapshotManager();
  await manager.evaluate('', bucket, context());
  bucket.objects.clear();
  for (const name of ['ads.example', 'earlier.test']) {
    assert.equal(await manager.evaluate(name, bucket, context()), 'UNAVAILABLE');
  }
  bucket.objects.set(shardKey(s.entry.sha256), s.shards);
  now += 60001;
  assert.equal(await manager.evaluate('ads.example', bucket, context()), 'BLOCK');
  assert.equal(manager.getHealth().status, 'stale');
  assert.equal(await manager.evaluate('earlier.test', bucket, context()), 'ALLOW');
  assert.equal(manager.getHealth().status, 'ready');
});
