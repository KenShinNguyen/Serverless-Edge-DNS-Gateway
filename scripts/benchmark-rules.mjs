// Local Node baseline. Exclude network, storage and body reads by returning the
// same immutable input. Include Response construction on cache misses.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { RuleSnapshotManager } from '../src/rules-engine.ts';

const manifest = JSON.parse(readFileSync('dist/rules/latest.json', 'utf8'));
const bytes = readFileSync('dist/rules/' + manifest.object);
const buffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
const binary = { arrayBuffer: async () => buffer };
const bucket = {
  async get(key) {
    if (key === 'compiled/latest.json') return { json: async () => manifest };
    assert.equal(key, manifest.key);
    return binary;
  }
};
const samples = 100;
console.log({ node: process.version, rules: manifest.rules, bytes: buffer.byteLength, samples });
for (const hit of [true, false]) {
  let writes = 0;
  globalThis.caches = { default: {
    async match() { return hit ? binary : undefined; },
    async put(_key, response) {
      writes++;
      await response.body.cancel();
    }
  } };
  const cpu = [];
  const elapsed = [];
  for (let i = -5; i < samples; i++) {
    const tasks = [];
    const manager = new RuleSnapshotManager();
    const start = performance.now();
    const usage = process.cpuUsage();
    await manager.evaluate('example.com', bucket, { waitUntil(p) { tasks.push(p); } });
    await Promise.all(tasks);
    const { user, system } = process.cpuUsage(usage);
    const ms = performance.now() - start;
    assert.equal(manager.getLoadedRuleCount(), manifest.rules);
    if (i >= 0) {
      cpu.push((user + system) / 1000);
      elapsed.push(ms);
    }
  }
  assert.equal(writes, hit ? 0 : samples + 5);
  for (const [metric, values] of [['process CPU', cpu], ['elapsed', elapsed]]) {
    values.sort((a, b) => a - b);
    const stats = [50, 95, 99].map(p => 'p' + p + '=' + values[Math.ceil(samples * p / 100) - 1].toFixed(2));
    console.log(hit ? 'hit ' : 'miss', metric, '(ms)', ...stats);
  }
}
