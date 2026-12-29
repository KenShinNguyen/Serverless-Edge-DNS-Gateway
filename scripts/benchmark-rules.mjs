// CPU of loading rules into a new isolate, measured on workerd (Linux only).
// Each request builds its own RuleSnapshotManager, so it pays the cold cost.
// Reading the body counts: on workerd it costs more than parsing the table.
// The figure includes Miniflare's R2 and cache simulators, so compare the rows
// with each other and with `noop`; do not read them as billed Workers CPU.
import { readFileSync, readdirSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

const manifest = JSON.parse(readFileSync('dist/rules/latest.json', 'utf8'));
if (!manifest.shardIndexBase64) throw new Error('Run npm run compile-rules before benchmarking');
const variants = {
  whole: { ...manifest, shardIndexSha256: null, shardIndexBase64: undefined },
  sharded: { ...manifest, shardIndexBase64: undefined },
  inline: manifest
};
const domains = readFileSync('rules/blocklists.txt', 'utf8').split('\n').filter(line => line && !line.startsWith('#'));
const source = (name) => ({
  type: 'ESModule', path: name, contents: stripTypeScriptTypes(readFileSync('src/' + name, 'utf8'), { mode: 'transform' })
});
const main = `
import { RuleSnapshotManager } from './rules-engine.ts';
export default { async fetch(request, env, ctx) {
  const url = new URL(request.url);
  if (url.pathname === '/noop') return new Response('ok');
  const manager = new RuleSnapshotManager();
  for (const name of url.searchParams.get('names').split(',')) {
    const decision = await manager.evaluate(name, env[url.pathname.slice(1)], ctx);
    if (decision !== 'BLOCK') return new Response(name + ': ' + decision, { status: 500 });
  }
  return new Response('ok');
} };`;

// The manifest has one fixed cache key, so every variant needs its own edge cache.
let mf;
async function start(name, metadata) {
  mf = new Miniflare(await convertV4MiniflareOptions({
    workers: [{
      modules: [{ type: 'ESModule', path: 'main.js', contents: main }, source('rules-engine.ts'), source('rules-binary-format.ts')],
      compatibilityDate: '2026-11-20',
      r2Buckets: [name]
    }]
  }));
  const bucket = await mf.getR2Bucket(name);
  await bucket.put(manifest.key, readFileSync('dist/rules/' + manifest.object));
  await bucket.put(`compiled/shards-${manifest.sha256}.bin`, readFileSync('dist/rules/' + manifest.shardObject));
  await bucket.put('compiled/latest.json', JSON.stringify(metadata));
}

// utime + stime of our workerd children, in ms (USER_HZ is 100 on Linux).
function workerdCpu() {
  let ticks = 0;
  for (const pid of readdirSync('/proc').filter(name => /^\d+$/.test(name))) {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
      const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
      if (stat.includes('(workerd)') && Number(fields[1]) === process.pid) ticks += Number(fields[11]) + Number(fields[12]);
    } catch { /* the process ended */ }
  }
  return ticks * 10;
}

let cursor = 0;
async function load(path, names) {
  const list = Array.from({ length: names }, () => domains[(cursor += 7919) % domains.length]);
  const res = await mf.dispatchFetch(`http://bench${path}?names=${list}`);
  const text = await res.text();
  if (!res.ok) throw new Error(`${path}: ${text}`);
}

try {
  console.log({ rules: manifest.rules, node: process.version });
  const cases = [
    ['/whole', 1, 100], ['/whole', 20, 100],
    ['/sharded', 1, 300], ['/sharded', 20, 100],
    ['/inline', 1, 300], ['/inline', 20, 100], ['/noop', 1, 300]
  ];
  let current;
  for (const [path, names, samples] of cases) {
    const variant = path.slice(1);
    if (variants[variant] && variant !== current) {
      await mf?.dispose();
      await start(variant, variants[variant]);
      current = variant;
    }
    // Warm the edge cache, then replay identical names for every variant.
    cursor = 0;
    const warmups = path === '/sharded' || path === '/inline' ? Math.ceil(400 / names) : 10;
    for (let i = 0; i < warmups; i++) await load(path, names);
    cursor = 0;
    const elapsed = [];
    const before = workerdCpu();
    for (let i = 0; i < samples; i++) {
      const start = performance.now();
      await load(path, names);
      elapsed.push(performance.now() - start);
    }
    const cpu = (workerdCpu() - before) / samples;
    elapsed.sort((a, b) => a - b);
    const percentile = p => elapsed[Math.ceil(p * samples) - 1].toFixed(2);
    console.log(`${path} queries/isolate=${names} CPU ms/isolate=${cpu.toFixed(2)} wall ms/isolate p50=${percentile(0.5)} p95=${percentile(0.95)}`);
  }
} finally {
  await mf?.dispose();
}
