import test from "node:test";
import { makeRulesBucket } from "./helpers.mjs";
import assert from "node:assert/strict";
import { RuleSnapshotManager, ZeroCopyRuleTable } from "../src/rules-engine.ts";

const MAGIC = 0x534e4445;
const ALLOW_FLAG = 0x40000000;

function buildRules(entries) {
  const sorted = [...entries].sort((a, b) => Buffer.from(a[0]).compare(Buffer.from(b[0])));
  const pool = Buffer.concat(sorted.map(([domain]) => Buffer.from(domain)));
  const buffer = new ArrayBuffer(16 + (sorted.length + 1) * 4 + pool.length);
  const view = new DataView(buffer);
  view.setUint32(0, MAGIC, true);
  view.setUint16(4, 1, true);
  view.setUint16(6, 0, true);
  view.setUint32(8, sorted.length, true);
  view.setUint32(12, pool.length, true);

  let offset = 0;
  for (let i = 0; i < sorted.length; i++) {
    const [domain, action] = sorted[i];
    view.setUint32(16 + i * 4, (action === "ALLOW" ? ALLOW_FLAG : 0) | offset, true);
    new Uint8Array(buffer, 16 + (sorted.length + 1) * 4 + offset, domain.length).set(Buffer.from(domain));
    offset += domain.length;
  }
  view.setUint32(16 + sorted.length * 4, offset, true);
  return buffer;
}

test("most-specific suffix wins", () => {
  const table = new ZeroCopyRuleTable(buildRules([
    ["example.com", "BLOCK"],
    ["ads.example.com", "ALLOW"],
    ["tracker.ads.example.com", "BLOCK"],
  ]));

  assert.equal(table.evaluate("example.com"), "BLOCK");
  assert.equal(table.evaluate("www.example.com"), "BLOCK");
  assert.equal(table.evaluate("ads.example.com"), "ALLOW");
  assert.equal(table.evaluate("img.ads.example.com"), "ALLOW");
  assert.equal(table.evaluate("tracker.ads.example.com"), "BLOCK");
  assert.equal(table.evaluate("tracker.ads.example.com."), "BLOCK");
  assert.equal(table.evaluate("unrelated.test"), "PASS");
});

test("hyphen ordering is byte-safe", () => {
  const table = new ZeroCopyRuleTable(buildRules([
    ["example.com", "BLOCK"],
    ["example-tracker.com", "ALLOW"],
    ["example.ads.com", "BLOCK"],
  ]));

  assert.equal(table.evaluate("example.com"), "BLOCK");
  assert.equal(table.evaluate("example-tracker.com"), "ALLOW");
  assert.equal(table.evaluate("example.ads.com"), "BLOCK");
});

test("case is normalized and unicode is fail-safe", () => {
  const table = new ZeroCopyRuleTable(buildRules([
    ["example.com", "BLOCK"],
  ]));

  assert.equal(table.evaluate("WWW.Example.COM"), "BLOCK");
  assert.equal(table.evaluate("example.com."), "BLOCK");
  assert.equal(table.evaluate("éxample.com"), "PASS");
});

test("ALLOW overrides BLOCK at the same domain", () => {
  const table = new ZeroCopyRuleTable(buildRules([
    ["example.com", "ALLOW"],
  ]));

  assert.equal(table.evaluate("example.com"), "ALLOW");
  assert.equal(table.evaluate("www.example.com"), "ALLOW");
});

test("cold load waiter does not await another request's promise", async () => {
  const manager = new RuleSnapshotManager();
  // Request A starts the cold load and it never settles (its client went away).
  manager.evaluate("example.com", { get: () => new Promise(() => {}) }, { waitUntil() {} });
  // Request B must not await A's promise (on Workers that throws "This promise
  // was created by a request that has since ended"). It waits on its own
  // timers instead and gives up with PASS.
  const decision = await Promise.race([
    manager.evaluate("example.com", { get: () => new Promise(() => {}) }, { waitUntil() {} }),
    new Promise((resolve) => setTimeout(() => resolve("TIMEOUT"), 5000)),
  ]);
  assert.equal(decision, "PASS");
});

test("stale cold load is replaced by a new one", async () => {
  const manager = new RuleSnapshotManager();
  manager.evaluate("example.com", { get: () => new Promise(() => {}) }, { waitUntil() {} });
  const realNow = Date.now;
  Date.now = () => realNow() + 60_000;
  try {
    let calls = 0;
    const missing = { get: async () => { calls++; return null; } };
    assert.equal(await manager.evaluate("example.com", missing, { waitUntil() {} }), "PASS");
    assert.equal(calls, 1);
  } finally {
    Date.now = realNow;
  }
});

for (const outcome of ["success", "failure"]) {
  test(`late ${outcome} from a superseded R2 load cannot change the active snapshot`, async t => {
    const manager = new RuleSnapshotManager();
    const old = await makeRulesBucket({ block: ["old.example"] });
    const current = await makeRulesBucket({ block: ["new.example"] });
    const started = Promise.withResolvers();
    const resume = Promise.withResolvers();
    const pending = manager.evaluate("old.example", {
      async get(key) {
        if (key !== "compiled/latest.json") {
          started.resolve();
          await resume.promise;
          if (outcome === "failure") throw new Error("late R2 error");
        }
        return old.get(key);
      }
    }, {});
    await started.promise;
    const now = Date.now();
    t.mock.method(Date, "now", () => now + 16000);
    assert.equal(await manager.evaluate("new.example", current, {}), "BLOCK");
    const health = manager.getHealth();
    resume.resolve();
    await pending;
    assert.deepEqual(manager.getHealth(), health);
    assert.equal(await manager.evaluate("new.example", current, {}), "BLOCK");
  });
}

for (const operation of ["match", "put", "slow put"]) {
  test(`verified R2 rules remain active despite cache failure (${operation})`, async t => {
    const previous = Object.getOwnPropertyDescriptor(globalThis, "caches");
    t.after(() => {
      if (previous) Object.defineProperty(globalThis, "caches", previous);
      else delete globalThis.caches;
    });
    const cache = { async match() {}, async put() {} };
    const slow = operation === "slow put";
    const pending = Promise.withResolvers();
    const failure = t.mock.method(cache, slow ? "put" : operation, async () => {
      if (slow) await pending.promise;
      throw new Error("offline");
    });
    Object.defineProperty(globalThis, "caches", { configurable: true, value: { default: cache } });
    const manager = new RuleSnapshotManager();
    const bucket = await makeRulesBucket({ block: ["ads.example"] });
    const tasks = [];
    const ctx = { waitUntil(task) { tasks.push(task); } };
    assert.equal(await manager.evaluate("ads.example", bucket, ctx), "BLOCK");
    if (slow) {
      assert.equal(manager.getHealth().status, "ready");
      assert.equal(tasks.length, 2);
      assert.equal(await manager.evaluate("ads.example", bucket, ctx), "BLOCK");
      pending.resolve();
    }
    await Promise.all(tasks);
    // Once for the manifest and once for the rules; only the rules are counted.
    assert.equal(failure.mock.callCount(), 2);
    assert.deepEqual(manager.getCacheStats(), operation === "match"
      ? { hits: 0, misses: 0, read_errors: 1, write_errors: 0 }
      : { hits: 0, misses: 1, read_errors: 0, write_errors: 1 });
    assert.equal(manager.getHealth().status, "ready");
  });
}

test("consuming the cache response preserves the active table and supports a second cold load", async t => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "caches");
  t.after(() => {
    if (previous) Object.defineProperty(globalThis, "caches", previous);
    else delete globalThis.caches;
  });
  const stored = new Map();
  const cache = {
    async match({ url }) { return stored.has(url) ? new Response(stored.get(url)) : undefined; },
    async put({ url }, response) { stored.set(url, await response.arrayBuffer()); }
  };
  Object.defineProperty(globalThis, "caches", { configurable: true, value: { default: cache } });
  const bucket = await makeRulesBucket({ block: ["ads.example"], allow: ["good.ads.example"] });
  const reads = t.mock.method(bucket, "get");
  const tasks = [];
  const ctx = { waitUntil(task) { tasks.push(task); } };
  for (const hit of [false, true]) {
    const manager = new RuleSnapshotManager();
    assert.equal(await manager.evaluate("ads.example", bucket, ctx), "BLOCK");
    await Promise.all(tasks.splice(0));
    assert.equal(await manager.evaluate("good.ads.example", bucket, ctx), "ALLOW");
    assert.equal(await manager.evaluate("sub.ads.example", bucket, ctx), "BLOCK");
    assert.deepEqual(manager.getCacheStats(), {
      hits: Number(hit), misses: Number(!hit), read_errors: 0, write_errors: 0
    });
  }
  assert.deepEqual(reads.mock.calls.map(c => c.arguments[0].replace(/-\w+/, "")), ["compiled/latest.json", "compiled/rules.bin"]);
});
