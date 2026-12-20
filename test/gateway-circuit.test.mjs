import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GatewayCircuit } from '../src/gateway-circuit.ts';

test('failures expire individually and reset on a response', t => {
  let now = 0;
  t.mock.method(Date, 'now', () => now);
  const circuit = new GatewayCircuit();
  const finish = failed => circuit.finish(circuit.acquire(3000), failed);
  finish(true);
  now += 5000;
  finish(true);
  now += 25000;
  finish(true);
  assert.equal(circuit.health().failures, 2);
  finish(false);
  assert.equal(circuit.health().failures, 0);
});

test('only one probe can run and late completions cannot undo a newer decision', t => {
  let now = 100;
  t.mock.method(Date, 'now', () => now);
  const circuit = new GatewayCircuit();
  const start = () => circuit.acquire(3000);
  const old = start();
  for (let i = 0; i < 3; i++) circuit.finish(start(), true);
  circuit.finish(old, false);
  assert.equal(start(), null);
  now += 10000;
  const abandoned = start();
  assert.notEqual(abandoned, null);
  assert.equal(start(), null);
  now += 3000;
  const replacement = start();
  assert.notEqual(replacement, null);
  circuit.finish(abandoned, false);
  assert.equal(start(), null);
  circuit.finish(replacement, false);
  assert.equal(circuit.health().state, 'closed');
});
