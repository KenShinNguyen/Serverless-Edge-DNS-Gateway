// How many Gateway lookups a DNS answer cache in this isolate would have saved.
// Nothing is served from here. It only counts, to decide whether such a cache is
// worth building. Questions are kept as 32-bit hashes, never as names.
import { minResponseTtl, skipQuestions } from './dns-wire.ts';
import { MAX_RESPONSE_TTL } from './config.ts';

const CAPACITY = 1000;
const SHORT_TTL = 60;

interface Entry {
  storedAt: number;
  expiresAt: number;
}

// What a cached answer depends on: the question in any letter case, and the RD,
// CD and DO bits. The transaction ID and other EDNS options are ignored.
export function questionHash(query: ArrayBuffer): number {
  const v = new Uint8Array(query);
  const end = skipQuestions(v, 1);
  const nameEnd = end - 4;
  let hash = 0x811c9dc5; // FNV-1a
  const add = (byte: number) => { hash = Math.imul(hash ^ byte, 0x01000193); };
  for (let i = 12; i < end; i++) {
    add(i < nameEnd && v[i] >= 65 && v[i] <= 90 ? v[i] + 32 : v[i]);
  }
  add((v[2] & 0x01) | (v[3] & 0x10));
  // OPT directly after the question: root name, TYPE 41, DO is the top flag bit.
  add(v[end] === 0 && v[end + 1] === 0 && v[end + 2] === 41 ? v[end + 7] & 0x80 : 0);
  return hash >>> 0;
}

// A simulated cache that keeps an answer for its TTL, up to `maxTtl` seconds.
class SimulatedCache {
  hits = 0;
  private readonly maxTtl: number;
  private readonly entries = new Map<number, Entry>();

  constructor(maxTtl: number) {
    this.maxTtl = maxTtl;
  }

  observe(key: number, ttl: number | null, arrivedAt: number, now: number): void {
    const entry = this.entries.get(key);
    // An answer that came back after this query arrived could not have served it.
    if (entry && entry.storedAt <= arrivedAt && arrivedAt < entry.expiresAt) {
      this.hits++;
      return;
    }
    if (!ttl || (entry && now < entry.expiresAt)) return;
    this.entries.delete(key); // Re-insert, so the oldest answer stays first.
    if (this.entries.size >= CAPACITY) this.entries.delete(this.entries.keys().next().value!);
    this.entries.set(key, { storedAt: now, expiresAt: now + Math.min(ttl, this.maxTtl) * 1000 });
  }
}

export class RepeatCounter {
  private queries = 0;
  private readonly short = new SimulatedCache(SHORT_TTL);
  private readonly long = new SimulatedCache(MAX_RESPONSE_TTL);

  record(query: ArrayBuffer, answer: ArrayBuffer, arrivedAt: number, now: number): void {
    const key = questionHash(query);
    const ttl = minResponseTtl(answer);
    this.queries++;
    this.short.observe(key, ttl, arrivedAt, now);
    this.long.observe(key, ttl, arrivedAt, now);
  }

  snapshot() {
    return { queries: this.queries, hits_60s: this.short.hits, hits_3600s: this.long.hits };
  }
}
