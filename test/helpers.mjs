// Minimal DNS wire-format builders for the test suite. Kept independent of the
// worker's own encoders so a bug there cannot make a test agree with itself.

export function encodeName(name) {
  if (!name || name === '.') return [0];
  const out = [];
  for (const label of name.replace(/\.$/, '').split('.')) {
    out.push(label.length);
    for (const ch of label) out.push(ch.charCodeAt(0));
  }
  out.push(0);
  return out;
}

export function u16(n) { return [(n >> 8) & 0xff, n & 0xff]; }
export function u32(n) { return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]; }

/** Build a DNS query message. */
export function query({ id = 0x1234, flags = 0x0100, questions = [{ name: 'example.com', type: 1 }], additional = [] } = {}) {
  const bytes = [
    ...u16(id), ...u16(flags),
    ...u16(questions.length), ...u16(0), ...u16(0), ...u16(additional.length)
  ];
  for (const q of questions) bytes.push(...encodeName(q.name), ...u16(q.type), ...u16(q.cls ?? 1));
  for (const rr of additional) bytes.push(...wire(rr));
  return new Uint8Array(bytes).buffer;
}

/** Build a DNS response message. */
export function response({ id = 0x1234, flags = 0x8180, questions = [{ name: 'example.com', type: 1 }], answers = [], authority = [], additional = [] } = {}) {
  const bytes = [
    ...u16(id), ...u16(flags),
    ...u16(questions.length), ...u16(answers.length), ...u16(authority.length), ...u16(additional.length)
  ];
  for (const q of questions) bytes.push(...encodeName(q.name), ...u16(q.type), ...u16(q.cls ?? 1));
  for (const rr of [...answers, ...authority, ...additional]) bytes.push(...wire(rr));
  return new Uint8Array(bytes).buffer;
}

// Records may be given as a descriptor object or as pre-encoded bytes (what
// record()/opt() return), so a test can mix the two in one section.
function wire(rr) { return Array.isArray(rr) ? rr : record(rr); }

export function record({ name = 'example.com', type = 1, cls = 1, ttl = 300, rdata = [127, 0, 0, 1] }) {
  return [...encodeName(name), ...u16(type), ...u16(cls), ...u32(ttl), ...u16(rdata.length), ...rdata];
}

/** An OPT pseudo-record. Its "TTL" field carries flags, not a lifetime. */
export function opt({ udpSize = 4096, ttlField = 0x8000, rdata = [] } = {}) {
  return [0, ...u16(41), ...u16(udpSize), ...u32(ttlField), ...u16(rdata.length), ...rdata];
}

export const bytes = (buf) => Array.from(new Uint8Array(buf));
export const rcodeOf = (buf) => new Uint8Array(buf)[3] & 0x0f;
export const counts = (buf) => {
  const v = new Uint8Array(buf);
  return { qd: (v[4] << 8) | v[5], an: (v[6] << 8) | v[7], ns: (v[8] << 8) | v[9], ar: (v[10] << 8) | v[11] };
};

/** Build an EDNS-v1 rule binary from [domain, 'BLOCK'|'ALLOW'] pairs. */
export function buildRuleBinary(entries) {
  const sorted = [...entries].sort((a, b) => Buffer.from(a[0]).compare(Buffer.from(b[0])));
  const pool = Buffer.concat(sorted.map(([domain]) => Buffer.from(domain, 'ascii')));
  const count = sorted.length;
  const out = new Uint8Array(16 + (count + 1) * 4 + pool.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, 0x534e4445, true);
  view.setUint16(4, 1, true);
  view.setUint32(8, count, true);
  view.setUint32(12, pool.length, true);
  let offset = 0;
  for (let i = 0; i < count; i++) {
    const [domain, action] = sorted[i];
    view.setUint32(16 + i * 4, offset | (action === 'ALLOW' ? 0x40000000 : 0), true);
    out.set(Buffer.from(domain, 'ascii'), 16 + (count + 1) * 4 + offset);
    offset += domain.length;
  }
  view.setUint32(16 + count * 4, offset, true);
  return out.buffer;
}

/** In-memory stand-in for the RULES_BUCKET R2 binding serving one snapshot. */
export async function makeRulesBucket({ block = [], allow = [] } = {}) {
  const entries = [...block.map(d => [d, 'BLOCK']), ...allow.map(d => [d, 'ALLOW'])];
  const binary = buildRuleBinary(entries);
  const sha256 = Buffer.from(await crypto.subtle.digest('SHA-256', binary)).toString('hex');
  const key = `compiled/rules-${sha256}.bin`;
  const manifest = { version: sha256, sha256, key, rules: entries.length, generatedAt: '2026-12-08T00:00:00.000Z' };
  const objects = new Map([
    ['compiled/latest.json', { json: async () => manifest }],
    [key, { arrayBuffer: async () => binary }]
  ]);
  return { get: async (k) => objects.get(k) ?? null };
}

/**
 * Rewrite a canned upstream response so it answers `sentQuery`: copy the
 * transaction ID and swap in the query's question section. The Worker rejects
 * an upstream answer whose ID or question does not match what it sent.
 */
export function answerTo(responseBuf, sentQuery) {
  const r = new Uint8Array(responseBuf);
  const q = new Uint8Array(sentQuery);
  const qEnd = questionEnd(q);
  const rEnd = questionEnd(r);
  const out = new Uint8Array(qEnd + (r.length - rEnd));
  out.set(r.subarray(0, 12));
  out.set(q.subarray(12, qEnd), 12);
  out.set(r.subarray(rEnd), qEnd);
  out[0] = q[0]; out[1] = q[1];
  out[4] = 0; out[5] = 1;
  return out.buffer;
}

function questionEnd(v) {
  let off = 12;
  while (v[off] !== 0) {
    if ((v[off] & 0xc0) === 0xc0) { off += 1; break; }
    off += v[off] + 1;
  }
  return off + 1 + 4;
}

/** Wrap an upstream stub so every successful answer matches the query sent. */
export async function matchingAnswer(res, init) {
  if (!init?.body || !res.ok) return res;
  return new Response(answerTo(await res.arrayBuffer(), init.body), { status: res.status, headers: res.headers });
}
