// Reading and building DNS messages (RFC 1035 wire format). Pure functions: no
// configuration, no state, no network.

// Advance past a wire-format domain name (RFC 1035 §4.1.4).
// Returns the offset just past the name, or -1 if the name runs off the end
// of the buffer. Every section walk in this file goes through here so a
// truncated message fails loudly in one place instead of silently producing
// out-of-range offsets.
export function skipName(v: Uint8Array, off: number): number {
  while (off < v.length) {
    const len = v[off];
    if (len === 0) return off + 1;
    // A compression pointer is always the last two bytes of a name
    if ((len & 0xC0) === 0xC0) return off + 2 <= v.length ? off + 2 : -1;
    off += len + 1;
  }
  return -1;
}

// Offset just past the question section, or -1 if the message is truncated
export function skipQuestions(v: Uint8Array, qdcount: number): number {
  let off = 12;
  for (let i = 0; i < qdcount; i++) {
    off = skipName(v, off);
    if (off < 0 || off + 4 > v.length) return -1;
    off += 4; // QTYPE + QCLASS
  }
  return off;
}

// A question name starts right after the header, so a compression pointer has
// nothing valid to point at, and the 0x40/0x80 label types are not in use
// (RFC 1035 §4.1.4, RFC 6891 §5). skipName walks over both. Accepting them
// would forward a query whose domain the rule layer could not read.
export function hasPlainQuestionName(v: Uint8Array): boolean {
  let off = 12;
  while (off < v.length && off - 12 < 255) {
    const len = v[off];
    if (len === 0) return true;
    if (len > 63) return false;
    off += len + 1;
  }
  return false;
}

// Extract QTYPE from first question section
export function extractQtype(buf: ArrayBuffer): number | null {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return null;
    const qd = (v[4] << 8) | v[5];
    if (qd === 0) return null;
    const off = skipName(v, 12);
    if (off < 0 || off + 2 > v.length) return null;
    return (v[off] << 8) | v[off + 1];
  } catch { return null; }
}

// Parse all question domains
export function extractAllDomains(buf: ArrayBuffer): string[] {
  const domains: string[] = [];
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return domains;
    const qd = (v[4] << 8) | v[5];
    if (qd === 0) return domains;
    let off = 12;
    for (let q = 0; q < qd; q++) {
      const labels = [];
      while (off < v.length) {
        const len = v[off];
        if (len === 0) { off++; break; }
        if ((len & 0xC0) === 0xC0) { off += 2; break; }
        off++;
        if (off + len > v.length) return domains;
        let label = '';
        for (let i = 0; i < len; i++) label += String.fromCharCode(v[off + i]);
        labels.push(label);
        off += len;
      }
      if (off + 4 > v.length) break; // truncated question — drop the partial record
      off += 4; // QTYPE + QCLASS
      if (labels.length > 0) domains.push(labels.join('.').toLowerCase());
    }
  } catch { }
  return domains;
}

export function hasLoopbackInAnswer(buf: ArrayBuffer): boolean {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return false;
    const qd = (v[4] << 8) | v[5];
    const an = (v[6] << 8) | v[7];
    if (an === 0) return false;

    let off = skipQuestions(v, qd);
    if (off < 0) return false;

    // Parse Answer Section
    for (let i = 0; i < an; i++) {
      off = skipName(v, off);
      if (off < 0 || off + 10 > v.length) break;
      const type = (v[off] << 8) | v[off + 1];
      const cls = (v[off + 2] << 8) | v[off + 3];
      const rdlen = (v[off + 8] << 8) | v[off + 9];
      off += 10;
      if (off + rdlen > v.length) break; // truncated rdata — stop rather than read past the end
      if (type === 1 && cls === 1 && rdlen === 4) { // Type A, Class IN, Length 4
        if (v[off] === 127 && v[off + 1] === 0 && v[off + 2] === 0 && v[off + 3] === 1) return true;
      }
      off += rdlen;
    }
  } catch { }
  return false;
}

// Smallest TTL across every resource record in a response, or null when the
// response carries none. RFC 8484 §5.1 ties the HTTP freshness lifetime of a
// DoH response to this value: cache for longer and a client keeps serving a
// record the authoritative server has already expired. For a negative answer the
// SOA MINIMUM field is a second upper bound (RFC 2308 §5).
export function minResponseTtl(buf: ArrayBuffer): number | null {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return null;
    const qd = (v[4] << 8) | v[5];
    const an = (v[6] << 8) | v[7];
    const authorityEnd = an + ((v[8] << 8) | v[9]);
    const rrCount = authorityEnd + ((v[10] << 8) | v[11]);
    let off = skipQuestions(v, qd);
    if (off < 0) return null;
    let min: number | null = null;
    for (let i = 0; i < rrCount; i++) {
      off = skipName(v, off);
      if (off < 0 || off + 10 > v.length) break;
      const type = (v[off] << 8) | v[off + 1];
      let ttl = ((v[off + 4] << 24) | (v[off + 5] << 16) | (v[off + 6] << 8) | v[off + 7]) >>> 0;
      const rdlen = (v[off + 8] << 8) | v[off + 9];
      off += 10 + rdlen;
      if (off > v.length) break;
      // MINIMUM is the last 32-bit field of the SOA rdata, after two names of at
      // least one byte each and four other 32-bit fields.
      if (type === 6 && i >= an && i < authorityEnd && rdlen >= 22) {
        ttl = Math.min(ttl, ((v[off - 4] << 24) | (v[off - 3] << 16) | (v[off - 2] << 8) | v[off - 1]) >>> 0);
      }
      // OPT (RFC 6891) reuses the TTL field for flags and an extended RCODE —
      // reading it as a lifetime would pin max-age to whatever those bits spell
      if (type === 41) continue;
      if (min === null || ttl < min) min = ttl;
    }
    return min;
  } catch { return null; }
}

// Lý do câu trả lời không khớp truy vấn đã gửi, hoặc null nếu hợp lệ. So câu
// hỏi không phân biệt hoa thường (DNS 0x20).
export function invalidDnsResponse(query: ArrayBuffer, response: ArrayBuffer): string | null {
  const q = new Uint8Array(query);
  const r = new Uint8Array(response);
  if (r.length < 12) return 'too short';
  if (r[0] !== q[0] || r[1] !== q[1]) return 'transaction ID mismatch';
  if ((r[2] & 0x80) === 0) return 'not a response';
  const qEnd = skipQuestions(q, 1);
  if (((r[4] << 8) | r[5]) !== 1 || qEnd < 0 || r.length < qEnd) return 'question count mismatch';
  for (let i = 12; i < qEnd; i++) {
    const a = q[i] >= 65 && q[i] <= 90 ? q[i] + 32 : q[i];
    const b = r[i] >= 65 && r[i] <= 90 ? r[i] + 32 : r[i];
    if (a !== b) return 'question mismatch';
  }
  return null;
}

// RFC 8914: a SERVFAIL can itself carry a policy or DNSSEC decision. Retry
// only a plain failure or a single, unambiguous EDNS OPT. Other answers,
// including REFUSED and NXDOMAIN, remain authoritative for this request.
export function retryableServfail(data: ArrayBuffer): boolean {
  const v = new Uint8Array(data);
  if ((v[3] & 15) !== 2 || (v[2] & 2) !== 0 || v[6] || v[7] || v[8] || v[9]) return false;
  let off = skipQuestions(v, 1);
  if (off < 0) return false;
  if (v[10] === 0 && v[11] === 0) return off === v.length;
  if (v[10] !== 0 || v[11] !== 1 || off + 11 > v.length ||
      v[off] !== 0 || v[off + 1] !== 0 || v[off + 2] !== 41 ||
      v[off + 5] !== 0 || v[off + 6] !== 0) return false;
  const end = off + 11 + ((v[off + 9] << 8) | v[off + 10]);
  if (end !== v.length) return false;
  off += 11;
  while (off < end) {
    if (off + 4 > end) return false;
    const kind = (v[off] << 8) | v[off + 1];
    const size = (v[off + 2] << 8) | v[off + 3];
    off += 4;
    if (off + size > end) return false;
    // EDE 22 / 23: authority unreachable / network error. Keep all others.
    if (kind === 15) {
      if (size < 2 || v[off] !== 0 || ![22, 23].includes(v[off + 1])) return false;
    } else if (kind !== 12) return false; // EDNS padding only
    off += size;
  }
  return true;
}

// Answer-less reply that echoes the question back with the given RCODE.
// Mirrors the query's ID and Opcode/AA/TC/RD flags per RFC 1035 §4.1.1, so a
// resolver can match it to the outstanding query. A query too short or too
// truncated to carry a readable question gets a bare header SERVFAIL — the
// only honest answer when we could not parse what was asked.
export function buildEmptyResponse(query: ArrayBuffer, rcode: number): ArrayBuffer {
  const v = new Uint8Array(query);
  const qEnd = v.length >= 12 ? skipQuestions(v, 1) : -1;
  if (qEnd < 0) {
    const sf = new Uint8Array(12);
    sf.set(v.subarray(0, Math.min(v.length, 2))); // keep the query ID if we have one
    sf[2] = 0x84; sf[3] = 0x82; // QR=1, AA=1, RA=1, RCODE=2 (SERVFAIL)
    return sf.buffer;           // QDCOUNT=0 — no question we could echo back
  }
  const res = new Uint8Array(qEnd);
  res.set(v.subarray(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror Opcode/AA/TC/RD from query
  res[3] = 0x80 | (rcode & 0x0F); // RA=1
  res[4] = 0; res[5] = 1;   // QDCOUNT=1
  res[6] = 0; res[7] = 0;   // ANCOUNT=0
  res[8] = 0; res[9] = 0;   // NSCOUNT=0
  res[10] = 0; res[11] = 0; // ARCOUNT=0
  return res.buffer;
}

// NXDOMAIN: the domain does not exist. Used for blocked and private-TLD names.
export const buildNxdomain = (query: ArrayBuffer) => buildEmptyResponse(query, 3);
// NODATA: NOERROR with ANCOUNT=0 — the name exists, but not for this QTYPE.
export const buildNodata = (query: ArrayBuffer) => buildEmptyResponse(query, 0);
// NOTIMP: an Opcode other than QUERY (UPDATE, NOTIFY, ...).
export const buildNotimp = (query: ArrayBuffer) => buildEmptyResponse(query, 4);
// SERVFAIL: we could not get an answer from any upstream.
export const buildServfail = (query: ArrayBuffer) => buildEmptyResponse(query, 2);

export function encodeDomainName(domain: string): Uint8Array<ArrayBuffer> {
  if (!domain || domain === '.') return new Uint8Array([0]);
  const parts = domain.replace(/\.$/, '').split('.');
  let totalLen = 0;
  for (const p of parts) totalLen += p.length + 1;
  const buf = new Uint8Array(totalLen + 1);
  let off = 0;
  for (const p of parts) {
    buf[off++] = p.length;
    for (let i = 0; i < p.length; i++) buf[off++] = p.charCodeAt(i);
  }
  buf[off++] = 0;
  return buf;
}

export function decodeName(v: Uint8Array, startOff: number): { name: string; nextOff: number } {
  const labels: string[] = [];
  let curr = startOff;
  let jumped = false;
  let nextOff = -1;
  let depth = 0;
  while (depth < 20 && curr < v.length) {
    const b = v[curr];
    if (b === 0) {
      if (!jumped) nextOff = curr + 1;
      curr++;
      break;
    }
    if ((b & 0xC0) === 0xC0) {
      if (curr + 1 >= v.length) break;
      const ptr = ((b & 0x3F) << 8) | v[curr + 1];
      if (!jumped) nextOff = curr + 2;
      jumped = true;
      curr = ptr;
      depth++;
    } else {
      const l = v[curr++];
      if (curr + l > v.length) break;
      let label = "";
      for (let i = 0; i < l; i++) label += String.fromCharCode(v[curr++]);
      labels.push(label);
    }
  }
  return { name: labels.length === 0 ? "." : labels.join('.'), nextOff: jumped ? nextOff : curr };
}

/** True when `domain` or any parent of it is in `set`. */
export function matchesSuffix(set: ReadonlySet<string>, domain: string): boolean {
  if (!domain || set.size === 0) return false;
  let candidate = domain.toLowerCase();
  while (true) {
    if (set.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot === -1) return false;
    candidate = candidate.slice(dot + 1);
  }
}
