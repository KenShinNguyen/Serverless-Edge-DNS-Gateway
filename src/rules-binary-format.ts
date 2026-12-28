export const EDNS_MAGIC = 0x534e4445;
export const EDNS_FORMAT_VERSION = 1;
export const EDNS_HEADER_BYTES = 16;
export const OFFSET_MASK = 0x3fffffff;
export const ALLOW_FLAG = 0x40000000;

export interface NormalizedBinaryInput {
  readonly buffer: ArrayBuffer;
  readonly byteOffset: number;
  readonly byteLength: number;
  readonly bytes: Uint8Array;
}

export interface ValidatedBinaryView {
  readonly count: number;
  readonly poolBytes: number;
  readonly index: Uint32Array;
  readonly pool: Uint8Array;
  readonly bytes: Uint8Array;
}

export function normalizeBinaryInput(
  input: ArrayBuffer | ArrayBufferView
): NormalizedBinaryInput {
  if (input instanceof ArrayBuffer) {
    return {
      buffer: input,
      byteOffset: 0,
      byteLength: input.byteLength,
      bytes: new Uint8Array(input, 0, input.byteLength),
    };
  }

  if (!ArrayBuffer.isView(input)) {
    throw new Error("EDNS-v1 input must be an ArrayBuffer or ArrayBufferView");
  }

  const { buffer, byteOffset, byteLength } = input;

  if (
    buffer instanceof ArrayBuffer &&
    (byteOffset + EDNS_HEADER_BYTES) % 4 === 0
  ) {
    const bytes = new Uint8Array(buffer, byteOffset, byteLength);
    return { buffer, byteOffset, byteLength, bytes };
  }

  const sourceBytes = new Uint8Array(buffer, byteOffset, byteLength);
  const copy = new Uint8Array(byteLength);
  copy.set(sourceBytes);
  return {
    buffer: copy.buffer,
    byteOffset: 0,
    byteLength,
    bytes: copy,
  };
}

export function validateEdnsV1Buffer(
  input: ArrayBuffer | ArrayBufferView
): ValidatedBinaryView {
  const { buffer, byteOffset, byteLength, bytes } = normalizeBinaryInput(input);

  if (byteLength < EDNS_HEADER_BYTES + 4) {
    throw new Error("EDNS-v1 buffer too small for header and sentinel");
  }

  const header = new DataView(buffer, byteOffset, EDNS_HEADER_BYTES);
  if (header.getUint32(0, true) !== EDNS_MAGIC) {
    throw new Error("Invalid EDNS-v1 magic bytes");
  }

  const version = header.getUint16(4, true);
  if (version !== EDNS_FORMAT_VERSION) {
    throw new Error(`Unsupported EDNS-v1 version: ${version}`);
  }

  const count = header.getUint32(8, true);
  if (count > OFFSET_MASK) {
    throw new Error(`EDNS-v1 rule count exceeds 30-bit limit: ${count}`);
  }

  const poolBytes = header.getUint32(12, true);
  const indexByteLen = (count + 1) * 4;
  const expectedTotal = EDNS_HEADER_BYTES + indexByteLen + poolBytes;

  if (expectedTotal !== byteLength) {
    throw new Error(
      `EDNS-v1 byte length mismatch: expected ${expectedTotal}, got ${byteLength}`
    );
  }

  const index = new Uint32Array(
    buffer,
    byteOffset + EDNS_HEADER_BYTES,
    count + 1
  );
  const sentinelOffset = index[count] & OFFSET_MASK;
  if (sentinelOffset !== poolBytes) {
    throw new Error(
      `EDNS-v1 sentinel mismatch: expected ${poolBytes}, got ${sentinelOffset}`
    );
  }

  let prevOffset = 0;
  for (let i = 0; i <= count; i++) {
    const currOffset = index[i] & OFFSET_MASK;
    if (currOffset < prevOffset) {
      throw new Error(`EDNS-v1 non-monotonic offset at entry ${i}`);
    }
    prevOffset = currOffset;
  }

  const pool = new Uint8Array(
    buffer,
    byteOffset + EDNS_HEADER_BYTES + indexByteLen,
    poolBytes
  );

  return { count, poolBytes, index, pool, bytes };
}

// ---------------------------------------------------------------------------
// Sharded file (EDNS-S1). One R2 object holds an index and SHARD_COUNT EDNS-v1
// tables. A cold isolate reads the index and the one table its query needs
// instead of the whole ~10 MB snapshot.
//
//   0   u32 magic, u16 version, u16 shard count, u32 rule count, u32 zero
//   16  per shard: u32 offset, u32 length, 32-byte SHA-256 of that table
//
// Integrity: the manifest carries the SHA-256 of the index, and the index
// carries the SHA-256 of every table. Changing SHARD_COUNT or shardOf() makes
// published files unreadable, so either change needs a new version number.
export const SHARD_MAGIC = 0x58534445; // "EDSX"
export const SHARD_VERSION = 1;
export const SHARD_COUNT = 64;
const SHARD_ENTRY_BYTES = 40;
export const SHARD_INDEX_BYTES = 16 + SHARD_COUNT * SHARD_ENTRY_BYTES;

export interface ShardIndex {
  readonly rules: number;
  readonly shards: ReadonlyArray<{ offset: number; length: number; sha256: string }>;
}

// Every rule that can match a name is a suffix of it, and all suffixes of two
// or more labels share the last two labels. Hashing those puts them together.
// A single-label rule has no such key; the compiler copies it to every shard.
export function shardOf(domain: string): number {
  let end = domain.length;
  if (end > 0 && domain.charCodeAt(end - 1) === 0x2e) end--;
  const lastDot = end > 0 ? domain.lastIndexOf(".", end - 1) : -1;
  const start = lastDot > 0 ? domain.lastIndexOf(".", lastDot - 1) + 1 : 0;
  let hash = 0x811c9dc5; // FNV-1a
  for (let i = start; i < end; i++) {
    const code = domain.charCodeAt(i);
    hash = Math.imul(hash ^ (code >= 65 && code <= 90 ? code + 32 : code), 0x01000193);
  }
  return ((hash ^ (hash >>> 16)) >>> 0) % SHARD_COUNT;
}

// Index parsing converts 2,048 digest bytes on each cold start.
const HEX_BYTE = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export function parseShardIndex(input: ArrayBuffer | ArrayBufferView): ShardIndex {
  const { buffer, byteOffset, byteLength, bytes } = normalizeBinaryInput(input);
  if (byteLength !== SHARD_INDEX_BYTES) {
    throw new Error(`Shard index length mismatch: expected ${SHARD_INDEX_BYTES}, got ${byteLength}`);
  }
  const view = new DataView(buffer, byteOffset, byteLength);
  if (view.getUint32(0, true) !== SHARD_MAGIC) throw new Error("Invalid shard index magic bytes");
  if (view.getUint16(4, true) !== SHARD_VERSION || view.getUint16(6, true) !== SHARD_COUNT) {
    throw new Error("Unsupported shard index version");
  }
  const shards: Array<{ offset: number; length: number; sha256: string }> = [];
  let expectedOffset = SHARD_INDEX_BYTES;
  for (let i = 0; i < SHARD_COUNT; i++) {
    const at = 16 + i * SHARD_ENTRY_BYTES;
    const offset = view.getUint32(at, true);
    const length = view.getUint32(at + 4, true);
    if (offset !== expectedOffset) throw new Error(`Shard ${i} is not contiguous`);
    expectedOffset += length;
    let sha256 = "";
    for (let j = at + 8; j < at + SHARD_ENTRY_BYTES; j++) sha256 += HEX_BYTE[bytes[j]];
    shards.push({ offset, length, sha256 });
  }
  return { rules: view.getUint32(8, true), shards };
}
