// Build and fully verify the sharded rule file described in
// src/rules-binary-format.ts.
import { createHash } from "node:crypto";
import {
  SHARD_COUNT,
  SHARD_INDEX_BYTES,
  SHARD_MAGIC,
  SHARD_VERSION,
  parseShardIndex,
  shardOf,
  validateEdnsV1Buffer,
} from "../src/rules-binary-format.ts";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest();

export function shardKey(sha) { return `compiled/shards-${sha}.bin`; }

// Only the active snapshot needs this hint. Keep history and the shard file unchanged.
export function encodeShardIndex(bytes) {
  return Buffer.from(bytes.subarray(0, SHARD_INDEX_BYTES)).toString("base64");
}

/** `buildBinary` is the EDNS-v1 builder: Map<domain, action> → { buffer }. */
export function buildShardFile(effective, buildBinary) {
  const parts = Array.from({ length: SHARD_COUNT }, () => new Map());
  for (const [domain, action] of effective) {
    if (domain.includes(".")) parts[shardOf(domain)].set(domain, action);
    else for (const part of parts) part.set(domain, action);
  }
  const tables = parts.map((part) => buildBinary(part).buffer);

  const index = Buffer.alloc(SHARD_INDEX_BYTES);
  index.writeUInt32LE(SHARD_MAGIC, 0);
  index.writeUInt16LE(SHARD_VERSION, 4);
  index.writeUInt16LE(SHARD_COUNT, 6);
  index.writeUInt32LE(effective.size, 8);
  let offset = SHARD_INDEX_BYTES;
  tables.forEach((table, i) => {
    const at = 16 + i * 40;
    index.writeUInt32LE(offset, at);
    index.writeUInt32LE(table.length, at + 4);
    sha256(table).copy(index, at + 8);
    offset += table.length;
  });
  return { bytes: Buffer.concat([index, ...tables]), indexSha256: sha256(index).toString("hex") };
}

/** Throws unless every byte of the file is covered by a matching digest. */
export function verifyShardFile(input, { indexSha256, rules }) {
  const bytes = Buffer.from(input.buffer ?? input, input.byteOffset ?? 0, input.byteLength);
  const indexBytes = bytes.subarray(0, SHARD_INDEX_BYTES);
  const actual = sha256(indexBytes).toString("hex");
  if (actual !== indexSha256) throw new Error(`Shard index SHA mismatch: expected ${indexSha256}, got ${actual}`);
  const index = parseShardIndex(indexBytes);
  if (index.rules !== rules) throw new Error(`Shard rule count mismatch: manifest=${rules}, shards=${index.rules}`);
  let end = SHARD_INDEX_BYTES;
  index.shards.forEach(({ offset, length, sha256: expected }, i) => {
    const table = bytes.subarray(offset, offset + length);
    if (sha256(table).toString("hex") !== expected) throw new Error(`Shard ${i} SHA mismatch`);
    validateEdnsV1Buffer(table);
    end = offset + length;
  });
  if (end !== bytes.length) throw new Error(`Shard file length mismatch: expected ${end}, got ${bytes.length}`);
}
