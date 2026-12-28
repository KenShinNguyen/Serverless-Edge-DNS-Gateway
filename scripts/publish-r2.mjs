import {
  S3Client,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  ListObjectsV2Command,
  DeleteObjectsCommand,
} from "@aws-sdk/client-s3";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { validateEdnsV1Buffer } from "../src/rules-binary-format.ts";
import { assertManifestInvariants, projectManifestFromHistory, rollbackSnapshot, unrevokeSha } from "./r2-state.mjs";
import { encodeShardIndex, shardKey, verifyShardFile } from "./shard-file.mjs";

const DEFAULT_BUCKET = "dns-compiled-rules";
const LATEST_KEY = "compiled/latest.json";
const DEFAULT_RETENTION_LIMIT = 5;
const SHA_RE = /^[0-9a-f]{64}$/;

export function resolveRetentionLimit(envVal = process.env.RETENTION_LIMIT) {
  if (envVal === undefined || envVal === "") return DEFAULT_RETENTION_LIMIT;

  const trimmed = String(envVal).trim();
  if (!/^[1-9]\d*$/.test(trimmed)) {
    throw new Error(`Invalid RETENTION_LIMIT: "${envVal}" (must be a positive integer)`);
  }

  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 50) {
    throw new Error(`RETENTION_LIMIT out of range [1..50]: ${parsed}`);
  }
  return parsed;
}

export function isMissingObjectError(error) {
  const status = error?.$metadata?.httpStatusCode;
  if (status === 404) return true;
  if (typeof status === "number" && status !== 404) return false;
  const name = error?.name ?? error?.Code;
  return name === "NotFound" || name === "NoSuchKey";
}

function assertRulesCount(rules, label) {
  if (!Number.isInteger(rules) || rules < 0) {
    throw new Error(`Invalid rule count in ${label}: ${rules}`);
  }
}

function normalizeHistoryEntry(entry, label = "history entry") {
  if (!entry || !SHA_RE.test(entry.sha256)) {
    throw new Error(`Invalid SHA-256 in ${label}`);
  }
  assertRulesCount(entry.rules, label);
  return {
    sha256: entry.sha256,
    // Giữ lại khi hợp lệ, null khi không: các bản ghi history công bố trước
    // khi trường này tồn tại vẫn phải đi qua rollback được.
    sourceSha256: SHA_RE.test(entry.sourceSha256 ?? "") ? entry.sourceSha256 : null,
    // null: snapshot công bố trước khi có file chia mảnh, Worker nạp cả binary.
    shardIndexSha256: SHA_RE.test(entry.shardIndexSha256 ?? "") ? entry.shardIndexSha256 : null,
    version: String(entry.version ?? "unknown"),
    generatedAt: entry.generatedAt ?? null,
    key: `compiled/rules-${entry.sha256}.bin`,
    stats: `compiled/stats-${entry.sha256}.json`,
    rules: entry.rules,
  };
}

export function buildRetainedVersions(currentManifest, newEntry, retentionLimit = DEFAULT_RETENTION_LIMIT) {
  if (!Number.isSafeInteger(retentionLimit) || retentionLimit < 1) {
    throw new Error(`Invalid retentionLimit: ${retentionLimit}`);
  }

  const candidates = [
    normalizeHistoryEntry(newEntry, "new entry"),
    ...(Array.isArray(currentManifest?.history)
      ? currentManifest.history.map((entry, i) => normalizeHistoryEntry(entry, `history[${i}]`))
      : []),
  ];

  if (currentManifest?.sha256) {
    validateSha(currentManifest.sha256);
    assertRulesCount(currentManifest.rules, "current manifest");
    candidates.push({
      sha256: currentManifest.sha256,
      version: String(currentManifest.version ?? "legacy"),
      generatedAt: currentManifest.generatedAt ?? null,
      key: `compiled/rules-${currentManifest.sha256}.bin`,
      stats: `compiled/stats-${currentManifest.sha256}.json`,
      rules: currentManifest.rules,
    });
  }

  const seen = new Set();
  const retained = [];

  for (const entry of candidates) {
    if (seen.has(entry.sha256)) continue;
    seen.add(entry.sha256);
    retained.push(entry);
    if (retained.length === retentionLimit) break;
  }

  return retained;
}

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

// Mọi client R2 phải đi qua đây.
//
// putObject() gửi ContentMD5 làm chốt toàn vẹn end-to-end. AWS SDK v3 bản mới
// mặc định requestChecksumCalculation: "WHEN_SUPPORTED", tức là nó tự thêm một
// checksum CRC32 vào mỗi PutObject. R2 từ chối hai checksum trong cùng một
// request: "InvalidRequest: You can only specify one non-default checksum at a
// time" — upload chết ngay object đầu tiên. Đặt WHEN_REQUIRED để SDK không tự
// thêm gì, giữ lại ContentMD5 do chính script tính.
function createR2Client() {
  return new S3Client({
    region: "auto",
    endpoint: requiredEnv("R2_ENDPOINT"),
    credentials: {
      accessKeyId: requiredEnv("R2_ACCESS_KEY_ID"),
      secretAccessKey: requiredEnv("R2_SECRET_ACCESS_KEY"),
    },
    requestChecksumCalculation: "WHEN_REQUIRED",
  });
}

function validateSha(sha) {
  if (!SHA_RE.test(sha)) throw new Error(`Invalid SHA-256: ${sha}`);
}

function validateKey(key, sha) {
  const expected = `compiled/rules-${sha}.bin`;
  if (key !== expected) {
    throw new Error(`Manifest key mismatch: expected ${expected}, got ${key}`);
  }
}

async function bodyToString(body) {
  if (!body) return "";
  return body.transformToString();
}

async function readCurrentManifest(s3, bucket) {
  try {
    const response = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: LATEST_KEY }));
    return JSON.parse(await bodyToString(response.Body));
  } catch (error) {
    if (isMissingObjectError(error)) return null;
    throw error;
  }
}

async function headObject(s3, bucket, key) {
  return s3.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
}

export async function verifyAndHealHistory(s3, bucket, entries) {
  const healed = [];

  for (const entry of entries) {
    const results = await Promise.allSettled([
      headObject(s3, bucket, entry.key),
      headObject(s3, bucket, entry.stats),
      ...(entry.shardIndexSha256 ? [headObject(s3, bucket, shardKey(entry.sha256))] : []),
    ]);

    const fatalErrors = [];
    let drop = false;

    for (const result of results) {
      if (result.status === "rejected") {
        if (isMissingObjectError(result.reason)) {
          drop = true;
        } else {
          fatalErrors.push(result.reason);
        }
        continue;
      }

      if (!Number.isInteger(result.value.ContentLength) || result.value.ContentLength <= 0) {
        drop = true;
      }
    }

    if (fatalErrors.length) throw fatalErrors[0];
    if (drop) {
      console.warn(`Dropping stale history entry with missing/empty object pair: ${entry.sha256}`);
      continue;
    }

    healed.push(entry);
  }

  return healed;
}

export async function verifyNewlyPublishedPair(
  s3,
  bucket,
  binaryKey,
  statsKey,
  expectedBinaryBytes,
  expectedStatsBytes,
) {
  const results = await Promise.allSettled([
    headObject(s3, bucket, binaryKey),
    headObject(s3, bucket, statsKey),
  ]);

  for (const result of results) {
    if (result.status === "rejected") {
      throw result.reason;
    }
  }

  const binaryHead = results[0].value;
  const statsHead = results[1].value;

  if (binaryHead.ContentLength !== expectedBinaryBytes || binaryHead.ContentLength <= 0) {
    throw new Error(
      `Binary ContentLength mismatch: expected ${expectedBinaryBytes}, got ${binaryHead.ContentLength}`
    );
  }
  if (statsHead.ContentLength !== expectedStatsBytes || statsHead.ContentLength <= 0) {
    throw new Error(
      `Stats ContentLength mismatch: expected ${expectedStatsBytes}, got ${statsHead.ContentLength}`
    );
  }
}

// The manifest must not point at a shard file that is missing or cut short.
export async function putShardFile(s3, bucket, sha, bytes) {
  const key = shardKey(sha);
  await putObject(s3, bucket, key, bytes, "application/octet-stream");
  const { ContentLength } = await headObject(s3, bucket, key);
  if (ContentLength !== bytes.byteLength) {
    throw new Error(`Shard ContentLength mismatch: expected ${bytes.byteLength}, got ${ContentLength}`);
  }
}

async function putObject(s3, bucket, key, body, contentType) {
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body);
  const md5 = createHash("md5").update(buffer).digest("base64");

  await s3.send(new PutObjectCommand({
    Bucket: bucket,
    Key: key,
    Body: buffer,
    ContentType: contentType,
    ContentMD5: md5,
    CacheControl: key === LATEST_KEY
      ? "no-cache, no-store, must-revalidate"
      : "public, max-age=31536000, immutable",
  }));
}

async function listCompiledObjects(s3, bucket) {
  const keys = [];
  let ContinuationToken;

  do {
    const response = await s3.send(new ListObjectsV2Command({
      Bucket: bucket,
      Prefix: "compiled/",
      ContinuationToken,
      MaxKeys: 1000,
    }));

    for (const item of response.Contents ?? []) {
      if (item.Key) keys.push(item.Key);
    }
    ContinuationToken = response.IsTruncated ? response.NextContinuationToken : undefined;
  } while (ContinuationToken);

  return keys;
}

function shaFromRuleKey(key) {
  const match = /^compiled\/rules-([0-9a-f]{64})\.bin$/.exec(key);
  return match?.[1] ?? null;
}

function shaFromStatsKey(key) {
  const match = /^compiled\/stats-([0-9a-f]{64})\.json$/.exec(key);
  return match?.[1] ?? null;
}

function shaFromShardKey(key) {
  const match = /^compiled\/shards-([0-9a-f]{64})\.bin$/.exec(key);
  return match?.[1] ?? null;
}

async function pruneUnpinned(s3, bucket, pinnedSet) {
  const keys = await listCompiledObjects(s3, bucket);
  const deletions = [];

  for (const key of keys) {
    const sha = shaFromRuleKey(key) ?? shaFromStatsKey(key) ?? shaFromShardKey(key);
    if (sha && !pinnedSet.has(sha)) deletions.push({ Key: key });
  }

  if (!deletions.length) return 0;

  let deleted = 0;
  for (let i = 0; i < deletions.length; i += 1000) {
    const batch = deletions.slice(i, i + 1000);
    await s3.send(new DeleteObjectsCommand({
      Bucket: bucket,
      Delete: { Objects: batch, Quiet: true },
    }));
    deleted += batch.length;
  }

  return deleted;
}

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const bucket = process.env.R2_BUCKET_NAME || DEFAULT_BUCKET;
  const retentionLimit = resolveRetentionLimit();

  // FIX 2: source-independent dispatch. Rollback/unrevoke branch before any local artifact read.
  if (process.argv[2] === "--rollback") {
    const targetSha = process.argv[3] && !process.argv[3].startsWith("--") ? process.argv[3] : "previous";
    const reasonIndex = process.argv.indexOf("--reason");
    const reason = reasonIndex >= 0 ? process.argv[reasonIndex + 1] : undefined;
    if (reason === undefined || !String(reason).trim()) throw new Error("--reason must be a non-empty string");
    const s3 = createR2Client();
    await rollbackSnapshot(s3, bucket, { targetSha, reason, retentionLimit });
    return;
  }

  if (process.argv[2] === "--unrevoke") {
    const sha = process.argv[3];
    if (!sha) throw new Error("--unrevoke requires a SHA-256");
    const s3 = createR2Client();
    await unrevokeSha(s3, bucket, sha, retentionLimit);
    return;
  }

  const outDir = resolve(process.env.RULES_OUT_DIR || "dist/rules");

  const localLatest = JSON.parse(await readFile(resolve(outDir, "latest.json"), "utf8"));
  const localStats = JSON.parse(await readFile(resolve(outDir, localLatest.stats), "utf8"));
  const binaryKey = `compiled/rules-${localLatest.sha256}.bin`;
  const statsKey = `compiled/stats-${localLatest.sha256}.json`;

  validateSha(localLatest.sha256);
  validateKey(localLatest.key, localLatest.sha256);
  assertRulesCount(localLatest.rules, "local latest.json");

  const binary = await readFile(resolve(outDir, localLatest.object ?? `rules-${localLatest.sha256}.bin`));
  const validated = validateEdnsV1Buffer(binary);
  if (validated.count !== localLatest.rules) {
    throw new Error(
      `Rule count mismatch: manifest=${localLatest.rules}, binary=${validated.count}`
    );
  }

  const actualSha = createHash("sha256").update(validated.bytes).digest("hex");
  if (actualSha !== localLatest.sha256) {
    throw new Error(`Local binary SHA mismatch: manifest=${localLatest.sha256}, actual=${actualSha}`);
  }

  const version = process.env.RULE_VERSION || process.env.GITHUB_SHA || actualSha;
  const generatedAt = localStats.generatedAt || new Date().toISOString();
  // sourceSha256 phải được mang sang manifest công bố, không chỉ nằm ở
  // latest.json cục bộ: Worker đọc manifest trên R2, và healthcheck.py edge so
  // trường này với header của rules/blocklists.txt để biết production có đang
  // phục vụ đúng danh sách vừa build hay không. Thiếu nó thì dừng ngay ở đây
  // thay vì công bố một snapshot không kiểm chứng được.
  const sourceSha256 = localLatest.sourceSha256;
  if (!SHA_RE.test(sourceSha256 ?? "")) {
    throw new Error(`Invalid or missing sourceSha256 in local latest.json: ${sourceSha256}`);
  }

  const shardIndexSha256 = localLatest.shardIndexSha256;
  const shardBytes = await readFile(resolve(outDir, `shards-${actualSha}.bin`));
  verifyShardFile(shardBytes, { indexSha256: shardIndexSha256, rules: validated.count });

  const shardIndexBase64 = encodeShardIndex(shardBytes);
  const newEntry = {
    sha256: actualSha,
    sourceSha256,
    shardIndexSha256,
    version,
    generatedAt,
    key: binaryKey,
    stats: statsKey,
    rules: validated.count,
  };

  if (dryRun) {
    console.log(JSON.stringify({
      dryRun: true,
      bucket,
      endpoint: process.env.R2_ENDPOINT || null,
      binaryKey,
      statsKey,
      binaryBytes: validated.bytes.byteLength,
      shardBytes: shardBytes.byteLength,
      sha256: actualSha,
      retentionLimit,
      plannedRetention: buildRetainedVersions(null, newEntry, retentionLimit),
    }, null, 2));
    return;
  }

  const s3 = createR2Client();

  const current = await readCurrentManifest(s3, bucket);
  if (current) assertManifestInvariants(current, retentionLimit);

  // FIX 2: a regenerated revoked SHA is rejected before any artifact PUT.
  if (current?.revoked?.some((entry) => entry.sha256 === actualSha)) {
    console.log(JSON.stringify({
      event: "skipped_revoked",
      sha256: actualSha,
      actor: process.env.GITHUB_ACTOR || process.env.USER || "unknown",
      runId: process.env.GITHUB_RUN_ID || "local",
      runAttempt: process.env.GITHUB_RUN_ATTEMPT || "1",
      eventName: process.env.GITHUB_EVENT_NAME || "manual",
    }, null, 2));
    return;
  }

  if (current?.sha256 === actualSha) {
    validateKey(current.key ?? binaryKey, actualSha);
    await headObject(s3, bucket, binaryKey);

    // Binary không đổi nhưng manifest có thể thiếu metadata mới. Nếu bỏ qua ở
    // đây thì một trường vừa thêm vào schema chỉ xuất hiện khi nào blocklist
    // tình cờ đổi nội dung — tức là healthcheck đỏ trong khoảng thời gian
    // không xác định, vì một lý do không liên quan gì tới sức khoẻ hệ thống.
    // Binary đã được headObject xác nhận tồn tại, nên chỉ ghi lại latest.json.
    const newShards = (current.shardIndexSha256 ?? null) !== shardIndexSha256;
    if (newShards || current.shardIndexBase64 !== shardIndexBase64 || current.sourceSha256 !== sourceSha256) {
      if (newShards) await putShardFile(s3, bucket, actualSha, shardBytes);
      const history = current.history.map((entry, index) =>
        index === 0 ? { ...entry, sourceSha256, shardIndexSha256 } : entry);
      const patched = projectManifestFromHistory(history, current.revoked ?? [], new Date().toISOString());
      patched.shardIndexBase64 = shardIndexBase64;
      assertManifestInvariants(patched, retentionLimit);
      await putObject(s3, bucket, LATEST_KEY, Buffer.from(JSON.stringify(patched, null, 2) + "\n"), "application/json");
      console.log(JSON.stringify({
        status: "metadata-updated", sha256: actualSha, sourceSha256, shardIndexSha256, key: binaryKey
      }, null, 2));
      return;
    }

    console.log(JSON.stringify({ status: "unchanged", sha256: actualSha, key: binaryKey }, null, 2));
    return;
  }

  let healedHistory = [];
  if (current?.history) {
    healedHistory = await verifyAndHealHistory(s3, bucket, current.history);
    if (!healedHistory.some((entry) => entry.sha256 === current.sha256)) {
      throw new Error(`Active current history entry is missing or empty: ${current.sha256}`);
    }
  }
  const healedCurrent = current ? { ...current, history: healedHistory } : null;
  const retained = buildRetainedVersions(healedCurrent, newEntry, retentionLimit);

  if (healedCurrent) {
    await verifyAndHealHistory(s3, bucket, retained.slice(1));
  }

  await putObject(s3, bucket, binaryKey, validated.bytes, "application/octet-stream");
  await putShardFile(s3, bucket, actualSha, shardBytes);
  const statsBody = Buffer.from(JSON.stringify({
    ...localStats,
    sha256: actualSha,
    rules: validated.count,
    publishedVersion: version,
    publishedAt: new Date().toISOString(),
  }, null, 2) + "\n");
  await putObject(s3, bucket, statsKey, statsBody, "application/json");

  await verifyNewlyPublishedPair(
    s3,
    bucket,
    binaryKey,
    statsKey,
    validated.bytes.byteLength,
    statsBody.byteLength,
  );

  // FIX 2: canonical projection preserves the existing revoked ledger.
  const manifest = projectManifestFromHistory(
    retained,
    current?.revoked ?? [],
    new Date().toISOString(),
  );
  manifest.shardIndexBase64 = shardIndexBase64;
  assertManifestInvariants(manifest, retentionLimit);
  await putObject(s3, bucket, LATEST_KEY, Buffer.from(JSON.stringify(manifest, null, 2) + "\n"), "application/json");

  const published = JSON.parse(await bodyToString(
    (await s3.send(new GetObjectCommand({ Bucket: bucket, Key: LATEST_KEY }))).Body
  ));
  assertManifestInvariants(published, retentionLimit);
  if (published.shardIndexBase64 !== shardIndexBase64 ||
      published.sha256 !== newEntry.sha256 || published.history?.[0]?.sha256 !== newEntry.sha256) {
    throw new Error("latest.json verification failed after publish");
  }

  const pinnedSet = new Set(retained.map((entry) => entry.sha256));
  const deleted = await pruneUnpinned(s3, bucket, pinnedSet);

  console.log(JSON.stringify({
    status: "published",
    sha256: actualSha,
    version,
    rules: validated.count,
    retentionLimit,
    retainedVersions: retained.map((entry) => entry.sha256),
    deletedObjects: deleted,
  }, null, 2));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.stack : error);
    process.exit(1);
  });
}
