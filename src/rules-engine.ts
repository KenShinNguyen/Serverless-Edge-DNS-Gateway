import {
  ALLOW_FLAG,
  OFFSET_MASK,
  SHARD_INDEX_BYTES,
  parseShardIndex,
  shardOf,
  validateEdnsV1Buffer,
  type ShardIndex,
} from "./rules-binary-format.ts";

const DOT_BYTE = 0x2e;

// UNAVAILABLE: a snapshot is active, but the part of it that covers this name
// could not be read in time.
export type RuleDecision = "ALLOW" | "BLOCK" | "PASS" | "UNAVAILABLE";

export class ZeroCopyRuleTable {
  private readonly count: number;
  private readonly index: Uint32Array;
  private readonly pool: Uint8Array;
  private readonly scratch = new Uint8Array(255);

  constructor(input: ArrayBuffer | ArrayBufferView) {
    const validated = validateEdnsV1Buffer(input);
    this.count = validated.count;
    this.index = validated.index;
    this.pool = validated.pool;
  }

  public get ruleCount(): number {
    return this.count;
  }

  public evaluate(qname: string): RuleDecision {
    if (this.count === 0) return "PASS";

    let len = qname.length;
    if (len > 0 && qname.charCodeAt(len - 1) === DOT_BYTE) len--;
    if (len === 0 || len > 253) return "PASS";

    for (let i = 0; i < len; i++) {
      const code = qname.charCodeAt(i);
      if (code > 127) return "PASS";
      this.scratch[i] = code >= 65 && code <= 90 ? code + 32 : code;
    }

    let cursor = 0;
    while (cursor < len) {
      const hit = this.binarySearchSlice(cursor, len);
      if (hit !== -1) {
        return (this.index[hit] & ALLOW_FLAG) !== 0 ? "ALLOW" : "BLOCK";
      }

      while (cursor < len && this.scratch[cursor] !== DOT_BYTE) cursor++;
      if (cursor >= len) break;
      cursor++;
    }

    return "PASS";
  }

  private binarySearchSlice(start: number, end: number): number {
    const targetLen = end - start;
    let low = 0;
    let high = this.count - 1;

    while (low <= high) {
      const mid = (low + high) >>> 1;
      const entryStart = this.index[mid] & OFFSET_MASK;
      const entryEnd = this.index[mid + 1] & OFFSET_MASK;
      const entryLen = entryEnd - entryStart;

      const minLen = targetLen < entryLen ? targetLen : entryLen;
      let cmp = 0;

      for (let i = 0; i < minLen; i++) {
        const diff = this.scratch[start + i] - this.pool[entryStart + i];
        if (diff !== 0) {
          cmp = diff;
          break;
        }
      }

      if (cmp === 0) cmp = targetLen - entryLen;
      if (cmp === 0) return mid;
      if (cmp < 0) high = mid - 1;
      else low = mid + 1;
    }

    return -1;
  }
}

export interface RuleManifest {
  version: string;
  sha256: string;
  // Hash của file nguồn rules/blocklists.txt, không phải của binary. Optional
  // vì các snapshot công bố trước khi trường này tồn tại vẫn phải nạp được:
  // một manifest cũ chỉ khiến healthcheck không so được, không được phép làm
  // Worker ngừng phục vụ DNS.
  sourceSha256?: string;
  // SHA-256 of the index of compiled/shards-<sha256>.bin. Absent on snapshots
  // published before sharding; those load the whole binary at `key`.
  shardIndexSha256?: string | null;
  // Optional copy of the first SHARD_INDEX_BYTES of the active shard file.
  shardIndexBase64?: string;
  key: string;
  rules: number;
  generatedAt: string;
}

interface SnapshotState {
  generatedAtMs: number | null;
  checkedAtMs: number;
  version: string;
  sha256: string;
  sourceSha256: string | null;
  ruleCount: number;
  rules: ZeroCopyRuleTable | ShardedRules;
  // Snapshot this one replaced. It answers for a shard that has not been read
  // from the new snapshot yet, so a rule update costs no query any latency.
  previous: SnapshotState | null;
}

// The part of ExecutionContext this module needs. Each request passes its own
// object: the manager tells load owners apart by identity.
export type WaitUntil = Pick<ExecutionContext, "waitUntil">;

interface ShardedRules {
  key: string;
  indexSha256: string;
  index: ShardIndex;
  tables: Map<number, ZeroCopyRuleTable>;
  // A timestamp is safe to share across Workers requests, unlike an I/O promise.
  loading: Map<number, number>;
  failures: Map<number, { retryAt: number; error: string }>;
}

const REVALIDATE_MS = 5 * 60 * 1000;
const ERROR_COOLDOWN_MS = 60 * 1000;
// How long the edge cache keeps latest.json for new isolates. An isolate that
// starts from the cached copy checks R2 again after the same time, so a new
// snapshot or a rollback still arrives within REVALIDATE_MS.
const MANIFEST_CACHE_MS = 60 * 1000;
const MANIFEST_CACHE_URL = "https://r2-rules.internal/compiled/latest.json";
// Request chờ lần nạp lạnh của request khác: kiểm tra mỗi COLD_POLL_MS, tối đa
// COLD_WAIT_MS rồi trả PASS (blocklist dự phòng nhúng sẵn và Gateway vẫn lọc).
const COLD_POLL_MS = 10;
// Recover within the foreground budget even if the initiating client disconnects.
const SHARD_LEASE_MS = 250;
// Chừa 3,5 giây trong ngân sách DNS cho Gateway và fail-open.
const COLD_WAIT_MS = 1000;
const IN_FLIGHT_STALE_MS = 15 * 1000;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export interface RuleSnapshotHealth {
  generatedAtMs: number | null;
  checkedAtMs: number | null;
  status: "uninitialized" | "ready" | "stale" | "degraded";
  sha256: string | null;
  sourceSha256: string | null;
  ruleCount: number;
  source: "r2" | "embedded-fallback";
  active: boolean;
  shardsLoaded: number | null;
  error: string | null;
}

export class RuleSnapshotManager {
  private active: SnapshotState | null = null;
  // Count rule cache lookups only. A manifest refresh may need no lookup.
  private readonly cacheStats = { hits: 0, misses: 0, read_errors: 0, write_errors: 0 };

  private readonly io = { r2_reads: 0, shard_followers: 0, manifest_cache_hits: 0 };

  public getIoStats() {
    return { ...this.io };
  }

  public getCacheStats() {
    return { ...this.cacheStats };
  }

  private nextCheckAt = 0;
  private inFlight: Promise<void> | null = null;
  // Workers không cho một request await promise do request khác tạo: nếu
  // request tạo ra nó kết thúc (client huỷ), mọi request đang chờ sẽ ném
  // "This promise was created by a request that has since ended". Chỉ request
  // sở hữu lần nạp mới await nó; request khác chờ bằng timer của chính mình.
  // Nếu request sở hữu bị huỷ giữa chừng, promise có thể không bao giờ settle,
  // nên quá IN_FLIGHT_STALE_MS thì coi như đã chết và nạp lại.
  private inFlightOwner: WaitUntil | null = null;
  private inFlightStartedAt = 0;
  private loadGeneration = 0;
  private lastError: string | null = null;

  public async evaluate(
    qname: string,
    bucket: R2Bucket | undefined,
    ctx: WaitUntil
  ): Promise<RuleDecision> {
    if (!bucket) {
      if (!this.active) this.lastError = "R2 bucket binding unavailable";
      return this.lookup(qname, bucket, ctx, 0);
    }

    const now = Date.now();
    const deadline = now + COLD_WAIT_MS;
    if (!this.active) {
      if (now >= this.nextCheckAt) {
        if (!this.hasLiveInFlight(now)) this.triggerReload(bucket, ctx);
        if (this.inFlightOwner === ctx && this.inFlight) {
          await this.waitForOwnLoad(this.inFlight, ctx, deadline);
        } else {
          await this.waitForOtherLoad(deadline);
        }
      }
    } else if (now >= this.nextCheckAt && !this.hasLiveInFlight(now)) {
      ctx.waitUntil(this.triggerReload(bucket, ctx));
    }

    return this.lookup(qname, bucket, ctx, deadline);
  }

  /** Whether evaluate() has to wait for R2 or the edge cache before it can answer. */
  public mustLoad(qname: string, bucket: R2Bucket | undefined): boolean {
    if (!bucket || !qname) return false;
    const now = Date.now();
    if (!this.active) return now >= this.nextCheckAt;
    const { rules } = this.active;
    if (rules instanceof ZeroCopyRuleTable) return false;
    const shard = shardOf(qname);
    return !rules.tables.has(shard) && !staleTable(this.active, shard) &&
      now >= (rules.failures.get(shard)?.retryAt ?? 0);
  }

  private async lookup(
    qname: string,
    bucket: R2Bucket | undefined,
    ctx: WaitUntil,
    deadline: number
  ): Promise<RuleDecision> {
    const state = this.active;
    if (!state || !qname) return "PASS";
    if (state.rules instanceof ZeroCopyRuleTable) return state.rules.evaluate(qname);

    const shard = shardOf(qname);
    const loaded = state.rules.tables.get(shard);
    if (loaded) return loaded.evaluate(qname);

    const stale = staleTable(state, shard);
    const rules = state.rules;
    if (bucket) {
      // Followers use only their own timers. An old table can answer immediately
      // during refresh. Otherwise wait briefly for the owner to populate RAM.
      let poll = 2;
      if ((rules.loading.get(shard) ?? 0) > Date.now()) this.io.shard_followers++;
      while (!rules.tables.has(shard)) {
        const now = Date.now();
        if (now < (rules.failures.get(shard)?.retryAt ?? 0)) break;
        const expires = rules.loading.get(shard) ?? 0;
        if (now >= expires) {
          const lease = now + SHARD_LEASE_MS;
          rules.loading.set(shard, lease);
          const load = this.loadShard(rules, shard, bucket, ctx, lease);
          if (stale || now >= deadline) ctx.waitUntil(load);
          else await this.waitForOwnLoad(load, ctx, deadline);
          break;
        }
        if (stale || now >= deadline) break;
        await new Promise(resolve => setTimeout(resolve, Math.min(poll, expires - now, deadline - now)));
        poll = Math.min(5, poll * 2);
      }
    }
    return (rules.tables.get(shard) ?? stale)?.evaluate(qname) ?? "UNAVAILABLE";
  }

  // Never rejects.
  private async loadShard(
    rules: ShardedRules,
    shard: number,
    bucket: R2Bucket,
    ctx: WaitUntil,
    lease: number
  ): Promise<void> {
    const { offset, length, sha256 } = rules.index.shards[shard];
    try {
      const table = await this.loadVerified(
        bucket, rules.key, `shard-${sha256}`, sha256, { offset, length }, ctx,
        (buffer) => new ZeroCopyRuleTable(buffer)
      );
      // A late success is still valid for the same immutable digest.
      rules.tables.set(shard, table);
      rules.failures.delete(shard);
    } catch (error) {
      if (rules.loading.get(shard) === lease && !rules.tables.has(shard)) {
        rules.failures.set(shard, { retryAt: Date.now() + ERROR_COOLDOWN_MS, error: errorMessage(error) });
      }
    } finally {
      if (rules.loading.get(shard) === lease) rules.loading.delete(shard);
    }
  }

  public getLoadedVersion(): string | null {
    return this.active ? this.active.version : null;
  }

  public getLoadedRuleCount(): number | null {
    return this.active ? this.active.ruleCount : null;
  }

  public getHealth(): RuleSnapshotHealth {
    const active = this.active !== null;
    const rules = this.active?.rules;
    const shardError = rules && !(rules instanceof ZeroCopyRuleTable)
      ? rules.failures.values().next().value?.error : undefined;
    const error = this.lastError ?? shardError ?? null;
    return {
      generatedAtMs: this.active?.generatedAtMs ?? null,
      checkedAtMs: this.active?.checkedAtMs ?? null,
      status: active ? (error ? "stale" : "ready") : (this.lastError ? "degraded" : "uninitialized"),
      sha256: this.active?.sha256 ?? null,
      sourceSha256: this.active?.sourceSha256 ?? null,
      ruleCount: this.active?.ruleCount ?? 0,
      source: active ? "r2" : "embedded-fallback",
      active,
      shardsLoaded: this.active && !(this.active.rules instanceof ZeroCopyRuleTable)
        ? this.active.rules.tables.size
        : null,
      error
    };
  }

  private hasLiveInFlight(now: number): boolean {
    return this.inFlight !== null && now - this.inFlightStartedAt < IN_FLIGHT_STALE_MS;
  }

  // Chỉ request sở hữu lần nạp mới được giữ nó chạy tiếp sau khi trả lời.
  private async waitForOwnLoad(load: Promise<void>, ctx: WaitUntil, deadline: number): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<boolean>((resolve) => {
      timer = setTimeout(() => resolve(true), Math.max(0, deadline - Date.now()));
    });
    try {
      const timedOut = await Promise.race([load.then(() => false), timeout]);
      if (timedOut) ctx.waitUntil(load);
    } finally {
      clearTimeout(timer);
    }
  }

  // Chờ lần nạp của request khác mà không await promise của nó.
  private async waitForOtherLoad(deadline: number): Promise<void> {
    while (!this.active && this.inFlight) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await new Promise((resolve) => setTimeout(resolve, Math.min(COLD_POLL_MS, remaining)));
    }
  }

  private triggerReload(bucket: R2Bucket, ctx: WaitUntil): Promise<void> {
    const load: Promise<void> = this.reloadInternal(bucket, ++this.loadGeneration, ctx).finally(() => {
      if (this.inFlight === load) {
        this.inFlight = null;
        this.inFlightOwner = null;
      }
    });
    this.inFlight = load;
    this.inFlightOwner = ctx;
    this.inFlightStartedAt = Date.now();
    return load;
  }

  private async reloadInternal(bucket: R2Bucket, generation: number, ctx: WaitUntil): Promise<void> {
    try {
      // Only a new isolate uses the cached manifest, because a query is waiting
      // for it. A refresh runs in the background and always reads R2.
      if (!this.active) {
        const cached = await readCachedManifest();
        if (generation !== this.loadGeneration) return;
        if (cached) {
          try {
            if (await this.activate(cached, bucket, generation, ctx)) {
              this.io.manifest_cache_hits++;
              this.nextCheckAt = Date.now() + MANIFEST_CACHE_MS;
            }
            return;
          } catch {
            // Damaged, or its objects are gone. R2 has the current manifest.
            if (generation !== this.loadGeneration) return;
          }
        }
      }

      this.io.r2_reads++;
      const manifestObj = await bucket.get("compiled/latest.json");
      // A replacement load owns the state even if this request eventually finishes.
      if (generation !== this.loadGeneration) return;
      if (!manifestObj) {
        this.lastError = "R2 latest manifest missing";
        this.nextCheckAt = Date.now() + ERROR_COOLDOWN_MS;
        return;
      }

      const manifest = (await manifestObj.json()) as Partial<RuleManifest>;
      if (generation !== this.loadGeneration) return;
      if (await this.activate(manifest, bucket, generation, ctx)) cacheManifest(manifest, ctx);
    } catch (error) {
      if (generation !== this.loadGeneration) return;
      this.lastError = errorMessage(error);
      this.nextCheckAt = Date.now() + ERROR_COOLDOWN_MS;
    }
  }

  // Validate a manifest and make its snapshot the active one. Throws when it
  // cannot be used. Returns false when a newer load has taken over.
  private async activate(
    manifest: Partial<RuleManifest>,
    bucket: R2Bucket,
    generation: number,
    ctx: WaitUntil
  ): Promise<boolean> {
    const { rules } = manifest;
    if (
      !manifest ||
      typeof manifest.version !== "string" ||
      manifest.version.length === 0 ||
      typeof manifest.key !== "string" ||
      typeof manifest.sha256 !== "string" ||
      !SHA256_HEX_RE.test(manifest.sha256) ||
      manifest.key !== `compiled/rules-${manifest.sha256}.bin` ||
      typeof rules !== "number" ||
      !Number.isSafeInteger(rules) ||
      rules < 0 ||
      (manifest.shardIndexSha256 != null && !SHA256_HEX_RE.test(manifest.shardIndexSha256))
    ) {
      throw new Error("Invalid latest.json schema");
    }

    // Revalidating the manifest does not reset the age of the rules.
    const generated = typeof manifest.generatedAt === "string" ? Date.parse(manifest.generatedAt) : NaN;
    const generatedAtMs = Number.isFinite(generated) ? generated : null;
    const indexSha256 = manifest.shardIndexSha256 ?? null;
    if (this.active && this.active.sha256 === manifest.sha256 &&
        (this.active.rules instanceof ZeroCopyRuleTable || !indexSha256 ||
          this.active.rules.indexSha256 === indexSha256)) {
      if (this.active.ruleCount !== rules) {
        throw new Error(
          `Rule count mismatch: manifest=${rules}, active=${this.active.ruleCount}`
        );
      }
      // Binary không đổi nhưng manifest có thể đã được publish lại với
      // metadata mới (publish-r2.mjs làm vậy khi chỉ file nguồn đổi). Cập
      // nhật metadata để /health không báo source_sha256 cũ.
      this.active = {
        ...this.active,
        generatedAtMs,
        checkedAtMs: Date.now(),
        version: manifest.version,
        sourceSha256: validSourceSha(manifest.sourceSha256) ?? this.active.sourceSha256,
      };
      this.lastError = null;
      this.nextCheckAt = Date.now() + REVALIDATE_MS;
      return true;
    }

    const nextRules = indexSha256
      ? await this.loadShardIndex(bucket, manifest.sha256, indexSha256, rules, ctx, manifest.shardIndexBase64)
      : await this.loadVerified(
        bucket, manifest.key, `rules-${manifest.sha256}`, manifest.sha256, undefined, ctx,
        (buffer) => buildTable(buffer, rules)
      );
    if (generation !== this.loadGeneration) return false;
    this.active = {
      version: manifest.version,
      sha256: manifest.sha256,
      sourceSha256: validSourceSha(manifest.sourceSha256),
      generatedAtMs,
      checkedAtMs: Date.now(),
      ruleCount: rules,
      rules: nextRules,
      // One generation is enough; a longer chain would only hold memory.
      previous: this.active && { ...this.active, previous: null },
    };
    this.lastError = null;
    this.nextCheckAt = Date.now() + REVALIDATE_MS;
    return true;
  }

  // Chi phí CPU lúc cold start là thứ giới hạn ở đây: gói Workers Free chỉ cho
  // 10 ms CPU mỗi request, và request đầu tiên của một isolate mới phải nạp cả
  // snapshot (~8–9 MB). Trước đây mỗi lần nạp băm SHA-256 toàn bộ file (kể cả
  // khi lấy từ Cache API) và duyệt kiểm tra cấu trúc ba lần — đo được 15–20 ms.
  //
  // Giờ:
  //   - Cấu trúc chỉ được kiểm một lần, bên trong constructor của bảng.
  //   - SHA-256 chỉ băm khi đọc từ R2, tức một lần cho mỗi phiên bản ở mỗi
  //     colo. Bản trong Cache API chỉ được ghi SAU khi đã khớp digest, và khoá
  //     cache chứa chính SHA đó, nên một cache hit không cần băm lại; nó vẫn
  //     phải qua kiểm tra cấu trúc và số rule.
  //   - Snapshot có shard index thì chỉ nạp index (~2,6 KB) và shard (~130 KB)
  //     chứa tên đang hỏi. Mỗi isolate mới đọc cả 9,8 MB, kể cả từ Cache API,
  //     là lúc hơn 5% request trên production vượt 10 ms CPU.
  private async loadVerified<T>(
    bucket: R2Bucket,
    key: string,
    cacheName: string,
    sha256: string,
    range: { offset: number; length: number } | undefined,
    ctx: WaitUntil,
    parse: (buffer: ArrayBuffer) => T
  ): Promise<T> {
    const cacheKey = new Request(`https://r2-rules.internal/compiled/${cacheName}.bin`);
    const edgeCache = defaultCache();

    if (edgeCache) {
      let cached: Response | undefined;
      try {
        cached = await edgeCache.match(cacheKey);
        if (!cached) this.cacheStats.misses++;
      } catch {
        this.cacheStats.read_errors++;
      }
      if (cached) {
        try {
          const parsed = parse(await cached.arrayBuffer());
          this.cacheStats.hits++;
          return parsed;
        } catch {
          this.cacheStats.read_errors++;
          try { await edgeCache.delete(cacheKey); } catch { /* best-effort cache repair */ }
        }
      }
    }

    this.io.r2_reads++;
    const object = range ? await bucket.get(key, { range }) : await bucket.get(key);
    if (!object) throw new Error(`Missing R2 rule binary: ${key}`);
    const buffer = await object.arrayBuffer();
    // Digest and format are verified BEFORE cache.put.
    if ((await sha256Hex(buffer)) !== sha256) throw new Error("Rule binary SHA-256 mismatch");
    const parsed = parse(buffer);

    if (edgeCache) {
      try {
        // Không để ghi cache chậm làm hết thời gian chờ khi bảng đã hợp lệ.
        const write = edgeCache.put(
          cacheKey,
          // Response takes a snapshot of the bytes. Avoid a second full copy.
          new Response(buffer, {
            headers: {
              "Content-Type": "application/octet-stream",
              "Cache-Control": "public, max-age=31536000, immutable",
            },
          })
        );
        ctx.waitUntil(write.catch(() => { this.cacheStats.write_errors++; }));
      } catch {
        this.cacheStats.write_errors++;
      }
    }

    return parsed;
  }

  private async loadShardIndex(
    bucket: R2Bucket,
    sha256: string,
    indexSha256: string,
    expectedRules: number,
    ctx: WaitUntil,
    inline?: string
  ): Promise<ShardedRules> {
    const key = `compiled/shards-${sha256}.bin`;
    const index = (await verifiedInlineIndex(inline, indexSha256)) ?? await this.loadVerified(
      bucket, key, `shard-index-${indexSha256}`, indexSha256,
      { offset: 0, length: SHARD_INDEX_BYTES }, ctx, parseShardIndex
    );
    if (index.rules !== expectedRules) {
      throw new Error(`Rule count mismatch: manifest=${expectedRules}, shards=${index.rules}`);
    }
    // Offsets may move when a different shard changes. The digest covers just
    // the table bytes, so identical loaded tables can survive a new snapshot.
    const tables = new Map<number, ZeroCopyRuleTable>();
    const old = this.active?.rules;
    if (old && !(old instanceof ZeroCopyRuleTable)) {
      for (const [id, table] of old.tables) {
        if (old.index.shards[id].sha256 === index.shards[id].sha256) tables.set(id, table);
      }
    }
    return { key, indexSha256, index, tables, loading: new Map(), failures: new Map() };
  }
}

// The table of the replaced snapshot that still answers for this shard.
function staleTable(state: SnapshotState, shard: number): ZeroCopyRuleTable | undefined {
  const older = state.previous?.rules;
  return older instanceof ZeroCopyRuleTable ? older : older?.tables.get(shard);
}

function defaultCache(): Cache | undefined {
  return typeof caches === "undefined" ? undefined : (caches as CacheStorage & { default?: Cache }).default;
}

async function readCachedManifest(): Promise<Partial<RuleManifest> | undefined> {
  try {
    const cached = await defaultCache()?.match(new Request(MANIFEST_CACHE_URL));
    return cached && await cached.json();
  } catch {
    return undefined; // R2 still has it.
  }
}

// Called only with a manifest that has just been validated and activated.
function cacheManifest(manifest: Partial<RuleManifest>, ctx: WaitUntil): void {
  try {
    const write = defaultCache()?.put(
      new Request(MANIFEST_CACHE_URL),
      Response.json(manifest, { headers: { "Cache-Control": `public, max-age=${MANIFEST_CACHE_MS / 1000}` } })
    );
    if (write) ctx.waitUntil(write.catch(() => {}));
  } catch { /* The next isolate reads R2. */ }
}

// Treat a missing or damaged hint like a legacy manifest. Never use its offsets
// or per-shard digests until the bytes match the published index digest.
async function verifiedInlineIndex(encoded: unknown, expected: string): Promise<ShardIndex | undefined> {
  if (typeof encoded !== "string" || encoded.length !== 4 * Math.ceil(SHARD_INDEX_BYTES / 3)) return;
  let raw: string;
  try {
    raw = atob(encoded);
  } catch {
    return;
  }
  if (raw.length !== SHARD_INDEX_BYTES) return;
  const bytes = new Uint8Array(SHARD_INDEX_BYTES);
  for (let i = 0; i < bytes.length; i++) bytes[i] = raw.charCodeAt(i);
  if (await sha256Hex(bytes.buffer) !== expected) return;
  return parseShardIndex(bytes);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message.slice(0, 160) : "R2 snapshot load failed";
}

function validSourceSha(value: unknown): string | null {
  return typeof value === "string" && SHA256_HEX_RE.test(value) ? value : null;
}

async function sha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buffer));
  let hex = "";
  for (let i = 0; i < digest.length; i++) hex += digest[i].toString(16).padStart(2, "0");
  return hex;
}

function buildTable(buffer: ArrayBuffer, expectedRules: number): ZeroCopyRuleTable {
  const table = new ZeroCopyRuleTable(buffer);
  if (table.ruleCount !== expectedRules) {
    throw new Error(`Rule count mismatch: manifest=${expectedRules}, binary=${table.ruleCount}`);
  }
  return table;
}
