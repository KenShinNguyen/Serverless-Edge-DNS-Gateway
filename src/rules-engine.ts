import {
  ALLOW_FLAG,
  OFFSET_MASK,
  validateEdnsV1Buffer,
} from "./rules-binary-format.ts";

const DOT_BYTE = 0x2e;

export type RuleDecision = "ALLOW" | "BLOCK" | "PASS";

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
  table: ZeroCopyRuleTable;
}

const REVALIDATE_MS = 5 * 60 * 1000;
const ERROR_COOLDOWN_MS = 60 * 1000;
// Request chờ lần nạp lạnh của request khác: kiểm tra mỗi COLD_POLL_MS, tối đa
// COLD_WAIT_MS rồi trả PASS (blocklist dự phòng nhúng sẵn và Gateway vẫn lọc).
const COLD_POLL_MS = 10;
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
  error: string | null;
}

export class RuleSnapshotManager {
  private active: SnapshotState | null = null;
  // Count binary cache lookups only. A manifest refresh may need no lookup.
  private readonly cacheStats = { hits: 0, misses: 0, read_errors: 0, write_errors: 0 };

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
  private inFlightOwner: ExecutionContext | null = null;
  private inFlightStartedAt = 0;
  private loadGeneration = 0;
  private lastError: string | null = null;

  public async evaluate(
    qname: string,
    bucket: R2Bucket | undefined,
    ctx: ExecutionContext
  ): Promise<RuleDecision> {
    if (!bucket) {
      if (!this.active) this.lastError = "R2 bucket binding unavailable";
      return this.active ? this.active.table.evaluate(qname) : "PASS";
    }

    const now = Date.now();
    if (!this.active) {
      if (now >= this.nextCheckAt) {
        if (!this.hasLiveInFlight(now)) this.triggerReload(bucket, ctx);
        const deadline = now + COLD_WAIT_MS;
        if (this.inFlightOwner === ctx && this.inFlight) {
          await this.waitForOwnLoad(this.inFlight, ctx, deadline);
        } else {
          await this.waitForOtherLoad(deadline);
        }
      }
    } else if (now >= this.nextCheckAt && !this.hasLiveInFlight(now)) {
      ctx.waitUntil(this.triggerReload(bucket, ctx));
    }

    return this.active ? this.active.table.evaluate(qname) : "PASS";
  }

  public getLoadedVersion(): string | null {
    return this.active ? this.active.version : null;
  }

  public getLoadedRuleCount(): number | null {
    return this.active ? this.active.table.ruleCount : null;
  }

  public getHealth(): RuleSnapshotHealth {
    const active = this.active !== null;
    return {
      generatedAtMs: this.active?.generatedAtMs ?? null,
      checkedAtMs: this.active?.checkedAtMs ?? null,
      status: active ? (this.lastError ? "stale" : "ready") : (this.lastError ? "degraded" : "uninitialized"),
      sha256: this.active?.sha256 ?? null,
      sourceSha256: this.active?.sourceSha256 ?? null,
      ruleCount: this.active?.table.ruleCount ?? 0,
      source: active ? "r2" : "embedded-fallback",
      active,
      error: this.lastError
    };
  }

  private hasLiveInFlight(now: number): boolean {
    return this.inFlight !== null && now - this.inFlightStartedAt < IN_FLIGHT_STALE_MS;
  }

  // Chỉ request sở hữu lần nạp mới được giữ nó chạy tiếp sau khi trả lời.
  private async waitForOwnLoad(load: Promise<void>, ctx: ExecutionContext, deadline: number): Promise<void> {
    let timer: ReturnType<typeof setTimeout>;
    const timeout = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, Math.max(0, deadline - Date.now()));
    });
    try {
      await Promise.race([load, timeout]);
      if (this.inFlight === load) ctx.waitUntil(load);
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

  private triggerReload(bucket: R2Bucket, ctx: ExecutionContext): Promise<void> {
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

  private async reloadInternal(bucket: R2Bucket, generation: number, ctx: ExecutionContext): Promise<void> {
    try {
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
      if (
        !manifest ||
        typeof manifest.version !== "string" ||
        manifest.version.length === 0 ||
        typeof manifest.key !== "string" ||
        typeof manifest.sha256 !== "string" ||
        !SHA256_HEX_RE.test(manifest.sha256) ||
        manifest.key !== `compiled/rules-${manifest.sha256}.bin` ||
        !Number.isSafeInteger(manifest.rules) ||
        (manifest.rules ?? -1) < 0
      ) {
        throw new Error("Invalid latest.json schema");
      }

      // Revalidating the manifest does not reset the age of the rules.
      const generated = typeof manifest.generatedAt === "string" ? Date.parse(manifest.generatedAt) : NaN;
      const generatedAtMs = Number.isFinite(generated) ? generated : null;
      if (this.active && this.active.sha256 === manifest.sha256) {
        if (this.active.table.ruleCount !== manifest.rules) {
          throw new Error(
            `Rule count mismatch: manifest=${manifest.rules}, active=${this.active.table.ruleCount}`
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
        return;
      }

      const nextTable = await this.loadTable(bucket, manifest.key, manifest.sha256, manifest.rules, ctx);
      if (generation !== this.loadGeneration) return;
      this.active = {
        version: manifest.version,
        sha256: manifest.sha256,
        sourceSha256: validSourceSha(manifest.sourceSha256),
        generatedAtMs,
        checkedAtMs: Date.now(),
        table: nextTable,
      };
      this.lastError = null;
      this.nextCheckAt = Date.now() + REVALIDATE_MS;
    } catch (error) {
      if (generation !== this.loadGeneration) return;
      this.lastError = error instanceof Error ? error.message.slice(0, 160) : "R2 snapshot load failed";
      this.nextCheckAt = Date.now() + ERROR_COOLDOWN_MS;
    }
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
  private async loadTable(
    bucket: R2Bucket,
    key: string,
    sha256: string,
    expectedRules: number,
    ctx: ExecutionContext
  ): Promise<ZeroCopyRuleTable> {
    const cacheKey = new Request(`https://r2-rules.internal/compiled/rules-${sha256}.bin`);
    const cacheStorage =
      typeof caches !== "undefined"
        ? (caches as CacheStorage & { default?: Cache })
        : undefined;
    const edgeCache = cacheStorage?.default;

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
          const table = buildTable(await cached.arrayBuffer(), expectedRules);
          this.cacheStats.hits++;
          return table;
        } catch {
          this.cacheStats.read_errors++;
          try { await edgeCache.delete(cacheKey); } catch { /* best-effort cache repair */ }
        }
      }
    }

    const object = await bucket.get(key);
    if (!object) throw new Error(`Missing R2 rule binary: ${key}`);
    const buffer = await object.arrayBuffer();
    // Digest, format and count are verified BEFORE cache.put.
    if ((await sha256Hex(buffer)) !== sha256) throw new Error("Rule binary SHA-256 mismatch");
    const table = buildTable(buffer, expectedRules);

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

    return table;
  }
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
