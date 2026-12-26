import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";

const root = resolve(import.meta.dirname, "..");
const workflowPath = resolve(root, ".github/workflows/publish-rules-r2.yml");
const publishPath = resolve(root, "scripts/publish-r2.mjs");
const verifyPath = resolve(root, "scripts/verify-r2-state.mjs");

const workflow = await readFile(workflowPath, "utf8");
const publish = await readFile(publishPath, "utf8");
const verify = await readFile(verifyPath, "utf8");

function runBlocks(source) {
  const lines = source.split(/\r?\n/);
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (/^\s+run:\s*(?:\|)?\s*$/.test(lines[i])) {
      const body = [];
      const baseIndent = lines[i].match(/^\s*/)[0].length;
      for (let j = i + 1; j < lines.length; j += 1) {
        if (lines[j].trim() !== "" && lines[j].match(/^\s*/)[0].length <= baseIndent) break;
        body.push(lines[j]);
      }
      blocks.push(body.join("\n"));
    }
  }
  return blocks;
}

function envKeysForStep(source, stepName) {
  const escaped = stepName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`- name: ${escaped}[\\s\\S]*?(?=\\n\\s+- name:|\\n\\s+\\n\\s+- name:|\\n\\s*$)`).exec(source);
  assert.ok(match, `workflow step not found: ${stepName}`);
  const envMatch = /\n\s+env:\n([\s\S]*?)(?=\n\s+run:|\n\s+if:|\n\s+uses:|\n\s+- name:|$)/.exec(match[0]);
  assert.ok(envMatch, `env block missing in step: ${stepName}`);
  return [...envMatch[1].matchAll(/^\s{10}([A-Z][A-Z0-9_]*)\s*:/gm)].map((m) => m[1]);
}

function stepBlock(source, stepName) {
  const escaped = stepName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`- name: ${escaped}[\\s\\S]*?(?=\\n\\s+- name:|$)`).exec(source);
  assert.ok(match, `workflow step not found: ${stepName}`);
  return match[0];
}

test("workflow contract: concurrency and least-privilege permissions are locked", () => {
  assert.match(workflow, /concurrency:\s*[\s\S]*?group:\s*r2-compiled-rules-publisher/);
  assert.match(workflow, /concurrency:\s*[\s\S]*?cancel-in-progress:\s*false/);
  assert.match(workflow, /concurrency:\s*[\s\S]*?queue:\s*max/);
  assert.match(workflow, /permissions:\s*\n\s+contents:\s*read/);
  assert.doesNotMatch(workflow, /contents:\s*write/);
});

test("workflow contract: schedule normalizes to publish and dispatch has an explicit action set", () => {
  assert.match(workflow, /EVENT_NAME: \$\{\{ github\.event_name \}\}/);
  assert.match(workflow, /INPUT_ACTION: \$\{\{ inputs\.action \}\}/);
  assert.match(workflow, /if \[ \"\$EVENT_NAME\" = \"schedule\" \]; then[\s\S]*EFFECTIVE=\"publish\"/);
  assert.match(workflow, /publish\|dry-run\|rollback\|unrevoke\|verify/);
});

test("workflow contract: no user-controlled inputs are interpolated inside run blocks", () => {
  for (const block of runBlocks(workflow)) {
    assert.doesNotMatch(block, /\$\{\{\s*(?:inputs\.|github\.event\.inputs\.)/);
  }
});

test("workflow contract: compile is reachable only for publish and dry-run", () => {
  const compile = stepBlock(workflow, "Compile binary rules and run canaries");
  assert.match(compile, /if:\s*\$\{\{\s*steps\.mode\.outputs\.action\s*==\s*'publish'\s*\|\|\s*steps\.mode\.outputs\.action\s*==\s*'dry-run'\s*\}\}/);
  for (const action of ["rollback", "unrevoke", "verify"]) {
    assert.doesNotMatch(stepBlock(workflow, `Run unit and snapshot tests`), new RegExp(`==\\s*'${action}'`));
  }
});

test("workflow contract: verify runs for every action except dry-run", () => {
  const verifyStep = stepBlock(workflow, "Verify R2 state");
  assert.match(verifyStep, /if:\s*\$\{\{\s*steps\.mode\.outputs\.action\s*!=\s*'dry-run'\s*\}\}/);
  assert.match(verifyStep, /node scripts\/verify-r2-state\.mjs/);
});

test("workflow contract: publisher CLI syntax matches the real parser", () => {
  assert.match(publish, /process\.argv\.includes\("--dry-run"\)/);
  assert.match(publish, /process\.argv\[2\] === "--rollback"/);
  assert.match(publish, /process\.argv\[3\]/);
  assert.match(publish, /process\.argv\.indexOf\("--reason"\)/);
  assert.match(publish, /process\.argv\[2\] === "--unrevoke"/);
  assert.match(publish, /const sha = process\.argv\[3\]/);
  assert.match(stepBlock(workflow, "Dry-run R2 publisher"), /node scripts\/publish-r2\.mjs --dry-run/);
  assert.match(stepBlock(workflow, "Roll back immutable snapshot in R2"), /node scripts\/publish-r2\.mjs --rollback \"\$TARGET_SHA\" --reason \"\$ROLLBACK_REASON\"/);
  assert.match(stepBlock(workflow, "Unrevoke SHA in R2"), /node scripts\/publish-r2\.mjs --unrevoke \"\$TARGET_SHA\"/);
});

test("workflow contract: verifier entrypoint and R2 environment names match source", () => {
  assert.match(verify, /requiredEnv\("R2_ENDPOINT"\)/);
  assert.match(verify, /process\.env\.R2_BUCKET_NAME/);
  assert.match(verify, /requiredEnv\("R2_ACCESS_KEY_ID"\)/);
  assert.match(verify, /requiredEnv\("R2_SECRET_ACCESS_KEY"\)/);
  assert.match(verify, /process\.exitCode\s*=\s*1/);
  assert.match(stepBlock(workflow, "Verify R2 state"), /node scripts\/verify-r2-state\.mjs/);

  const expected = ["R2_ENDPOINT", "R2_BUCKET_NAME", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "RETENTION_LIMIT"];
  assert.deepEqual(envKeysForStep(workflow, "Verify R2 state"), expected);
  assert.deepEqual(envKeysForStep(workflow, "Roll back immutable snapshot in R2"), [...expected, "TARGET_SHA", "ROLLBACK_REASON"]);
  assert.deepEqual(envKeysForStep(workflow, "Unrevoke SHA in R2"), [...expected, "TARGET_SHA"]);
});

test("workflow contract: blank retention_limit is passed through env and the real resolver accepts blank", () => {
  assert.match(workflow, /RETENTION_LIMIT: \$\{\{ inputs\.retention_limit \}\}/);
  assert.match(publish, /envVal === undefined \|\| envVal === \"\"/);
  assert.match(publish, /return DEFAULT_RETENTION_LIMIT/);
});

test("workflow contract: rollback and unrevoke input validation is shell-safe", () => {
  assert.match(workflow, /TARGET_SHA: \$\{\{ inputs\.target_sha \}\}/);
  assert.match(workflow, /ROLLBACK_REASON: \$\{\{ inputs\.reason \}\}/);
  assert.match(workflow, /rollback target_sha must be 'previous' or a 64-character lowercase SHA-256/);
  assert.match(workflow, /unrevoke target_sha must be a 64-character lowercase SHA-256/);
  assert.match(workflow, /node scripts\/publish-r2\.mjs --rollback \"\$TARGET_SHA\" --reason \"\$ROLLBACK_REASON\"/);
});

// commit_push.sh từng so sánh nhánh hiện tại với chuỗi "main". Khi nhánh mặc
// định của repo đổi, update_lists.sh vẫn build xong rồi script từ chối commit:
// workflow đỏ, blocklist đứng im, và thông báo lỗi nghe như một quyết định cố
// ý chứ không như một giả định đã hết hạn. Chốt lại bằng test để tên nhánh
// không bao giờ quay lại dạng ghi cứng.
const blocklistWorkflow = await readFile(
  resolve(root, ".github/workflows/Update_DNS_Blocklists.yml"), "utf8");
const commitPush = await readFile(resolve(root, "scripts/commit_push.sh"), "utf8");

test("workflow contract: publishing is gated on the default branch, not a hardcoded name", () => {
  assert.doesNotMatch(commitPush, /==\s*main\b/);
  assert.match(commitPush, /DEFAULT_BRANCH:\?/);
  assert.match(commitPush, /\[\[\s*"\$branch"\s*==\s*"\$default"\s*\]\]/);
  assert.match(
    blocklistWorkflow,
    /DEFAULT_BRANCH:\s*\$\{\{\s*github\.event\.repository\.default_branch\s*\}\}/
  );
});

// redirect: 'error' bị runtime Workers từ chối trừ khi bật compatibility flag
// fetch_redirect_error, và nó từ chối bằng TypeError ném ra TRƯỚC khi gửi
// request. Mọi truy vấn qua đường Gateway chết ngay tại đó, không gói tin nào
// rời khỏi Worker, và từ ngoài nhìn vào chỉ thấy SERVFAIL — không phân biệt
// được với "upstream không trả lời". Lỗi này ẩn mình rất lâu.
//
// 'manual' giữ nguyên bảo đảm "không đi theo redirect": response 3xx được trả
// về và bị `!res.ok` loại bỏ.
const workerSources = await Promise.all(
  (await readdir(resolve(root, "src"))).filter((name) => name.endsWith(".ts")).map(async (name) => {
    const source = await readFile(resolve(root, "src", name), "utf8");
    // Bỏ comment trước khi so: chính đoạn chú thích giải thích lỗi này có chứa
    // chuỗi redirect: 'error', và nó không phải mã chạy.
    return [`src/${name}`, source.split(/\r?\n/).filter((line) => !/^\s*\/\//.test(line)).join("\n")];
  })
);

test("runtime contract: fetch never uses redirect 'error', which the Workers runtime rejects", () => {
  for (const [label, code] of workerSources) {
    assert.doesNotMatch(code, /redirect:\s*[^,\n]*'error'/, `${label} must not use redirect: 'error'`);
  }
  const resolver = workerSources.find(([label]) => label === "src/resolver.ts")[1];
  assert.match(resolver, /redirect:\s*gatewayOnly\s*\?\s*'manual'\s*:\s*'follow'/);
});

// _routes.json quyết định request nào vào Worker và request nào trả về asset
// tĩnh. Nó trông như tàn dư của Pages Functions — wrangler.jsonc cũng khai
// assets.run_worker_first với đúng danh sách route đó — nên rất dễ bị kết luận
// nhầm là thừa. Xoá nó đi thì mọi route động trả 404 và toàn bộ DNS chết, như
// đã xảy ra thật. Chốt lại: file phải tồn tại, và mọi route trong
// run_worker_first phải có mặt trong include.
const routesJson = JSON.parse(await readFile(resolve(root, "_routes.json"), "utf8"));
const wranglerConfig = await readFile(resolve(root, "wrangler.jsonc"), "utf8");

test("runtime contract: _routes.json covers every route wrangler sends to the Worker", () => {
  assert.equal(routesJson.version, 1);
  // Trích riêng mảng thay vì parse cả wrangler.jsonc: nó là JSONC, và một
  // regex xoá comment ngây thơ sẽ cắt nhầm vào "https://" trong các URL.
  const block = /"run_worker_first"\s*:\s*\[([^\]]*)\]/.exec(wranglerConfig);
  assert.ok(block, "wrangler.jsonc must declare assets.run_worker_first");
  const workerFirst = [...block[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  assert.ok(workerFirst.length > 0);
  for (const route of workerFirst) {
    assert.ok(
      routesJson.include.includes(route),
      `_routes.json must include ${route}; dropping it makes that route 404`
    );
  }
});

test("runtime contract: Workers Logs does not store every DNS query", () => {
  // URL chứa token trên đường dẫn và ?dns=<truy vấn>. Bật lại invocation log là
  // ghi toàn bộ lịch sử tên miền vào tài khoản Cloudflare mà không ai thấy.
  assert.match(wranglerConfig, /^\s*"invocation_logs"\s*:\s*false/m);
  assert.match(wranglerConfig, /^\s*"redact_query_string"\s*:\s*true/m);
});
