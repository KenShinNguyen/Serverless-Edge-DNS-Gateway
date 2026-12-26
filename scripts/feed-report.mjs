#!/usr/bin/env node
// Report what each block feed adds, and stop if one blocks a critical domain.
// Usage: node scripts/feed-report.mjs <dir> <allowlist>
//
// <dir>/feeds.tsv has one line per feed: url, status (fresh|cached|failed),
// previous domain count (0 if unknown). <dir>/<line number>.domains holds the
// domains taken from that feed. The table also goes to the GitHub run summary.
import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { findBlockedCritical, readCriticalDomains } from "./critical-domains.mjs";

const [dir, allowPath] = process.argv.slice(2);
const lines = (path) => readFileSync(path, "utf8").split("\n").filter(Boolean);

const feeds = lines(join(dir, "feeds.tsv")).map((line, i) => {
  const [url, status, previous] = line.split("\t");
  const domains = status === "failed" ? [] : lines(join(dir, `${i + 1}.domains`));
  return { url, status, previous: Number(previous), domains, only: 0 };
});

// Rule → index of the feed that has it, or SHARED when several do.
const SHARED = -1;
const owner = new Map();
feeds.forEach(({ domains }, i) => {
  for (const domain of domains) owner.set(domain, owner.has(domain) ? SHARED : i);
});

// A feed's real contribution: names that would stop being blocked without it.
// A name also covered by a parent domain from another feed does not count.
feeds.forEach((feed, i) => {
  for (const domain of feed.domains) {
    let needed = true;
    for (let rule = domain; needed; rule = rule.slice(rule.indexOf(".") + 1)) {
      needed = (owner.get(rule) ?? i) === i;
      if (!rule.includes(".")) break;
    }
    if (needed) feed.only++;
  }
});

const number = (n) => n.toLocaleString("en-US");
const change = ({ status, previous, domains }) => {
  if (status !== "fresh" || !previous) return "–";
  const percent = ((domains.length - previous) / previous) * 100;
  return `${percent > 0 ? "+" : ""}${percent.toFixed(1)}%`;
};
const label = { fresh: "✅ mới", cached: "⚠️ bản dự phòng", failed: "❌ lỗi" };
const table = [
  "| Nguồn | Trạng thái | Domain | So với lần trước | Chỉ nguồn này chặn |",
  "| :--- | :--- | ---: | ---: | ---: |",
  ...feeds.map((feed) => {
    const share = feed.domains.length ? ` (${((feed.only / feed.domains.length) * 100).toFixed(0)}%)` : "";
    return `| ${feed.url} | ${label[feed.status]} | ${number(feed.domains.length)} | ${change(feed)} | ${number(feed.only)}${share} |`;
  }),
].join("\n");
console.log(table);

const allowed = new Set(lines(allowPath));
const blocked = findBlockedCritical(readCriticalDomains(), (rule) => allowed.has(rule), (rule) => owner.has(rule));
const problems = blocked.map(({ domain, rule }) => {
  const sources = feeds.filter(({ domains }) => domains.includes(rule)).map(({ url }) => url);
  return `${domain} bị chặn bởi rule "${rule}" từ ${sources.join(", ")}`;
});
for (const problem of problems) console.log(`::error::Domain quan trọng ${problem}`);

if (process.env.GITHUB_STEP_SUMMARY) {
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, [
    "### Nguồn blocklist", "", table, "",
    "“Chỉ nguồn này chặn” là số domain sẽ hết bị chặn nếu bỏ nguồn đó.", "",
    ...problems.map((problem) => `- ❌ Domain quan trọng ${problem}`), "",
  ].join("\n"));
}
if (problems.length) {
  console.error("Giữ nguyên danh sách hiện tại. Nếu nguồn chặn nhầm, thêm domain vào rules/custom_allowlists.txt.");
  process.exit(1);
}
