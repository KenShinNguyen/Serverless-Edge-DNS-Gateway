// The Worker bundles these small rule sets instead of fetching them, so an edit
// to only the text file would leave the Worker on the old values while Pages
// (which fetches /rules/*.txt) uses the new ones.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  GEO_BYPASS_DOMAINS,
  PRIVATE_TLD_ENTRIES,
  REDIRECT_RULE_ENTRIES,
} from "../src/bundled-rules.ts";

const root = resolve(import.meta.dirname, "..");

async function ruleLines(name) {
  const text = await readFile(resolve(root, "rules", name), "utf8");
  return text
    .split(/\r?\n/)
    .map((line) => line.trim().toLowerCase())
    .filter((line) => line && !line.startsWith("#"));
}

test("bundled private TLDs match rules/private_tlds.txt", async () => {
  assert.deepEqual([...PRIVATE_TLD_ENTRIES], await ruleLines("private_tlds.txt"));
});

test("bundled redirect rules match rules/redirect_rules.txt", async () => {
  const fromText = (await ruleLines("redirect_rules.txt")).map((line) => line.split(/\s+/));
  assert.deepEqual(REDIRECT_RULE_ENTRIES.map((pair) => [...pair]), fromText);
});

test("bundled geo-bypass domains match rules/mullvad_upstream.txt", async () => {
  assert.deepEqual([...GEO_BYPASS_DOMAINS], await ruleLines("mullvad_upstream.txt"));
});
