// The domains in rules/critical_domains.txt must never be blocked. Both the
// list updater (before the commit) and the rule compiler (before R2) check them.
import { readFileSync } from "node:fs";

export const CRITICAL_FILE = "rules/critical_domains.txt";

export function readCriticalDomains(path = CRITICAL_FILE) {
  const domains = readFileSync(path, "utf8").split(/\r?\n/)
    .map((line) => line.trim().toLowerCase())
    .filter((line) => line && !line.startsWith("#"));
  if (!domains.length) throw new Error(`No critical domains in ${path}`);
  return domains;
}

/**
 * Same precedence as the Worker: the most specific rule wins, and ALLOW beats
 * BLOCK for the same name. `isAllowed` and `isBlocked` test one exact rule.
 */
export function findBlockedCritical(domains, isAllowed, isBlocked) {
  const blocked = [];
  for (const domain of domains) {
    for (let rule = domain; ; rule = rule.slice(rule.indexOf(".") + 1)) {
      if (isAllowed(rule)) break;
      if (isBlocked(rule)) {
        blocked.push({ domain, rule });
        break;
      }
      if (!rule.includes(".")) break;
    }
  }
  return blocked;
}
