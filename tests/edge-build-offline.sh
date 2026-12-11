#!/usr/bin/env bash
# Build real output in an isolated directory from local feeds; never contact a resolver.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/scripts" "$work/rules/sources"
cp "$root/config.env" "$root/update_lists.sh" "$work/"
cp "$root/scripts/lib.sh" "$root/scripts/check-rule-drop.mjs" "$work/scripts/"
cd "$work"
printf 'file://%s/block.feed\n' "$work" >rules/sources/block.txt
printf 'file://%s/bank.feed\n' "$work" >rules/sources/allowlist.txt
printf '%s\n' '||site.example/advert' '||tracker.example^' '||tracker.example^' 'bank.example' 'personal.example' >block.feed
printf 'bank.example\n' >bank.feed
printf 'personal.example\n' >rules/custom_allowlists.txt
export EDGE_GROUPS=block ALLOW_GROUPS=allowlist MIN_DOMAINS=1 MIN_BANK_DOMAINS=1
bash update_lists.sh >/dev/null
diff -u <(printf '%s\n' bank.example personal.example) rules/allowlists.txt
diff -u <(printf 'tracker.example\n') <(tail -n +2 rules/blocklists.txt)
digest=$(printf 'tracker.example\n' | sha256sum | cut -d ' ' -f1)
test "$(head -1 rules/blocklists.txt)" = "# sorted-ascii-v1 1 $digest"
before=$(sha256sum rules/{blocklists,allowlists}.txt)
printf '# no bank domains\n' >bank.feed
if bash update_lists.sh >/dev/null 2>&1; then
  echo "Publishing an empty bank feed unexpectedly succeeded" >&2
  exit 1
fi
test "$before" = "$(sha256sum rules/{blocklists,allowlists}.txt)"
echo "Edge list build, checksum, allowlist merge and failed update rollback OK"
