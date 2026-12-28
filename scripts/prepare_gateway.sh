#!/usr/bin/env bash
set -euo pipefail
# Đường dẫn runtime tính theo thư mục của script, nhưng shellcheck -x lại giải
# tương đối theo CWD (gốc repo), nên phải chỉ rõ vị trí thật cho nó:
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "$REPO_ROOT"
output=$(realpath "${1:?CGPS checkout required}")
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT

fetch_group() {
  local kind=$1 groups urls url
  read -ra groups <<< "$2"
  urls=$(list_group_urls "${groups[@]}")
  [[ -n "$urls" ]] || return 1
  while IFS= read -r url; do
    curl -fsSL --retry 2 --max-time 60 -o "$temp/source" -- "$url" || return 1
    "extract_${kind}_domains" < "$temp/source" > "$temp/domains" || return 1
    [[ -s "$temp/domains" ]] || { echo "Empty ${kind} feed: $url" >&2; return 1; }
    cat "$temp/domains" || return 1
  done <<< "$urls"
}

extract_any_domains < "$CUSTOM_ALLOW_FILE" > "$temp/custom"
fetch_group any "$ALLOW_GROUPS" > "$temp/allow"
cat "$temp/custom" >> "$temp/allow"
fetch_group block "$GATEWAY_GROUPS" > "$temp/block"

python3 - "$temp" "$output" <<'PY'
from pathlib import Path
import os
import re
import sys

temp, output = map(Path, sys.argv[1:])
allow = set((temp / "allow").read_text().splitlines())
block = set((temp / "block").read_text().splitlines())

def ancestors(domain):
    while "." in domain:
        domain = domain.split(".", 1)[1]
        yield domain

# DOMAIN rules also block subdomains. Remove any ancestor that would otherwise
# block an allowlisted child, as well as descendants of allowlisted domains.
allow_ancestors = {parent for domain in allow for parent in ancestors(domain)}
block = {domain for domain in block if domain not in allow and
         domain not in allow_ancestors and not any(parent in allow for parent in ancestors(domain))}
block = {domain for domain in block if not any(parent in block for parent in ancestors(domain))}
# A synthetic canary must never make an empty plan look valid.
if not block:
    sys.exit("No usable Gateway domains")
canary = os.environ.get("GATEWAY_CANARY_DOMAIN", "").lower().rstrip(".")
if canary:
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", canary):
        sys.exit("Invalid Gateway canary domain")
    if canary in allow or canary in allow_ancestors or any(parent in allow for parent in ancestors(canary)):
        sys.exit("Gateway canary conflicts with the allowlist")
    block.add(canary)

(output / "allowlist.txt").write_text("".join(domain + "\n" for domain in sorted(allow)))
(output / "blocklist.txt").write_text("".join(domain + "\n" for domain in sorted(block)))
PY
