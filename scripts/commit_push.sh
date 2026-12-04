#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

branch=${GITHUB_REF_NAME:-main}
[[ "$branch" == main ]] || { echo "Publishing is restricted to main." >&2; exit 1; }
paths=(rules/blocklists.txt rules/allowlists.txt)
build_inputs=(config.env update_lists.sh scripts/lib.sh scripts/check-rule-drop.mjs rules/custom_allowlists.txt rules/sources)
base=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git config user.name 'github-actions[bot]'
git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
cp "${paths[@]}" "$work/"

for attempt in {1..5}; do
  git add -- "${paths[@]}"
  if ! git diff --cached --quiet -- "${paths[@]}"; then
    git commit -m 'Auto-update: blocklists and allowlists' -- "${paths[@]}"
  fi
  if git push origin "HEAD:refs/heads/$branch"; then exit 0; fi
  if (( attempt == 5 )); then exit 1; fi
  git fetch origin "refs/heads/$branch"
  if ! git diff --quiet "$base" FETCH_HEAD -- "${build_inputs[@]}" "${paths[@]}"; then
    git checkout --detach FETCH_HEAD
    bash update_lists.sh
    cp "${paths[@]}" "$work/"
  else
    git checkout --detach FETCH_HEAD
    cp "$work/"*.txt rules/
  fi
  base=$(git rev-parse FETCH_HEAD)
done
