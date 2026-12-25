#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Chốt "chỉ publish từ nhánh mặc định", không ghi cứng tên nhánh.
#
# Bản cũ so sánh với chuỗi "main". Khi nhánh mặc định của repo đổi sang
# r2-production-gateway, update_lists.sh vẫn build xong toàn bộ blocklist rồi
# script này từ chối commit — build thành công, kết quả bị vứt, workflow đỏ với
# một thông báo nghe như cố ý. rules/blocklists.txt đứng im từ đó.
#
# DEFAULT_BRANCH do workflow truyền vào từ github.event.repository.default_branch.
# Thiếu nó thì dừng hẳn thay vì đoán: đoán sai một lần nữa là lại âm thầm hỏng.
default=${DEFAULT_BRANCH:?Missing DEFAULT_BRANCH (pass github.event.repository.default_branch)}
branch=${GITHUB_REF_NAME:?Missing GITHUB_REF_NAME}
[[ "$branch" == "$default" ]] || {
  echo "Publishing is restricted to the default branch ($default); refusing on $branch." >&2
  exit 1
}
paths=(rules/blocklists.txt rules/allowlists.txt)
build_inputs=(config.env update_lists.sh scripts/lib.sh scripts/check-rule-drop.mjs scripts/feed-report.mjs scripts/critical-domains.mjs rules/critical_domains.txt rules/custom_allowlists.txt rules/sources)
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
