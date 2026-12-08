#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/lib.sh"
cd "$REPO_ROOT"

# Định nghĩa đường dẫn tương đối trong Github Workspace
DIR="rules"
BLOCK_OUT="./$DIR/blocklists.txt"
# custom_allowlists.txt do người dùng tự sửa (script chỉ ĐỌC).
# allowlists.txt là file sinh tự động = danh sách riêng + danh sách ngân hàng.
ALLOW_OUT="./$DIR/allowlists.txt"

# Tạo thư mục rules nếu chưa có
DOWNLOAD_CACHE=${DOWNLOAD_CACHE:-.cache/feeds}
mkdir -p "$DIR" "$DOWNLOAD_CACHE"

# Candidate files live beside their destinations so final mv operations are atomic.
BLOCK_TMP=$(mktemp)
ALLOW_TMP=$(mktemp)
STATS_FILE=$(mktemp)
LAST_CURL_EXIT=$(mktemp)
BANKS_TMP=$(mktemp)
ALLOW_CANDIDATE=$(mktemp "$DIR/.allowlists.XXXXXX")
BLOCK_CANDIDATE=$(mktemp "$DIR/.blocklists.XXXXXX")

# Cleanup khi script exit (không gọi exit trong trap)
trap 'rm -f "$BLOCK_TMP" "$BLOCK_TMP.sorted" "$ALLOW_TMP" "$STATS_FILE" "$LAST_CURL_EXIT" "$BLOCK_CANDIDATE" "$BANKS_TMP" "$ALLOW_CANDIDATE"' INT TERM EXIT

# ============================================================================
# Download list từ một URL với retries
# Ghi exit code vào $LAST_CURL_EXIT, mỗi lần thử ghi mới vào file đích
# ============================================================================
download_list() {
  local url="$1"
  local output="$2"
  local max_retries=4
  local retry=0
  local exit_code=1
  local key cached status
  local -a conditional=()
  key=$(printf '%s' "$url" | sha256sum | cut -d ' ' -f 1)
  cached="$DOWNLOAD_CACHE/$key"
  if [[ -s "$cached" && "$url" == https://* ]]; then
    conditional=(-z "$cached")
  fi
  local ua="Serverless-Edge-DNS-Gateway/1.0 (+https://github.com/KenShinNguyen/Serverless-Edge-DNS-Gateway)"

  while [ $retry -lt $max_retries ]; do
    # tăng timeout và giữ --compressed và -L (đã có -S in -fsSL)
    if status=$(curl -fsSL -R --connect-timeout 30 --max-time 180 --compressed         "${conditional[@]}" -A "$ua" -w '%{http_code}' -o "$output" -- "$url"); then
      if [[ "$status" == 304 ]]; then
        cp -p "$cached" "$output"
        echo "   HTTP 304: dùng cache"
      elif [[ -s "$output" ]]; then
        cp -p "$output" "$cached.new"
        mv -f "$cached.new" "$cached"
      fi
      echo 0 > "$LAST_CURL_EXIT"
      return 0
    else
      exit_code=$?
      retry=$((retry + 1))
      if [ $retry -lt $max_retries ]; then
        # exponential backoff nhẹ
        sleep_time=$((5 * retry))
        echo "  ⚠️  Retry $retry/$max_retries in ${sleep_time}s... (curl exit $exit_code)" >&2
        sleep "$sleep_time"
      fi
    fi
  done

  echo "$exit_code" > "$LAST_CURL_EXIT"
  return 1
}

# ============================================================================
# Main - BLOCKLISTS
# ============================================================================
echo "📥 Downloading and processing blocklists..."
echo ""

read -ra edge_groups <<< "$EDGE_GROUPS"
read -ra allow_groups <<< "$ALLOW_GROUPS"
block_urls=$(list_group_urls "${edge_groups[@]}")
allow_urls=$(list_group_urls "${allow_groups[@]}")
[[ -n "$block_urls" && -n "$allow_urls" ]]
mapfile -t BLOCK_URLS <<< "$block_urls"

if [[ ! -f "$CUSTOM_ALLOW_FILE" ]]; then
  echo "❌ Không tìm thấy $CUSTOM_ALLOW_FILE" >&2
  exit 1
fi
while IFS= read -r url; do
  download_list "$url" "$ALLOW_CANDIDATE"
  cat "$ALLOW_CANDIDATE" >> "$BANKS_TMP"
  printf '\n' >> "$BANKS_TMP"
done <<< "$allow_urls"
BANK_COUNT=$(extract_any_domains < "$BANKS_TMP" | wc -l)
MIN_BANK_DOMAINS=${MIN_BANK_DOMAINS:-1000}
if [ "$BANK_COUNT" -lt "$MIN_BANK_DOMAINS" ]; then
  echo "❌ Danh sách ngân hàng chỉ có $BANK_COUNT domain (< $MIN_BANK_DOMAINS)" >&2
  exit 1
fi
{
  extract_any_domains < "$CUSTOM_ALLOW_FILE"
  extract_any_domains < "$BANKS_TMP"
} | LC_ALL=C sort -u > "$ALLOW_TMP"
ALLOW_COUNT=$(wc -l < "$ALLOW_TMP")
cp "$ALLOW_TMP" "$ALLOW_CANDIDATE"
chmod 644 "$ALLOW_CANDIDATE"

# Khởi tạo file tmp và stats.
: > "$BLOCK_TMP"
: > "$STATS_FILE"

TOTAL_BLOCK_DOMAINS=0
BLOCK_SUCCESS_COUNT=0
BLOCK_FAILED_COUNT=0
TOTAL_BLOCK_URLS=${#BLOCK_URLS[@]}

# MIN_DOMAINS có thể override bằng biến môi trường
MIN_DOMAINS=${MIN_DOMAINS:-50000}

# Tải từng URL riêng biệt (stream, không lưu lớn vào biến)
for url in "${BLOCK_URLS[@]}"; do
  echo "⏳ Fetching: $url"

  DL_TMP=$(mktemp)
  if download_list "$url" "$DL_TMP"; then
    # Extract và đếm domains từ source này (stream từ file tạm)
    domain_count=$(extract_block_domains < "$DL_TMP" | tee -a "$BLOCK_TMP" | wc -l)
    if [ "$domain_count" -eq 0 ]; then
      echo "   ❌ Không có domain từ $url" | tee -a "$STATS_FILE"
      BLOCK_FAILED_COUNT=$((BLOCK_FAILED_COUNT + 1))
      rm -f "$DL_TMP"
      continue
    fi
    echo "   ✅ Success: $domain_count domains" | tee -a "$STATS_FILE"
    BLOCK_SUCCESS_COUNT=$((BLOCK_SUCCESS_COUNT + 1))
    TOTAL_BLOCK_DOMAINS=$((TOTAL_BLOCK_DOMAINS + domain_count))
  else
    curl_exit=$(cat "$LAST_CURL_EXIT" 2>/dev/null || echo "?")
    echo "   ❌ Failed ($url, curl exit $curl_exit)" | tee -a "$STATS_FILE"
    BLOCK_FAILED_COUNT=$((BLOCK_FAILED_COUNT + 1))
  fi
  rm -f "$DL_TMP"
done

echo ""
echo "─────────────────────────────────────────"
echo "📊 Blocklists Download Summary:"
echo "─────────────────��───────────────────────"
cat "$STATS_FILE"
echo "─────────────────────────────────────────"
echo "✅ Success: $BLOCK_SUCCESS_COUNT URLs"
echo "❌ Failed:  $BLOCK_FAILED_COUNT URLs"
echo "📈 Total domains extracted: $TOTAL_BLOCK_DOMAINS"
echo "─────────────────────────────────────────"

if [ "$BLOCK_FAILED_COUNT" -gt 0 ]; then
  echo ""
  echo "❌ $BLOCK_FAILED_COUNT/$TOTAL_BLOCK_URLS nguồn chặn thất bại. Giữ nguyên blocklist hiện tại." >&2
  exit 1
fi

if [ "$TOTAL_BLOCK_DOMAINS" -lt "$MIN_DOMAINS" ]; then
  echo ""
  echo "⚠️  ERROR: Chỉ trích xuất được $TOTAL_BLOCK_DOMAINS domain (< $MIN_DOMAINS)"
  echo "   Có thể tất cả nguồn đều timeout/fail."
  echo "   Giữ nguyên blocklist hiện tại." >&2
  exit 1
fi

echo ""
echo "🧹 Removing duplicates and sorting blocklists..."
# Use LC_ALL=C for consistent, faster sorting.
# Ghi ra file tạm: blocklist sẽ được trừ đi phần allowlist (xem bước "Chốt blocklist" ở cuối script).
LC_ALL=C sort -u "$BLOCK_TMP" -o "$BLOCK_TMP.sorted"

DEDUPED_BLOCK_COUNT=$(wc -l < "$BLOCK_TMP.sorted")
REMOVED=$((TOTAL_BLOCK_DOMAINS - DEDUPED_BLOCK_COUNT))

echo "📌 Sau khi khử trùng lặp: $DEDUPED_BLOCK_COUNT domain"
if [ "$REMOVED" -gt 0 ]; then
  echo "🔄 Removed $REMOVED duplicates"
fi
# ============================================================================
# Chốt blocklist: loại bỏ mọi domain có trong allowlist
#
# Edge function vốn đã ưu tiên allowlist khi tra cứu, nên bước này không đổi
# hành vi lọc — nó chỉ khiến dữ liệu tự nhất quán (một domain không thể vừa
# bị chặn vừa được mở) và giảm số phần tử phải nạp vào RAM của Worker.
# The tracked blocklist is only replaced after the minimum-count and
# percentage-drop guards pass.
# ============================================================================
echo ""
echo "🧹 Loại bỏ domain nằm trong allowlist khỏi blocklist..."
LC_ALL=C comm -23 "$BLOCK_TMP.sorted" "$ALLOW_TMP" > "$BLOCK_TMP"
rm -f "$BLOCK_TMP.sorted"

FINAL_BLOCK_COUNT=$(wc -l < "$BLOCK_TMP")
OVERLAP=$((DEDUPED_BLOCK_COUNT - FINAL_BLOCK_COUNT))

MAX_BLOCKLIST_DROP_PERCENT=${MAX_BLOCKLIST_DROP_PERCENT:-20}
MIN_FINAL_BLOCK_DOMAINS=${MIN_FINAL_BLOCK_DOMAINS:-$MIN_DOMAINS}

node scripts/check-rule-drop.mjs "$BLOCK_OUT" "$BLOCK_TMP" "$MAX_BLOCKLIST_DROP_PERCENT" "$MIN_FINAL_BLOCK_DOMAINS" "blocklist"

# The payload is sorted by LC_ALL=C and ends in a newline. Older readers skip
# this comment. The gateway verifies the digest before using binary search.
BLOCK_SHA256=$(sha256sum "$BLOCK_TMP" | cut -d ' ' -f 1)
{
  echo "# sorted-ascii-v1 $FINAL_BLOCK_COUNT $BLOCK_SHA256"
  cat "$BLOCK_TMP"
} > "$BLOCK_CANDIDATE"

if (( $(wc -c < "$BLOCK_CANDIDATE") > MAX_BLOCKLIST_BYTES )); then
  echo "Blocklist vượt chốt kích thước 25 MiB (MAX_BLOCKLIST_BYTES) — nguồn upstream có thể hỏng." >&2
  exit 1
fi

# Both candidates are ready; replace only now.
mv -f "$ALLOW_CANDIDATE" "$ALLOW_OUT"
mv -f "$BLOCK_CANDIDATE" "$BLOCK_OUT"

echo "✅ Done! Blocklist saved to $BLOCK_OUT"
echo "📌 Final count: $FINAL_BLOCK_COUNT unique domains"
if [ "$OVERLAP" -gt 0 ]; then
  echo "🔓 Gỡ chặn $OVERLAP domain vì có trong allowlist"
fi

# ============================================================================
# Final Summary
# ============================================================================
echo ""
echo "═════════════════════════════════════════"
echo "🎉 FINAL SUMMARY"
echo "═════════════════════════════════════════"
echo "Blocklists: $FINAL_BLOCK_COUNT unique domains"
echo "Allowlists: $ALLOW_COUNT unique domains"
echo "═════════════════════════════════════════"
