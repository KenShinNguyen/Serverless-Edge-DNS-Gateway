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
FEED_STAGE=$(mktemp -d "$DOWNLOAD_CACHE/.pending.XXXXXXXX")
FEED_REPORT=$(mktemp -d)
MAX_BLOCKLIST_DROP_PERCENT=${MAX_BLOCKLIST_DROP_PERCENT:-20}
MAX_FEED_GROWTH_PERCENT=${MAX_FEED_GROWTH_PERCENT:-50}
# Nguồn nhỏ dao động mạnh theo tỷ lệ. Dưới mức này thì không coi là tăng đột biến.
MIN_FEED_GROWTH=1000
BANKS_TMP=$(mktemp)
ALLOW_CANDIDATE=$(mktemp "$DIR/.allowlists.XXXXXX")
BLOCK_CANDIDATE=$(mktemp "$DIR/.blocklists.XXXXXX")

# Cleanup khi script exit (không gọi exit trong trap)
trap 'rm -f "$BLOCK_TMP" "$BLOCK_TMP.sorted" "$ALLOW_TMP" "$STATS_FILE" "$BLOCK_CANDIDATE" "$BANKS_TMP" "$ALLOW_CANDIDATE"; rm -rf "$FEED_STAGE" "$FEED_REPORT"' EXIT

# ============================================================================
# Download list từ một URL với retries
# Keep Last-Modified for conditional requests, separate from verification time.
# Only promote staged entries after both generated lists pass their guards.
[[ "$LKG_MAX_AGE_HOURS" =~ ^(0|[1-9][0-9]{0,3})$ ]] || { echo "Invalid LKG_MAX_AGE_HOURS" >&2; exit 1; }
[[ "$MAX_BLOCKLIST_DROP_PERCENT" =~ ^([0-9]+)([.][0-9]+)?$ ]] || { echo "Invalid max_drop_percent" >&2; exit 1; }
[[ "$MAX_FEED_GROWTH_PERCENT" =~ ^([0-9]+)([.][0-9]+)?$ ]] || { echo "Invalid max_growth_percent" >&2; exit 1; }

download_list() {
  local url="$1" output="$2" cached="$3"
  local attempt status
  DOWNLOAD_ERROR="download failed"
  local -a conditional=()
  if [[ -n "$cached" && "$url" == https://* ]]; then
    conditional=(-z "$cached")
  fi
  for attempt in 1 2 3 4; do
    : > "$output" || return 1
    if status=$(curl -fsSL -R --connect-timeout 30 --max-time 180 --compressed \
        "${conditional[@]}" -A "Serverless-Edge-DNS-Gateway/1.0 (+https://github.com/KenShinNguyen/Serverless-Edge-DNS-Gateway)" \
        -w '%{http_code}' -o "$output" -- "$url"); then
      if [[ "$status" == 304 && -n "$cached" ]]; then
        cp -p "$cached" "$output" || return 1
        echo "   HTTP 304: dùng cache"
        return 0
      fi
      if [[ "$status" == 200 || ( "$status" == 000 && "$url" == file://* ) ]]; then
        [[ -s "$output" ]] || return 1
        return 0
      fi
      return 1
    else
      DOWNLOAD_ERROR="curl exit $?, HTTP ${status:-000}"
    fi
    if (( attempt < 4 )); then sleep "$((5 * attempt))"; fi
  done
  return 1
}

feed_key() { printf '%s' "$1" | sha256sum | cut -d ' ' -f 1; }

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
  key="allow-$(feed_key "$url")"
  cached=""
  if [[ -s "$DOWNLOAD_CACHE/$key" ]]; then cached="$DOWNLOAD_CACHE/$key"; fi
  download_list "$url" "$ALLOW_CANDIDATE" "$cached" || { echo "Allowlist failed: $url" >&2; exit 1; }
  cp -p "$ALLOW_CANDIDATE" "$FEED_STAGE/$key"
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
BLOCK_FALLBACK_COUNT=0
TOTAL_BLOCK_URLS=${#BLOCK_URLS[@]}

# MIN_DOMAINS có thể override bằng biến môi trường
MIN_DOMAINS=${MIN_DOMAINS:-50000}

# Tải từng URL riêng biệt (stream, không lưu lớn vào biến)
feed_index=0
for url in "${BLOCK_URLS[@]}"; do
  echo "⏳ Fetching: $url"
  feed_index=$((feed_index + 1))

  key="block-$(feed_key "$url")"
  cached="$DOWNLOAD_CACHE/$key"
  candidate="$FEED_STAGE/$key"
  prior=""
  previous_count=0
  verified=0
  if [[ -s "$cached" && -s "$cached.meta" ]] &&
     read -r timestamp digest count < "$cached.meta" &&
     [[ "$timestamp" =~ ^[1-9][0-9]{0,10}$ && "$count" =~ ^[1-9][0-9]{0,9}$ ]] &&
     [[ "$digest" == "$(sha256sum < "$cached" | cut -d ' ' -f 1)" ]]; then
    prior="$cached"
    previous_count=$count
    verified=$timestamp
  fi

  # A valid HTTP 304 confirms the cached bytes again. A fallback never does.
  domain_count=0
  feed_status=fresh
  if download_list "$url" "$candidate" "$prior"; then
    extract_block_domains < "$candidate" > "$FEED_STAGE/domains"
    domain_count=$(wc -l < "$FEED_STAGE/domains")
    reason="invalid, reduced or suddenly larger feed ($previous_count -> $domain_count)"
  else
    reason=$DOWNLOAD_ERROR
  fi
  if (( domain_count > 0 )) && awk -v old="$previous_count" -v new="$domain_count" \
      -v drop="$MAX_BLOCKLIST_DROP_PERCENT" -v growth="$MAX_FEED_GROWTH_PERCENT" -v min="$MIN_FEED_GROWTH" \
      'BEGIN { exit (new * 100 < old * (100 - drop) ||
                     (old > 0 && new - old >= min && new * 100 > old * (100 + growth))) }'; then
    digest=$(sha256sum < "$candidate" | cut -d ' ' -f 1)
    printf '%s %s %s\n' "$(date +%s)" "$digest" "$domain_count" > "$candidate.meta"
    echo "   ✅ Success: $domain_count domains" | tee -a "$STATS_FILE"
    BLOCK_SUCCESS_COUNT=$((BLOCK_SUCCESS_COUNT + 1))
  else
    rm -f "$candidate"
    age=$(( $(date +%s) - verified ))
    if [[ -z "$prior" ]] || (( age < 0 || age >= LKG_MAX_AGE_HOURS * 3600 )); then
      echo "   ❌ $url: $reason, no usable last known good feed" | tee -a "$STATS_FILE"
      BLOCK_FAILED_COUNT=$((BLOCK_FAILED_COUNT + 1))
      printf '%s\tfailed\t%s\n' "$url" "$previous_count" >> "$FEED_REPORT/feeds.tsv"
      continue
    fi
    extract_block_domains < "$prior" > "$FEED_STAGE/domains"
    domain_count=$(wc -l < "$FEED_STAGE/domains")
    if (( domain_count != previous_count )); then
      echo "Cached domain count mismatch: $url" >&2
      exit 1
    fi
    echo "::warning::Last Known Good: $url ($reason, age=${age}s, $domain_count domains)"
    feed_status=cached
    BLOCK_FALLBACK_COUNT=$((BLOCK_FALLBACK_COUNT + 1))
  fi
  cat "$FEED_STAGE/domains" >> "$BLOCK_TMP"
  mv "$FEED_STAGE/domains" "$FEED_REPORT/$feed_index.domains"
  printf '%s\t%s\t%s\n' "$url" "$feed_status" "$previous_count" >> "$FEED_REPORT/feeds.tsv"
  TOTAL_BLOCK_DOMAINS=$((TOTAL_BLOCK_DOMAINS + domain_count))
done

echo ""
echo "─────────────────────────────────────────"
echo "📊 Blocklists Download Summary:"
echo "─────────────────────────────────────────"
cat "$STATS_FILE"
echo "─────────────────────────────────────────"
echo "✅ Success: $BLOCK_SUCCESS_COUNT URLs"
echo "Last Known Good: $BLOCK_FALLBACK_COUNT URLs"
echo "❌ Failed:  $BLOCK_FAILED_COUNT URLs"
echo "📈 Total domains extracted: $TOTAL_BLOCK_DOMAINS"
echo "─────────────────────────────────────────"

# Dừng tại đây nếu một nguồn chặn domain quan trọng: chưa file nào bị thay.
node scripts/feed-report.mjs "$FEED_REPORT" "$ALLOW_TMP"

if (( BLOCK_FAILED_COUNT > 0 || BLOCK_SUCCESS_COUNT == 0 )); then
  echo ""
  echo "❌ Không đủ nguồn hợp lệ ($BLOCK_FAILED_COUNT lỗi, $BLOCK_FALLBACK_COUNT dự phòng trên $TOTAL_BLOCK_URLS). Giữ nguyên blocklist hiện tại." >&2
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

for entry in "$FEED_STAGE"/allow-* "$FEED_STAGE"/block-*; do
  mv -f "$entry" "$DOWNLOAD_CACHE/"
done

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
