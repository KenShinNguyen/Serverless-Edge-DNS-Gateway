#!/usr/bin/env bash
set -euo pipefail

# Định nghĩa đường dẫn tương đối trong Github Workspace
DIR="rules"
BLOCK_OUT="./$DIR/blocklists.txt"
# custom_allowlists.txt do người dùng tự sửa (script chỉ ĐỌC).
# allowlists.txt là file sinh tự động = danh sách riêng + danh sách ngân hàng.
CUSTOM_ALLOW_FILE="./$DIR/custom_allowlists.txt"
ALLOW_OUT="./$DIR/allowlists.txt"
BANKS_URL="https://raw.githubusercontent.com/AdguardTeam/HttpsExclusions/master/exclusions/banks.txt"

# Tạo thư mục rules nếu chưa có
mkdir -p "./$DIR"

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
# Chuẩn hoá một dòng filter thành domain trần (adblock, hosts, plain domains).
#
# KHÔNG xử lý tiền tố "@@" ở đây: trong cú pháp AdBlock, "@@||example.com^" là
# rule NGOẠI LỆ ("đừng chặn example.com"). Nếu chỉ cắt bỏ "@@" rồi trộn chung,
# mọi domain mà tác giả filter cố ý mở chặn sẽ bị đẩy ngược vào blocklist.
# extract_block_domains loại bỏ các rule @@ trước khi chuẩn hoá.
# ============================================================================
normalize_domains() {
  awk '{
    if (/^[[:space:]]*$/ || /^[!#]/) next
    line = tolower($0)
    sub(/^\|\|?/, "", line)
    sub(/\^.*/, "", line)
    sub(/[#!].*/, "", line)
    sub(/\/.*/, "", line)
    sub(/:.*/, "", line)
    sub(/^[0-9.]+[[:space:]]+/, "", line)
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
    if (line ~ /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/ && !seen[line]++) print line
  }'
}

# Chỉ giữ những rule THỰC SỰ chặn cả domain — hợp lệ ở tầng DNS.
#
# normalize_domains cắt bỏ mọi thứ sau ^ # / :, nên nếu không lọc trước thì các
# rule dưới đây đều bị rút gọn thành một domain trần và biến thành lệnh chặn
# toàn bộ trang, dù ý nghĩa gốc hẹp hơn nhiều:
#
#   vnexpress.net##.box-quangcao       (ẩn phần tử)        → chặn cả vnexpress.net
#   vnexpress.net#@#.banner            (ngoại lệ cosmetic) → chặn cả vnexpress.net
#   ||vnexpress.net^$popup             (chỉ chặn popup)    → chặn cả vnexpress.net
#   ||shopee.vn^$third-party           (chỉ khi bên thứ 3) → chặn cả shopee.vn
#   ||ads.com^$script,domain=other.vn  (chỉ trên other.vn) → chặn cả ads.com
#
# List dành cho trình duyệt (ABPVN, AdGuard base) đầy rule kiểu này, nên bỏ qua
# chúng là bắt buộc. Đánh đổi: vài domain quảng cáo chỉ được khai báo kèm
# modifier sẽ lọt lưới — chấp nhận được, vì chặn nhầm một trang lớn gây hậu quả
# nặng hơn nhiều so với sót một domain quảng cáo.
DNS_INCOMPATIBLE='#[@?$%]?#|\$|^[[:space:]]*/'

# Từ một nguồn filter: lấy các domain BỊ CHẶN (bỏ rule ngoại lệ @@ và rule hẹp).
extract_block_domains() {
  { grep -vE "^[[:space:]]*@@|$DNS_INCOMPATIBLE" || true; } | normalize_domains
}

# Đọc nguồn allowlist: chấp nhận cả domain trần lẫn rule @@.
extract_any_domains() {
  { grep -vE "$DNS_INCOMPATIBLE" || true; } | sed 's/^[[:space:]]*@@//' | normalize_domains
}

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
  local ua="Serverless-Edge-DNS-Gateway/1.0 (+https://github.com/KenShinNguyen/Serverless-Edge-DNS-Gateway)"

  while [ $retry -lt $max_retries ]; do
    # tăng timeout và giữ --compressed và -L (đã có -S in -fsSL)
    if curl -fsSL --connect-timeout 30 --max-time 180 --compressed -A "$ua" -o "$output" "$url"; then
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

# Danh sách URLs blocklist (thêm/xóa URL tại đây). Có thể thêm mirror GitHub/raw.githubusercontent để dự phòng.
declare -a BLOCK_URLS=(
   "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
  # hostsVN — hai nguồn Việt Nam duy nhất còn lại sau khi gỡ ABPVN.
  # Đã kiểm chứng: cả hai ở định dạng hosts thuần, 0/5.738 dòng là rule cosmetic
  # hoặc rule có modifier, nên chúng KHÔNG dính lỗi chặn nhầm cả trang mà ABPVN
  # gây ra. threat/filter.txt còn là lớp chặn malware/phishing nhắm vào người
  # dùng Việt mà các list quốc tế phủ không tốt.
   "https://raw.githubusercontent.com/bigdargon/hostsVN/master/extensions/threat/filter.txt"
  "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt"
  "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/popupads-onlydomains.txt"
  "https://raw.githubusercontent.com/mullvad/dns-blocklists/main/output/doh/doh_privacy.txt"
)

# Tổng hợp allowlist: danh sách riêng + ngân hàng. Làm trước phần blocklist.
if [ ! -f "$CUSTOM_ALLOW_FILE" ]; then
  echo "❌ Không tìm thấy $CUSTOM_ALLOW_FILE" >&2
  exit 1
fi
echo "📥 Fetching bank allowlist: $BANKS_URL"
if ! download_list "$BANKS_URL" "$BANKS_TMP"; then
  echo "❌ Không tải được danh sách ngân hàng. Giữ nguyên hai danh sách." >&2
  exit 1
fi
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
MIN_FINAL_BLOCK_DOMAINS=${MIN_FINAL_BLOCK_DOMAINS:-50000}

node scripts/check-rule-drop.mjs "$BLOCK_OUT" "$BLOCK_TMP" "$MAX_BLOCKLIST_DROP_PERCENT" "$MIN_FINAL_BLOCK_DOMAINS" "blocklist"

# The payload is sorted by LC_ALL=C and ends in a newline. Older readers skip
# this comment. The gateway verifies the digest before using binary search.
BLOCK_SHA256=$(sha256sum "$BLOCK_TMP" | cut -d ' ' -f 1)
{
  echo "# sorted-ascii-v1 $FINAL_BLOCK_COUNT $BLOCK_SHA256"
  cat "$BLOCK_TMP"
} > "$BLOCK_CANDIDATE"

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
