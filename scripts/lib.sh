#!/usr/bin/env bash

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$REPO_ROOT/config.env"

list_group_urls() {
  local group file
  for group in "$@"; do
    [[ "$group" =~ ^[a-z0-9-]+$ ]] || return 1
    file="$REPO_ROOT/$SOURCES_DIR/$group.txt"
    [[ -r "$file" ]] || { echo "Missing source group: $group" >&2; return 1; }
  done

  for group in "$@"; do
    cat "$REPO_ROOT/$SOURCES_DIR/$group.txt" || return 1
    printf '\n'
  done | awk '
    { gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
    NF && !/^#/ && !seen[$0]++ { print }
  '
}

# ============================================================================
# Chuẩn hoá một dòng filter thành domain trần (adblock, hosts, plain domains, RPZ).
#
# RPZ ("example.com CNAME ." / "*.example.com CNAME .") lấy tên owner. Edge và
# Gateway đều khớp theo hậu tố, nên "*.example.com" quy về "example.com" là
# đúng nghĩa. Owner dạng trigger (….rpz-ip, ….rpz-nsdname…) không phải domain.
#
# KHÔNG xử lý tiền tố "@@" ở đây: trong cú pháp AdBlock, "@@||example.com^" là
# rule NGOẠI LỆ ("đừng chặn example.com"). Nếu chỉ cắt bỏ "@@" rồi trộn chung,
# mọi domain mà tác giả filter cố ý mở chặn sẽ bị đẩy ngược vào blocklist.
# extract_block_domains loại bỏ các rule @@ trước khi chuẩn hoá.
# ============================================================================
normalize_domains() {
  awk '{
    if (/^[[:space:]]*$/ || /^[!#;]/) next
    line = tolower($0)
    if (line ~ /[[:space:]]cname[[:space:]]/) {
      sub(/[[:space:]].*/, "", line)
      sub(/^\*\./, "", line)
      if (line ~ /\.rpz-[a-z-]+$/) next
    }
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

# Từ một nguồn filter: lấy các domain BỊ CHẶN (bỏ rule ngoại lệ @@, ngoại lệ
# RPZ "CNAME rpz-passthru." và rule hẹp).
extract_block_domains() {
  { grep -viE "^[[:space:]]*@@|[[:space:]]cname[[:space:]]+rpz-passthru\.|$DNS_INCOMPATIBLE" || true; } | normalize_domains
}

# Đọc nguồn allowlist: chấp nhận cả domain trần lẫn rule @@.
extract_any_domains() {
  { grep -vE "$DNS_INCOMPATIBLE" || true; } | sed 's/^[[:space:]]*@@//' | normalize_domains
}

