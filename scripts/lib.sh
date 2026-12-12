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

# Chỉ chuyển quy tắc toàn tên miền sang DNS. Không bỏ phần path, port,
# modifier hoặc ký tự đại diện để biến ngoại lệ hẹp thành chặn/mở cả site.
extract_dns_domains() {
  LC_ALL=C awk -v allow="$1" '
    function domain(name, n, i, labels) {
      if (length(name) > 253 || name ~ /^[0-9.]+$/) return 0
      n = split(name, labels, /[.]/)
      if (n < 2) return 0
      for (i = 1; i <= n; i++)
        if (length(labels[i]) < 1 || length(labels[i]) > 63 ||
            labels[i] !~ /^[a-z0-9-]+$/ || labels[i] ~ /^-|-$/) return 0
      return 1
    }
    function emit(name) {
      sub(/[.]$/, "", name)
      if (domain(name) && !seen[name]++) print name
    }
    {
      line = tolower($0)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      if (!line || line ~ /^[!#]/) next
      # A comment is only a comment after whitespace; example.org##... is cosmetic.
      sub(/[[:space:]]+#.*/, "", line)
      if (line ~ /^@@/) {
        if (!allow) next
        sub(/^@@/, "", line)
      }
      # Các nguồn RPZ dùng owner và wildcard cho cùng một hậu tố.
      # Chỉ nhận chính sách chặn tên (NXDOMAIN/NODATA/drop), không biến
      # rpz-passthru, trigger theo IP/NS, hay CNAME chuyển hướng thành block.
      if (!allow && line ~ /[[:space:]]cname[[:space:]]/) {
        sub(/[[:space:]]+;.*/, "", line)
        n = split(line, fields, /[[:space:]]+/)
        if (n < 3 || fields[n-1] != "cname" ||
            fields[n] !~ /^([.]|[*][.]|rpz-drop[.])$/) next
        for (i = 2; i <= n-2; i++)
          if (fields[i] !~ /^(in|[0-9]+)$/) next
        owner = fields[1]
        sub(/^[*][.]/, "", owner)
        if (owner !~ /[.]rpz-[a-z-]+[.]?$/) emit(owner)
        next
      }
      # Only DNS sinkholes map host aliases to a block rule. Never promote
      # a URL-based rule or arbitrary address mapping to a site-wide block.
      n = split(line, fields, /[[:space:]]+/)
      if (n > 1) {
        if (fields[1] ~ /^(0[.]0[.]0[.]0|127[.]0[.]0[.]1|::|::1)$/)
          for (i = 2; i <= n; i++) emit(fields[i])
        next
      }
      if (sub(/^[|][|]/, "", line)) sub(/\^$/, "", line)
      emit(line)
    }
  '
}

extract_block_domains() { extract_dns_domains 0; }
extract_any_domains() { extract_dns_domains 1; }
