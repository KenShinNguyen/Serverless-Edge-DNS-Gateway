#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source scripts/lib.sh

# Each rejected rule uses its own host, so accidentally accepting one fails the diff.
sample() {
  cat <<'FEEDS'
  Plain.Example
||ads.example^
||other.example
||path.example/ads/banner.png
||anchored.example^/advert
||port.example:8443
||modified.example^$third-party
||wild.example^*ads
exact.example##.ad
*.subdomains-only.example
/regexp[.]example/
https://url.example/index
@@||safe.example^
@@||restricted.example/cart
0.0.0.0  first.example second.example  # hosts aliases
::1 v6.example
192.0.2.1 remap.example
plain.example
FEEDS
}
expected=$(printf '%s\n' plain.example ads.example other.example first.example second.example v6.example)
diff -u <(printf '%s\n' "$expected") <(sample | extract_block_domains)
diff -u <(printf '%s\n' plain.example ads.example other.example safe.example first.example second.example v6.example) \
        <(sample | extract_any_domains)
echo "Whole-domain block and allow extraction OK"
