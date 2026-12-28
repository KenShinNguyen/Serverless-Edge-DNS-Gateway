#!/usr/bin/env python3
"""Check the final CGPS domain and list counts before calling write APIs."""

import json
import os
import re
import sys
from urllib.request import Request, urlopen

ITEMS_PER_LIST = 1000  # CGPS v1 chunk size
# Zero Trust Free: 300 lists x 1000 entries (the 300k quota CGPS defaults to).
ACCOUNT_LIST_LIMIT = 300
ACCOUNT_ITEM_LIMIT = ACCOUNT_LIST_LIMIT * ITEMS_PER_LIST


def positive_decimal(value):
    if not value.isascii() or not value.isdecimal() or int(value) <= 0:
        raise ValueError("Expected a positive decimal quota")
    return int(value)


def inventory():
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    if not re.fullmatch(r"[a-fA-F0-9]{32}", account):
        raise ValueError("Invalid Cloudflare account ID")
    token = os.environ["CLOUDFLARE_API_TOKEN"]
    if not token:
        raise ValueError("Missing Cloudflare API token")
    request = Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}/gateway/lists",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urlopen(request, timeout=30) as response:
        data = json.load(response)
    if not data["success"]:
        raise ValueError("Unable to read Gateway list inventory")
    lists = data["result"]
    info = data.get("result_info") or {}
    if info.get("total_count", len(lists)) > len(lists):
        raise ValueError("Gateway returned incomplete list inventory")
    managed = [entry for entry in lists if entry["name"].startswith("CGPS List")]
    for entry in managed:
        if (not re.fullmatch(r"CGPS List - Chunk [1-9][0-9]*", entry["name"])
                or entry["type"] != "DOMAIN"
                or type(entry.get("count")) is not int
                or not 0 <= entry["count"] <= ITEMS_PER_LIST):
            raise ValueError("Existing CGPS list is incompatible with the pinned uploader")
    return len(lists), len(managed), sum(entry["count"] for entry in managed)


def check_drop(count, previous):
    raw = os.getenv("GATEWAY_MAX_DROP_PERCENT") or "20"
    if not re.fullmatch(r"[0-9]{1,2}", raw):
        raise ValueError("Expected GATEWAY_MAX_DROP_PERCENT from 0 to 99")
    allowed = int(raw)
    if not previous:
        print("No existing CGPS domains for comparison (initial sync).")
        return
    print(f"Gateway domains: {previous} live, {count} proposed. Maximum drop: {allowed}%.")
    if 100 * (previous - count) > allowed * previous:
        sys.exit(f"Gateway domain count would drop by more than {allowed}% "
                 f"({previous} to {count}). Check threat feeds and allowlists before applying.")


def warn_usage(resource, used, limit):
    for threshold in (95, 90, 80):
        if used * 100 >= threshold * limit:
            print(f"::warning::Gateway {resource} quota at or above {threshold}% "
                  f"({used}/{limit}, {limit - used} remaining).")
            break


def main():
    count = positive_decimal(sys.argv[1])
    limit = min(positive_decimal(os.getenv("CLOUDFLARE_LIST_ITEM_LIMIT") or str(ACCOUNT_ITEM_LIMIT)), ACCOUNT_ITEM_LIMIT)
    needed = (count + ITEMS_PER_LIST - 1) // ITEMS_PER_LIST
    live = "--live" in sys.argv[2:]
    existing, managed, previous = inventory() if live else (0, 0, 0)
    free = max(0, ACCOUNT_LIST_LIMIT - existing)
    new_lists = max(0, needed - managed)
    print(
        f"Gateway preflight: {count}/{limit} domains; "
        f"{existing} existing account lists ({managed} reusable CGPS lists); "
        f"{needed} lists needed, {new_lists} new lists required, {free} new slots available",
        flush=True,
    )
    if count > limit:
        sys.exit(f"Gateway domain quota would be exceeded: {count} > {limit}")
    if new_lists > free:
        sys.exit(f"Gateway list quota would be exceeded: need {new_lists} new slots, have {free}")
    warn_usage("domain", count, limit)
    if live:
        # The uploader can reuse managed chunks. Other lists still occupy slots.
        warn_usage("list", existing + new_lists, ACCOUNT_LIST_LIMIT)
        check_drop(count, previous)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f"Gateway preflight failed: {error}")
