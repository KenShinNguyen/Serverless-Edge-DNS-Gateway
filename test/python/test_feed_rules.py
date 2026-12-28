"""Exercise both DNS extractors on synthetic feed text, without downloading lists."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def extract(kind, rows):
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", 'source scripts/lib.sh; "$1"', "test",
         f"extract_{kind}_domains"],
        input="\n".join(rows) + "\n", text=True, cwd=ROOT, capture_output=True, check=True,
    )
    return result.stdout.splitlines()


class FeedTest(unittest.TestCase):
    def test_gateway_canary_cannot_hide_an_empty_filtered_list(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            folder = Path(directory)
            feed = folder / "feed"
            feed.write_text("allowed.example\n")
            for group in ("allowlist", "threat-intel"):
                (folder / f"{group}.txt").write_text(feed.as_uri() + "\n")
            env = {**os.environ, "SOURCES_DIR": folder.name, "CUSTOM_ALLOW_FILE": str(feed),
                   "ALLOW_GROUPS": "allowlist", "GATEWAY_GROUPS": "threat-intel",
                   "GATEWAY_CANARY_DOMAIN": "canary.example"}
            result = subprocess.run(["bash", "scripts/prepare_gateway.sh", directory], cwd=ROOT,
                                    env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("No usable Gateway domains", result.stderr)
            self.assertFalse((folder / "blocklist.txt").exists())

    def test_narrow_rules_never_become_domain_wide(self):
        rows = [
            "||shop.example/ads", "||shop.example:443", "||shop.example^/ad",
            "||shop.example^$popup", "shop.example#@#.banner", "shop.example##.ad",
            "example.org/path", "ad.example:8080", "example.org#fragment",
            "https://example.org/ad", "||*.ad.example^", "192.0.2.1 host.example",
        ]
        self.assertEqual(extract("block", rows), [])
        self.assertEqual(extract("any", rows + ["@@||bank.example/pay"]), [])

    def test_allowlist_and_hosts(self):
        rows = ["@@||bank.example^", "||AD.example^", "ad.example.",
                "127.0.0.1 first.example second.example # ignored.example",
                "::1 ipv6.example", "local.example # comment", "1.2.3.4"]
        expected = ["ad.example", "first.example", "second.example", "ipv6.example", "local.example"]
        self.assertEqual(extract("block", rows), expected)
        self.assertEqual(extract("any", rows), ["bank.example", *expected])

    def test_rpz_domain_owners_only(self):
        rows = ["! comment", "*.rpz.example CNAME .", "rpz.example CNAME .",
                "ttl.example 60 IN CNAME . ; note", "data.example IN CNAME *.",
                "pass.example CNAME rpz-passthru.", "other.example CNAME target.example.",
                "trigger.example.rpz-nsdname CNAME .", "24.0.2.0.192.rpz-ip. CNAME ."]
        self.assertEqual(extract("block", rows), ["rpz.example", "ttl.example", "data.example"])
