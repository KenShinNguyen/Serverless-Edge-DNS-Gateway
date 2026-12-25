"""Run the full updater in isolation with fake HTTP responses and a fixed clock."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class LastKnownGoodTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for path in ("update_lists.sh", "config.env", "scripts/lib.sh", "scripts/check-rule-drop.mjs",
                     "scripts/feed-report.mjs", "scripts/critical-domains.mjs"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / path, self.root / path)
        self.rules = self.root / "rules"
        sources = self.rules / "sources"
        sources.mkdir(parents=True)
        (sources / "block.txt").write_text("https://feeds/a\nhttps://feeds/b\n")
        (sources / "allow.txt").write_text("https://feeds/bank\n")
        (self.rules / "custom_allowlists.txt").write_text("safe.example\n")
        (self.rules / "critical_domains.txt").write_text("# comment\nwww.vital.example\n")
        self.feed("bank", "bank.example\n")
        self.feed("a", "ads.example\nsafe.example\nbank.example\n")
        self.feed("b", "tracker.example\n")
        self.executable("sleep", "exit 0")
        self.executable("date", 'echo "$NOW"')
        self.executable("curl", """
conditional=0
while [[ "$1" != -- ]]; do
  case "$1" in
    -o) shift; out=$1 ;;
    -z) conditional=1 ;;
  esac
  shift
done
file=${2##*/}
case "$(cat "$file")" in
  404) echo partial.example > "$out"; echo 404; exit 22 ;;
  304) [[ $conditional == 1 ]] || exit 22; echo 304 ;;
  *) cp "$file" "$out"; touch -d @100 "$out"; echo 200 ;;
esac
""")
        key = hashlib.sha256(b"https://feeds/a").hexdigest()
        self.cache = self.root / ".cache/feeds" / ("block-" + key)
        self.meta = self.cache.with_suffix(".meta")

    def executable(self, name, script):
        path = self.root / name
        path.write_text("#!/bin/bash\nset -eu\n" + script)
        path.chmod(0o755)

    def feed(self, name, data):
        (self.root / name).write_text(data)

    def update(self, seconds=0, ok=True, **extra):
        env = dict(os.environ, PATH=str(self.root) + ":" + os.environ["PATH"],
                   EDGE_GROUPS="block", ALLOW_GROUPS="allow", MIN_DOMAINS="1",
                   MIN_BANK_DOMAINS="1", NOW=str(1800000000 + seconds))
        env.update(extra)
        result = subprocess.run(["bash", "update_lists.sh"], cwd=self.root, env=env,
                                text=True, capture_output=True, timeout=20)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        return result.stdout

    def outputs(self):
        return [(self.rules / name).read_bytes() for name in ("blocklists.txt", "allowlists.txt")]

    def test_partial_outage_keeps_age_and_refreshes_other_sources(self):
        self.update()
        original = self.meta.read_bytes()
        self.feed("b", "new.example\n")
        for value in ["404", "", "<html>error</html>", "tiny.example\n"]:
            self.feed("a", value)
            self.assertIn("::warning::Last Known Good", self.update(86399))
            self.assertEqual(self.meta.read_bytes(), original)
            self.assertEqual(self.outputs()[0].splitlines()[1:], [b"ads.example", b"new.example"])
        previous = self.outputs()
        self.update(86400, ok=False)
        self.assertEqual(self.outputs(), previous)

    def test_304_renews_age_and_recovery_replaces_cache(self):
        self.update()
        self.feed("a", "304")
        self.assertIn("HTTP 304", self.update(80000))
        self.feed("a", "404")
        self.update(90000)
        self.feed("a", "fresh.example\nsafe.example\nbank.example\n")
        self.update(90001)
        self.assertIn(b"fresh.example", self.cache.read_bytes())

    def test_cold_cache_corruption_and_disabled_fallback(self):
        self.feed("a", "404")
        self.update(ok=False)
        self.assertFalse(self.cache.exists())
        self.feed("a", "ads.example\n")
        self.update()
        self.feed("a", "404")
        self.update(ok=False, LKG_MAX_AGE_HOURS="0")
        self.cache.write_text("wrong.example\n")
        self.update(ok=False)

    def test_failed_batch_does_not_promote_candidates(self):
        self.update()
        previous = self.outputs()
        original = self.cache.read_bytes()
        self.feed("a", "new.example\nsafe.example\nbank.example\n")
        self.update(10, ok=False, MIN_FINAL_BLOCK_DOMAINS="99")
        self.assertEqual(self.cache.read_bytes(), original)
        self.feed("a", "404")
        self.feed("b", "404")
        self.update(20, ok=False)
        self.feed("b", "tracker.example\n")
        self.feed("bank", "404")
        self.update(30, ok=False)
        self.assertEqual(self.outputs(), previous)

    def test_sudden_growth_keeps_the_last_good_feed_until_raised_by_hand(self):
        small = "".join(f"d{i}.example\n" for i in range(1500))
        self.feed("a", small)
        self.update()
        self.feed("a", small + "".join(f"new{i}.example\n" for i in range(1000)))
        output = self.update(10)
        self.assertIn("::warning::Last Known Good: https://feeds/a", output)
        self.assertIn("1500 -> 2500", output)
        self.assertNotIn(b"new1.example", self.outputs()[0])
        self.update(86400, ok=False)
        output = self.update(86400, MAX_FEED_GROWTH_PERCENT="100")
        self.assertIn("::warning::blocklist tăng", output)
        self.assertIn(b"new1.example", self.outputs()[0])

    def test_small_feeds_may_grow_freely(self):
        self.update()
        self.feed("b", "".join(f"new{i}.example\n" for i in range(900)))
        self.assertNotIn("Last Known Good: http", self.update(10))
        self.assertIn(b"new1.example", self.outputs()[0])

    def test_blocked_critical_domain_names_the_feed_and_changes_nothing(self):
        self.update()
        previous, cached = self.outputs(), self.cache.read_bytes()
        self.feed("a", "ads.example\nvital.example\nother.example\n")
        output = self.update(10, ok=False)
        self.assertIn('www.vital.example bị chặn bởi rule "vital.example" từ https://feeds/a', output)
        self.assertNotIn("https://feeds/b\n", output.split("::error::")[1])
        self.assertEqual((self.outputs(), self.cache.read_bytes()), (previous, cached))
        (self.rules / "custom_allowlists.txt").write_text("www.vital.example\n")
        self.update(20)

    def test_summary_shows_what_only_each_feed_blocks(self):
        # x.shared.example is covered by the parent rule in b, so only
        # ads.example is lost without a.
        self.feed("a", "ads.example\nboth.example\nx.shared.example\n")
        self.feed("b", "both.example\nshared.example\n")
        self.update()
        self.feed("b", "404")
        summary = self.root / "summary.md"
        self.update(10, GITHUB_STEP_SUMMARY=str(summary))
        text = summary.read_text()
        self.assertIn("| https://feeds/a | ✅ mới | 3 | 0.0% | 1 (33%) |", text)
        self.assertIn("| https://feeds/b | ⚠️ bản dự phòng | 2 | – | 1 (50%) |", text)
        self.feed("a", "404")
        self.update(86400, ok=False, GITHUB_STEP_SUMMARY=str(summary))
        self.assertIn("| https://feeds/b | ❌ lỗi | 0 |", summary.read_text())
