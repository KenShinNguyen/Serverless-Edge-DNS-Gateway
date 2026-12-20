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
        for path in ("update_lists.sh", "config.env", "scripts/lib.sh", "scripts/check-rule-drop.mjs"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / path, self.root / path)
        self.rules = self.root / "rules"
        sources = self.rules / "sources"
        sources.mkdir(parents=True)
        (sources / "block.txt").write_text("https://feeds/a\nhttps://feeds/b\n")
        (sources / "allow.txt").write_text("https://feeds/bank\n")
        (self.rules / "custom_allowlists.txt").write_text("safe.example\n")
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
