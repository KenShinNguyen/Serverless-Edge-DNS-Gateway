"""Unit tests for scripts/gateway_quota.py — Cloudflare API is stubbed."""
import io
import json
import os
import unittest
from unittest import mock

import gateway_quota

ENV = {"CLOUDFLARE_ACCOUNT_ID": "a" * 32, "CLOUDFLARE_API_TOKEN": "tok"}


def api_reply(lists, total=None, success=True):
    payload = {"success": success, "result": lists, "result_info": {"total_count": len(lists) if total is None else total}}
    return io.BytesIO(json.dumps(payload).encode())


def chunk(n, count=1000):
    return {"name": f"CGPS List - Chunk {n}", "type": "DOMAIN", "count": count}


class PositiveDecimalTest(unittest.TestCase):
    def test_accepts_positive_integers_only(self):
        self.assertEqual(gateway_quota.positive_decimal("42"), 42)
        for bad in ["0", "-1", "1.5", "abc", "", "٣"]:
            with self.assertRaises(ValueError):
                gateway_quota.positive_decimal(bad)


class InventoryTest(unittest.TestCase):
    def run_inventory(self, reply):
        with mock.patch.dict(os.environ, ENV), mock.patch.object(gateway_quota, "urlopen", return_value=reply):
            return gateway_quota.inventory()

    def test_counts_all_and_managed_lists(self):
        lists = [chunk(1), chunk(2, 10), {"name": "My list", "type": "DOMAIN", "count": 3}]
        self.assertEqual(self.run_inventory(api_reply(lists)), (3, 2))

    def test_incomplete_inventory_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.run_inventory(api_reply([chunk(1)], total=5))

    def test_api_failure_is_rejected(self):
        with self.assertRaises(ValueError):
            self.run_inventory(api_reply([], success=False))

    def test_incompatible_cgps_list_is_rejected(self):
        for bad in [{"name": "CGPS List - Chunk x", "type": "DOMAIN", "count": 1},
                    {"name": "CGPS List - Chunk 1", "type": "IP", "count": 1},
                    chunk(1, count=1001)]:
            with self.assertRaisesRegex(ValueError, "incompatible"):
                self.run_inventory(api_reply([bad]))

    def test_invalid_account_id_is_rejected(self):
        with mock.patch.dict(os.environ, {**ENV, "CLOUDFLARE_ACCOUNT_ID": "nope"}):
            with self.assertRaises(ValueError):
                gateway_quota.inventory()


class MainTest(unittest.TestCase):
    def run_main(self, *args, env=None, live=(0, 0)):
        with mock.patch("sys.argv", ["gateway_quota.py", *args]), \
             mock.patch.dict(os.environ, {}), \
             mock.patch.object(gateway_quota, "inventory", return_value=live), \
             mock.patch("builtins.print"):
            os.environ.pop("CLOUDFLARE_LIST_ITEM_LIMIT", None)
            os.environ.update(env or {})
            gateway_quota.main()

    def test_within_quota_passes(self):
        self.run_main("299000")

    def test_domain_quota_exceeded_exits(self):
        with self.assertRaises(SystemExit):
            self.run_main("300001")

    def test_lower_configured_limit_applies(self):
        with self.assertRaises(SystemExit):
            self.run_main("5001", env={"CLOUDFLARE_LIST_ITEM_LIMIT": "5000"})

    def test_list_slots_exhausted_exits(self):
        # 250 foreign lists leave 50 slots; 60 lists needed, none reusable.
        with self.assertRaises(SystemExit):
            self.run_main("60000", "--live", live=(250, 0))

    def test_reusable_cgps_lists_count_toward_slots(self):
        self.run_main("60000", "--live", live=(290, 60))


if __name__ == "__main__":
    unittest.main()
