"""No deployed endpoint means no successful production health check."""
from pathlib import Path
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import healthcheck
import doh_probe


class RequiredEndpoint(unittest.TestCase):
    def test_missing_endpoint_returns_configuration_failure_without_network(self):
        env = os.environ.copy()
        env.pop("HEALTHCHECK_ENDPOINT", None)
        script = Path(__file__).resolve().parents[1] / "scripts" / "healthcheck.py"
        result = subprocess.run(
            [sys.executable, str(script), "edge"], env=env, capture_output=True,
            text=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("HEALTHCHECK_ENDPOINT", result.stderr)

    def test_service_binding_controls_accept_no_data_without_opening_a_connection(self):
        with patch.object(healthcheck, "probe", return_value=(0, [], {})) as probe:
            healthcheck.check_service_bindings("https://edge.example/dns-query", "")
        self.assertEqual([entry.kwargs["qtype"] for entry in probe.call_args_list], [64, 65])

    def test_service_binding_controls_catch_filtered_qtype(self):
        with patch.object(healthcheck, "probe", side_effect=[(0, [], {}), (0, [], {"X-Blocked-Type": "65"})]):
            with self.assertRaisesRegex(ValueError, "type 65"):
                healthcheck.check_service_bindings("https://edge.example/dns-query", "")

    def test_probe_sends_requested_question_type(self):
        def reply(url, token, query):
            self.assertEqual(int.from_bytes(query[-4:-2], "big"), 65)
            return query[:2] + bytes([0x81, 0x80]) + query[4:], {}

        with patch.object(doh_probe, "request", side_effect=reply):
            self.assertEqual(doh_probe.probe("https://edge.example/dns-query", "example.org", qtype=65)[:2], (0, []))


if __name__ == "__main__":
    unittest.main()
