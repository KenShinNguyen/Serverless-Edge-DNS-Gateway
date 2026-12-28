"""Unit tests for scripts/healthcheck.py — request/probe are stubbed."""
import io
import json
import os
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError

import healthcheck


def headers(content_type, **extra):
    msg = Message()
    msg["Content-Type"] = content_type
    for key, value in extra.items():
        msg[key] = value
    return msg


def json_reply(payload):
    return json.dumps(payload).encode(), headers("application/json")


class DeployHealthTest(unittest.TestCase):
    base = "https://worker.example"
    version = "a" * 40
    ready = {"ready": True, "runtime": "worker", "version": version, "rules_source": "r2"}

    def test_rollout_waits_for_exact_version_then_probes_both_routes(self):
        settings = {"GITHUB_SHA": self.version, "HEALTHCHECK_ENDPOINT": self.base, "DOH_ACCESS_TOKEN": "test"}
        with mock.patch.dict(os.environ, settings, clear=True), \
             mock.patch.object(sys, "argv", ["healthcheck.py", "deploy"]), \
             mock.patch.object(healthcheck, "dashboard_probe") as dashboard, \
             mock.patch.object(healthcheck.time, "sleep") as sleep, \
             mock.patch.object(healthcheck, "worker_health", side_effect=[
                 {**self.ready, "version": "b" * 40}, self.ready]), \
             mock.patch.object(healthcheck, "probe", side_effect=[
                 (3, [], {"X-Blocked": "doubleclick.net"}), (0, ["8.8.8.8"], {})]) as probe, \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(healthcheck.main(), 0)
            dashboard.assert_called_once_with(self.base, "test")
            sleep.assert_called_once_with(20)
            self.assertEqual(probe.call_args_list, [
                mock.call(self.base + "/dns-query", "doubleclick.net", "test"),
                mock.call(self.base + "/dns-query", "google.com", "test"),
            ])

    def test_dashboard_checks_both_token_states_and_cache_policy(self):
        page = (b'<script src="/dashboard.js"></script>', headers("text/html"))
        denied = HTTPError(self.base + "/metrics", 401, "x", headers("text/plain"), io.BytesIO(b""))
        body, hdr = json_reply({"scope": "isolate", "series": [{}] * 15})
        with mock.patch.object(healthcheck, "request", side_effect=[page, (body, hdr)]):
            with self.assertRaisesRegex(healthcheck.DeploymentConfigurationError, "anonymous"):
                healthcheck.dashboard_probe(self.base, "token")
        with mock.patch.object(healthcheck, "request", side_effect=[page, denied, (body, hdr)]):
            with self.assertRaisesRegex(ValueError, "uncached"):
                healthcheck.dashboard_probe(self.base, "token")
        hdr["Cache-Control"] = "private, no-store"
        with mock.patch.object(healthcheck, "request", side_effect=[page, denied, (body, hdr)]) as req:
            healthcheck.dashboard_probe(self.base, "token")
            self.assertEqual(req.call_args_list, [
                mock.call(self.base + "/dashboard"), mock.call(self.base + "/metrics"),
                mock.call(self.base + "/metrics?minutes=15", "token")])

    def test_wrong_runtime_or_missing_snapshot_cannot_pass(self):
        for change in ({"runtime": "pages"}, {"rules_source": "embedded-fallback"}, {"ready": False}):
            with self.subTest(change=change), mock.patch.dict(os.environ, GITHUB_SHA=self.version), \
                 mock.patch.object(healthcheck, "worker_health", return_value={**self.ready, **change}), \
                 mock.patch.object(healthcheck, "probe") as probe:
                with self.assertRaises(ValueError):
                    healthcheck.deployed_worker(self.base, "test")
                probe.assert_not_called()

    def test_unblocked_canary_fails_deployment_check(self):
        with mock.patch.dict(os.environ, GITHUB_SHA=self.version), \
             mock.patch.object(healthcheck, "worker_health", return_value=self.ready), \
             mock.patch.object(healthcheck, "probe", return_value=(0, ["8.8.8.8"], {})):
            with self.assertRaisesRegex(ValueError, "not blocked"):
                healthcheck.deployed_worker(self.base, "test")


class WorkerHealthTest(unittest.TestCase):
    def test_required_edge_without_endpoint_fails_before_probing(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(sys, "argv", ["healthcheck.py", "edge"]), \
             mock.patch.object(healthcheck, "request") as req, \
             mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(healthcheck.main(), 1)
            self.assertIn("HEALTHCHECK_ENDPOINT", err.getvalue())
            req.assert_not_called()

    def test_gateway_direct_does_not_require_worker_endpoint(self):
        direct = "https://abc.cloudflare-gateway.com/dns-query"
        env = {"GATEWAY_DOH_ENDPOINT": direct, "GATEWAY_CANARY_DOMAIN": "blocked.example"}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(sys, "argv", ["healthcheck.py", "gateway-direct"]), \
             mock.patch.object(healthcheck, "gateway_canary") as canary, \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(healthcheck.main(), 0)
            canary.assert_called_once_with(direct, "", "Gateway direct")

    def test_old_or_stale_snapshot_warns_without_failing_readiness(self):
        payload = {"ready": True, "snapshot_overdue": True, "rules_status": "stale"}
        with mock.patch.object(healthcheck, "request", return_value=json_reply(payload)), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(healthcheck.worker_health("https://w.example", "t"), payload)
            self.assertEqual(output.getvalue().count("::warning::"), 2)

    def test_returns_json_payload(self):
        with mock.patch.object(healthcheck, "request", return_value=json_reply({"ready": True})):
            self.assertEqual(healthcheck.worker_health("https://w.example", "t"), {"ready": True})

    def test_html_200_is_a_configuration_error(self):
        reply = (b"<!doctype html>", headers("text/html"))
        with mock.patch.object(healthcheck, "request", return_value=reply):
            with self.assertRaises(healthcheck.DeploymentConfigurationError):
                healthcheck.worker_health("https://w.example", "t")

    def test_503_json_is_read(self):
        error = HTTPError("https://w.example/health", 503, "x", headers("application/json"),
                          io.BytesIO(b'{"ready": false}'))
        with mock.patch.object(healthcheck, "request", side_effect=error):
            self.assertEqual(healthcheck.worker_health("https://w.example", "t"), {"ready": False})

    def test_other_http_errors_propagate(self):
        error = HTTPError("https://w.example/health", 401, "x", headers("text/plain"), io.BytesIO(b""))
        with mock.patch.object(healthcheck, "request", side_effect=error):
            with self.assertRaises(HTTPError):
                healthcheck.worker_health("https://w.example", "t")

    def test_non_object_json_is_rejected(self):
        with mock.patch.object(healthcheck, "request", return_value=(b"[1]", headers("application/json"))):
            with self.assertRaises(ValueError):
                healthcheck.worker_health("https://w.example", "t")


class AllowedTest(unittest.TestCase):
    def test_public_answer_passes(self):
        with mock.patch.object(healthcheck, "probe", return_value=(0, ["142.250.1.1"], headers("application/dns-message"))):
            healthcheck.allowed("https://w.example/dns-query", "t")

    def test_servfail_is_retryable(self):
        with mock.patch.object(healthcheck, "probe", return_value=(2, [], headers("application/dns-message"))):
            with self.assertRaises(ValueError) as ctx:
                healthcheck.allowed("https://w.example/dns-query", "t")
        self.assertNotIsInstance(ctx.exception, healthcheck.DeploymentConfigurationError)

    def test_blocked_or_private_answer_is_a_configuration_error(self):
        for reply in [(3, [], headers("application/dns-message")),
                      (0, ["0.0.0.0"], headers("application/dns-message")),
                      (0, ["1.1.1.1"], headers("application/dns-message", **{"X-Blocked": "google.com"}))]:
            with mock.patch.object(healthcheck, "probe", return_value=reply):
                with self.assertRaises(healthcheck.DeploymentConfigurationError):
                    healthcheck.allowed("https://w.example/dns-query", "t")


class EdgeTest(unittest.TestCase):
    SHA = "a" * 64

    def setUp(self):
        self.cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        Path("rules").mkdir()
        Path("dist/rules").mkdir(parents=True)
        Path("dist/rules/latest.json").write_text(json.dumps({
            "sha256": "c" * 64, "sourceSha256": self.SHA
        }))
        Path("rules/blocklists.txt").write_text(f"# sorted-ascii-v1 2 {self.SHA}\nads.example\n")

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def probe(self, url, domain, token):
        if domain == "doubleclick.net":
            return 3, [], headers("application/dns-message", **{"X-Blocked": "doubleclick.net"})
        return 0, ["142.250.1.1"], headers("application/dns-message")

    def test_passes_when_served_hash_matches(self):
        status = {"ready": True, "source_sha256": self.SHA, "blocklist_sha256": "c" * 64, "version": "abc", "runtime": "worker"}
        with mock.patch.object(healthcheck, "worker_health", return_value=status), \
             mock.patch.object(healthcheck, "probe", side_effect=self.probe), \
             mock.patch("builtins.print"):
            healthcheck.edge("https://w.example", "t")

    def test_stale_snapshot_is_retryable(self):
        status = {"ready": True, "source_sha256": "b" * 64}
        with mock.patch.object(healthcheck, "worker_health", return_value=status), mock.patch("builtins.print"):
            with self.assertRaisesRegex(ValueError, "serving blocklist"):
                healthcheck.edge("https://w.example", "t")

    def test_not_ready_reports_why(self):
        status = {
            "ready": False, "rules_status": "uninitialized", "last_reload_error": None,
            "rules_shards_loaded": None, "gateway_upstream_configured": True,
            "rules_cache": {"hits": 0, "misses": 2, "read_errors": 0, "write_errors": 0},
        }
        with mock.patch.object(healthcheck, "worker_health", return_value=status), mock.patch("builtins.print"):
            with self.assertRaisesRegex(
                ValueError,
                r"^Worker is not ready \(rules_status=uninitialized, last_reload_error=None, "
                r"shards_loaded=None, gateway_upstream_configured=True, cache_hits=0, cache_misses=2,"
            ):
                healthcheck.edge("https://w.example", "t")

    def test_not_ready_without_diagnostic_fields_is_still_retryable(self):
        with mock.patch.object(healthcheck, "worker_health", return_value={"ready": False}), mock.patch("builtins.print"):
            with self.assertRaisesRegex(ValueError, "Worker is not ready") as caught:
                healthcheck.edge("https://w.example", "t")
        self.assertNotIsInstance(caught.exception, healthcheck.DeploymentConfigurationError)

    def test_missing_source_hash_is_a_configuration_error(self):
        with mock.patch.object(healthcheck, "worker_health", return_value={"ready": True}), mock.patch("builtins.print"):
            with self.assertRaises(healthcheck.DeploymentConfigurationError):
                healthcheck.edge("https://w.example", "t")

    def test_unblocked_canary_fails(self):
        status = {"ready": True, "source_sha256": self.SHA, "blocklist_sha256": "c" * 64}
        with mock.patch.object(healthcheck, "worker_health", return_value=status), \
             mock.patch.object(healthcheck, "probe", return_value=(0, ["1.1.1.1"], headers("application/dns-message"))), \
             mock.patch("builtins.print"):
            with self.assertRaisesRegex(ValueError, "canary"):
                healthcheck.edge("https://w.example", "t")


class PagesFallbackTest(EdgeTest):
    def run_check(self, status, canary="", probe=None):
        with mock.patch.dict(os.environ, {"GATEWAY_CANARY_DOMAIN": canary}), \
             mock.patch.object(healthcheck, "worker_health", return_value=status), \
             mock.patch.object(healthcheck, "probe", side_effect=probe or self.probe), \
             mock.patch("builtins.print"):
            healthcheck.pages_fallback("https://p.example", "t")

    def test_cold_pages_retries_until_r2_loads(self):
        with self.assertRaisesRegex(ValueError, "waiting for R2") as caught:
            self.run_check({"runtime": "pages", "rules_source": "embedded-fallback"})
        self.assertNotIsInstance(caught.exception, healthcheck.DeploymentConfigurationError)

    def test_standby_requires_gateway_policy_when_canary_is_configured(self):
        status = {"ready": True, "source_sha256": self.SHA, "blocklist_sha256": "c" * 64,
                  "runtime": "pages", "rules_source": "r2", "gateway_required": False}
        canary = "blocked.example"
        with self.assertRaisesRegex(healthcheck.DeploymentConfigurationError, "gateway_required"):
            self.run_check(status, canary)

        def probe(url, domain, token):
            self.assertEqual(url, "https://p.example/dns-query")
            if domain == canary:
                return 0, ["0.0.0.0"], {"X-Upstream": upstream}
            code, ips, hdr = self.probe(url, domain, token)
            hdr["X-Upstream"] = "Gateway"
            return code, ips, hdr

        status["gateway_required"] = True
        upstream = "Gateway-Fallback"
        self.run_check(status, canary, probe)
        upstream = "NextDNS-FailOpen"
        with self.assertRaisesRegex(ValueError, "Pages canary"):
            self.run_check(status, canary, probe)

    def test_passes_on_pages_with_r2(self):
        self.run_check({"ready": True, "source_sha256": self.SHA, "blocklist_sha256": "c" * 64, "runtime": "pages", "rules_source": "r2"})

    def test_stale_allowlist_on_pages_is_retryable(self):
        with self.assertRaisesRegex(ValueError, "binary SHA-256 mismatch"):
            self.run_check({"ready": True, "runtime": "pages", "rules_source": "r2",
                            "source_sha256": self.SHA, "blocklist_sha256": "d" * 64})

    def test_text_fallback_means_missing_bucket_binding(self):
        with self.assertRaisesRegex(healthcheck.DeploymentConfigurationError, "RULES_BUCKET"):
            self.run_check({"ready": True, "rules_source": "text"})

    def test_worker_endpoint_is_rejected(self):
        with self.assertRaisesRegex(healthcheck.DeploymentConfigurationError, "runtime=worker"):
            self.run_check({"ready": True, "source_sha256": self.SHA, "runtime": "worker", "rules_source": "r2"})

    def test_main_requires_pages_endpoint(self):
        with mock.patch.dict(os.environ, {"HEALTHCHECK_ENDPOINT": "https://w.example"}, clear=True), \
             mock.patch.object(sys, "argv", ["healthcheck.py", "pages"]), \
             mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(healthcheck.main(), 1)


class UrlTest(unittest.TestCase):
    def test_https_url_rejects_credentials_and_query(self):
        healthcheck.https_url("https://w.example")
        for bad in ["http://w.example", "https://u:p@w.example", "https://w.example?x=1", "https://w.example#f"]:
            with self.assertRaises(ValueError):
                healthcheck.https_url(bad)

    def test_gateway_endpoint_shape(self):
        with mock.patch.dict(os.environ, {"GATEWAY_DOH_ENDPOINT": "https://abc.cloudflare-gateway.com/dns-query"}):
            self.assertTrue(healthcheck.gateway_endpoint().endswith("/dns-query"))
        with mock.patch.dict(os.environ, {"GATEWAY_DOH_ENDPOINT": "https://dns.google/dns-query"}):
            with self.assertRaises(ValueError):
                healthcheck.gateway_endpoint()


class GatewayUpstreamTest(unittest.TestCase):
    """Fail-open answers correctly, so only X-Upstream can reveal it."""
    base = "https://worker.example"
    version = "a" * 40
    ready = {"ready": True, "runtime": "worker", "version": version, "rules_source": "r2",
             "gateway_required": True}

    def setUp(self):
        dashboard = mock.patch.object(healthcheck, "dashboard_probe")
        dashboard.start()
        self.addCleanup(dashboard.stop)

    @staticmethod
    def worker(upstream):
        extra = {"X-Upstream": upstream} if upstream else {}

        def probe(url, domain, token):
            if domain == "doubleclick.net":
                return 3, [], headers("application/dns-message", **{"X-Blocked": "doubleclick.net"})
            if domain == "blocked.example":
                return 0, ["0.0.0.0"], headers("application/dns-message", **extra)
            return 0, ["142.250.1.1"], headers("application/dns-message", **extra)
        return probe

    def test_deploy_rejects_fail_open_and_missing_header(self):
        for upstream in ("NextDNS-FailOpen", "Gateway-Failed", None):
            with self.subTest(upstream=upstream), mock.patch.dict(os.environ, GITHUB_SHA=self.version), \
                 mock.patch.object(healthcheck, "worker_health", return_value=self.ready), \
                 mock.patch.object(healthcheck, "probe", side_effect=self.worker(upstream)), \
                 mock.patch("builtins.print"):
                with self.assertRaisesRegex(ValueError, "failing open"):
                    healthcheck.deployed_worker(self.base, "t")

    def test_deploy_accepts_either_gateway_location(self):
        for upstream in ("Gateway", "Gateway-Fallback"):
            with self.subTest(upstream=upstream), mock.patch.dict(os.environ, GITHUB_SHA=self.version), \
                 mock.patch.object(healthcheck, "worker_health", return_value=self.ready), \
                 mock.patch.object(healthcheck, "probe", side_effect=self.worker(upstream)), \
                 mock.patch("builtins.print"):
                healthcheck.deployed_worker(self.base, "t")

    def test_without_gateway_mode_the_header_is_not_required(self):
        with mock.patch.dict(os.environ, GITHUB_SHA=self.version), \
             mock.patch.object(healthcheck, "worker_health", return_value={**self.ready, "gateway_required": False}), \
             mock.patch.object(healthcheck, "probe", side_effect=self.worker(None)), \
             mock.patch("builtins.print"):
            healthcheck.deployed_worker(self.base, "t")

    def test_worker_canary_blocked_by_fail_open_profile_does_not_pass(self):
        with mock.patch.dict(os.environ, GATEWAY_CANARY_DOMAIN="blocked.example"), \
             mock.patch.object(healthcheck, "probe", side_effect=self.worker("NextDNS-FailOpen")):
            with self.assertRaisesRegex(ValueError, "failing open"):
                healthcheck.gateway_canary(self.base + "/dns-query", "t", "Worker")

    def test_direct_gateway_canary_needs_no_header(self):
        with mock.patch.dict(os.environ, GATEWAY_CANARY_DOMAIN="blocked.example"), \
             mock.patch.object(healthcheck, "probe", side_effect=self.worker(None)):
            healthcheck.gateway_canary("https://abc.cloudflare-gateway.com/dns-query", "", "Gateway direct")
            with self.assertRaisesRegex(ValueError, "failing open"):
                healthcheck.gateway_canary(self.base + "/dns-query", "t", "Worker")


if __name__ == "__main__":
    unittest.main()
