#!/usr/bin/env python3
"""Check the published Edge generation and the DNS policy on each route."""

import ipaddress
import json
import os
import re
from pathlib import Path
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit

from doh_probe import probe, request


class DeploymentConfigurationError(ValueError):
    """A Worker setting that retrying the same deployment cannot change."""


def https_url(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Expected an HTTPS endpoint without credentials, query or fragment")
    return parts


def worker_health(base, token):
    try:
        try:
            body, headers = request(base + "/health", token)
            # 200 kèm HTML nghĩa là request rơi vào trang tĩnh chứ không vào Worker.
            if headers.get_content_type() != "application/json":
                raise DeploymentConfigurationError(
                    f"Worker /health returned {headers.get_content_type()}, expected application/json; "
                    "the route is not reaching the Worker"
                )
        except HTTPError as error:
            if error.code != 503 or error.headers.get_content_type() != "application/json":
                raise
            body = error.read(65536)
        status = json.loads(body)
        if not isinstance(status, dict):
            raise ValueError("Worker /health returned an invalid JSON payload")
        if status.get("snapshot_overdue") is True:
            print("::warning::R2 snapshot is at least 24 hours old. Check blocklist updates and R2 publishing.")
        if status.get("rules_status") == "stale":
            print("::warning::R2 refresh failed. Worker is serving the last verified snapshot.")
        return status
    except json.JSONDecodeError:
        raise ValueError("Worker /health did not return JSON; check the production URL and deployment") from None


def readiness(status):
    """Why a Worker is not ready, from fields /health already reports.

    uninitialized without a reload error: the snapshot did not load in time.
    ready with shards_loaded=0: the index loaded, but the rule shard did not.
    Otherwise last_reload_error names the R2 or snapshot failure.
    """
    cache = status.get("rules_cache")
    cache = cache if isinstance(cache, dict) else {}
    return ", ".join([
        f"rules_status={status.get('rules_status')}",
        f"last_reload_error={status.get('last_reload_error')}",
        f"shards_loaded={status.get('rules_shards_loaded')}",
        f"gateway_upstream_configured={status.get('gateway_upstream_configured')}",
        *(f"cache_{key}={cache.get(key)}" for key in ("hits", "misses", "read_errors", "write_errors")),
    ])


# Giá trị X-Upstream khi Worker thật sự trả lời bằng Gateway. Thiếu header, hoặc
# NextDNS-FailOpen, nghĩa là Gateway không trả lời được Worker: câu trả lời vẫn
# đúng nên mọi phép kiểm tra khác vẫn qua, và sự cố bị che mất.
GATEWAY_UPSTREAMS = {"Gateway", "Gateway-Fallback"}


def require_gateway_upstream(headers, route, probe_name):
    upstream = headers.get("X-Upstream")
    if upstream not in GATEWAY_UPSTREAMS:
        raise ValueError(
            f"{route} {probe_name}: answered by X-Upstream={upstream or 'missing'}, "
            "expected Gateway; the Worker is failing open"
        )


def allowed(url, token, route="Worker", *, gateway_required=False):
    rcode, ips, headers = probe(url, "google.com", token)
    if rcode == 2:
        # SERVFAIL usually means the upstream could not answer yet; retry instead of failing fast.
        raise ValueError(f"{route} control google.com: SERVFAIL (RCODE=2), upstream not answering")
    if rcode != 0 or not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips) or headers.get("X-Blocked"):
        raise DeploymentConfigurationError(
            f"{route} control google.com: DNS RCODE={rcode}, A records={len(ips)}, "
            f"edge_blocked={bool(headers.get('X-Blocked'))}"
        )
    if gateway_required:
        require_gateway_upstream(headers, route, "control google.com")


def edge(base, token, *, status=None):
    with Path("rules/blocklists.txt").open() as file:
        fields = file.readline(128).split()
    if len(fields) != 4 or fields[1] != "sorted-ascii-v1":
        raise ValueError("Missing generated blocklist hash")
    if status is None:
        status = worker_health(base, token)
    print(f"Worker health: runtime={status.get('runtime')}, version={status.get('version')}", flush=True)
    if not status["ready"]:
        raise ValueError(f"Worker is not ready ({readiness(status)})")
    # So với source_sha256, không phải blocklist_sha256.
    #
    # blocklist_sha256 là hash của artifact nhị phân trên R2; fields[-1] là hash
    # của file text vừa build. Hai thứ hash hai nội dung khác nhau nên phép so
    # cũ không bao giờ đúng được, kể cả khi hệ thống hoàn toàn khoẻ — và vì nó
    # raise ngay tại đây, hai phép kiểm tra hành vi bên dưới (canary bị chặn,
    # control phân giải được) không bao giờ chạy. Mất lớp kiểm tra thật để đổi
    # lấy một phép so vô nghĩa.
    served = status.get("source_sha256")
    if served is None:
        raise DeploymentConfigurationError(
            "Worker does not report source_sha256; republish the R2 snapshot so the manifest carries it"
        )
    if served != fields[-1]:
        raise ValueError(
            f"Worker is serving blocklist {served[:12]}…, expected {fields[-1][:12]}…"
        )
    # The source header covers only the blocklist. The compiled binary also
    # includes the allowlist, so compare its digest from the same health response.
    try:
        manifest = json.loads(Path("dist/rules/latest.json").read_text())
    except (OSError, ValueError) as error:
        raise DeploymentConfigurationError("Run npm run compile-rules before checking the snapshot") from error
    expected = manifest.get("sha256") if isinstance(manifest, dict) else None
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise DeploymentConfigurationError("Invalid binary digest in local manifest")
    if manifest.get("sourceSha256") != fields[-1]:
        raise DeploymentConfigurationError("Invalid or stale local manifest. Run npm run compile-rules")
    if status.get("blocklist_sha256") != expected:
        raise ValueError(f"Edge binary SHA-256 mismatch, expected {expected[:12]}…")
    edge_probes(base, token, gateway_required=status.get("gateway_required") is True)


def deployed_worker(base, token):
    # R2 publishing runs independently and can advance while code rolls out.
    expected = os.environ.get("GITHUB_SHA")
    if not expected:
        raise DeploymentConfigurationError("Missing GITHUB_SHA")
    status = worker_health(base, token)
    if status.get("runtime") != "worker" or status.get("version") != expected:
        raise ValueError(f"Waiting for Worker version {expected[:12]}")
    if status.get("ready") is not True or status.get("rules_source") != "r2":
        raise ValueError(f"Deployed Worker is not ready with R2 rules ({readiness(status)})")
    edge_probes(base, token, gateway_required=status.get("gateway_required") is True)
    print(f"Verified Worker version {expected[:12]} with R2 rules")
    dashboard_probe(base, token)


def dashboard_probe(base, token):
    page, headers = request(base + "/dashboard")
    if headers.get_content_type() != "text/html" or b'/dashboard.js' not in page:
        raise ValueError("Expected the DNS dashboard asset")
    try:
        request(base + "/metrics")
    except HTTPError as error:
        if error.code != 401:
            raise
    else:
        raise DeploymentConfigurationError("Metrics must reject anonymous requests")
    if token:
        body, headers = request(base + "/metrics?minutes=15", token)
        if headers.get_content_type() != "application/json" or "no-store" not in headers.get("Cache-Control", ""):
            raise ValueError("Expected uncached metrics JSON")
        data = json.loads(body)
        # The dashboard may reach another isolate. A zero count is valid.
        if (not isinstance(data, dict) or data.get("scope") != "isolate"
                or not isinstance(data.get("series"), list) or len(data["series"]) != 15):
            raise ValueError("Unexpected metrics scope or time window")
    print("Verified dashboard and metrics access policy")


def edge_probes(base, token, *, gateway_required=False):
    rcode, _, headers = probe(base + "/dns-query", "doubleclick.net", token)
    if rcode != 3 or headers.get("X-Blocked") != "doubleclick.net":
        raise ValueError("Edge canary was not blocked")
    allowed(base + "/dns-query", token, gateway_required=gateway_required)


def pages_fallback(base, token):
    status = worker_health(base, token)
    # A cold Pages isolate can briefly serve the embedded rules before R2 loads.
    if status.get("rules_source") == "embedded-fallback":
        raise ValueError(f"Pages waiting for R2 rules ({readiness(status)})")
    if status.get("rules_source") != "r2":
        raise DeploymentConfigurationError(
            f"Pages rules_source={status.get('rules_source')}, expected r2; check the Pages RULES_BUCKET binding"
        )
    if status.get("runtime") != "pages":
        raise DeploymentConfigurationError(
            f"PAGES_HEALTHCHECK_ENDPOINT reports runtime={status.get('runtime')}, expected pages"
        )
    check_gateway = bool(os.environ.get("GATEWAY_CANARY_DOMAIN", "").strip())
    if check_gateway and status.get("gateway_required") is not True:
        raise DeploymentConfigurationError("Expected gateway_required=true on standby Pages")
    edge(base, token, status=status)
    if check_gateway:
        check_policy_response(base + "/dns-query", token, "Pages")


def gateway_endpoint():
    direct = os.environ.get("GATEWAY_DOH_ENDPOINT", "")
    if not direct:
        raise ValueError("Missing Actions secret GATEWAY_DOH_ENDPOINT")
    parts = https_url(direct)
    if not parts.hostname.endswith(".cloudflare-gateway.com") or parts.path != "/dns-query":
        raise ValueError("Expected Gateway DNS location DoH URL")
    return direct


def gateway_configuration(base, token, *, required=True, expect_r2=False):
    direct = gateway_endpoint()
    status = worker_health(base, token)
    if expect_r2:
        ready = status.get("ready") is True
        source = status.get("rules_source")
        if source not in ("r2", "embedded-fallback"):
            source = "unknown"
        upstream = status.get("gateway_upstream_configured") is True
        enforced = status.get("gateway_required") is True
        print(
            f"Worker health: ready={str(ready).lower()}, rules_source={source}, "
            f"gateway_required={str(enforced).lower()}, "
            f"gateway_upstream_configured={str(upstream).lower()}",
            flush=True,
        )
        if not upstream:
            raise DeploymentConfigurationError("Worker does not report a configured Gateway UPSTREAM_PRIMARY")
        if not ready or source != "r2":
            raise ValueError(f"Worker has not loaded a valid R2 rules snapshot ({readiness(status)})")
    if status["gateway_required"] is not required:
        raise ValueError(f"Expected gateway_required={str(required).lower()} on the Worker")
    return direct


def gateway(base, token, *, required=True, expect_r2=False):
    direct = gateway_configuration(base, token, required=required, expect_r2=expect_r2)
    gateway_canary(direct, "", "Gateway direct")
    gateway_canary(base + "/dns-query", token, "Worker")


def gateway_canary(url, token, route="Worker"):
    # Gateway gọi thẳng không có X-Upstream; qua Worker thì phải có. Hồ sơ
    # NextDNS fail-open cũng có thể chặn canary bằng 0.0.0.0, nên chỉ riêng câu
    # trả lời không chứng minh được Gateway đã trả lời.
    allowed(url, token, route, gateway_required=route != "Gateway direct")
    check_policy_response(url, token, route)


def check_policy_response(url, token, route):
    domain = os.environ["GATEWAY_CANARY_DOMAIN"].lower().rstrip(".")
    rcode, ips, headers = probe(url, domain, token)
    if rcode != 0 or ips != ["0.0.0.0"] or headers.get("X-Blocked") or headers.get("X-Blocked-Private"):
        raise ValueError("Gateway canary did not return the policy block response")
    if route != "Gateway direct":
        require_gateway_upstream(headers, route, "canary")



def main():
    mode, = sys.argv[1:]
    endpoint_var = "PAGES_HEALTHCHECK_ENDPOINT" if mode == "pages" else "HEALTHCHECK_ENDPOINT"
    base = os.environ.get(endpoint_var, "").rstrip("/")
    if not base and mode in ("edge", "pages", "deploy"):
        print(f"Configuration error: Missing Actions variable {endpoint_var}", file=sys.stderr)
        return 1
    try:
        endpoint = https_url(base) if mode != "gateway-direct" else None
        if mode.startswith("gateway"):
            gateway_endpoint()
            if not mode.endswith("-config") and not os.environ.get("GATEWAY_CANARY_DOMAIN", "").strip():
                raise ValueError("Missing Actions variable GATEWAY_CANARY_DOMAIN")
    except ValueError as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 1
    if endpoint and endpoint.path:
        raise ValueError("HEALTHCHECK_ENDPOINT must be the Worker origin, without a path")
    token = os.environ.get("DOH_ACCESS_TOKEN") or os.environ.get("DOH_TOKEN", "")
    check = {
        "edge": edge,
        "deploy": deployed_worker,
        "pages": pages_fallback,
        "gateway": gateway,
        "gateway-r2": lambda url, auth: gateway(url, auth, expect_r2=True),
        "gateway-direct": lambda _url, _token: gateway_canary(gateway_endpoint(), "", "Gateway direct"),
        "gateway-config": gateway_configuration,
        "gateway-rollout": lambda url, auth: gateway(url, auth, required=False),
        "gateway-rollout-config": lambda url, auth: gateway_configuration(url, auth, required=False),
    }[mode]
    for attempt in range(1, 11):
        try:
            check(base, token)
            print(f"{mode} DoH health check passed")
            return 0
        except HTTPError as error:
            target = urlsplit(error.url)
            route = f"Worker {target.path}" if target.path in ("/health", "/dashboard", "/metrics") else (
                "Worker /dns-query" if endpoint and target.hostname == endpoint.hostname else "Gateway /dns-query"
            )
            print(f"Attempt {attempt}: {mode}: {route} returned HTTP {error.code}", flush=True)
            if 300 <= error.code < 500 and error.code not in (404, 408, 429):
                return 1
        except DeploymentConfigurationError as error:
            print(f"Configuration error: {error}", flush=True)
            return 1
        except ValueError as error:
            print(f"Attempt {attempt}: {error}", flush=True)
        except (OSError, KeyError) as error:
            print(f"Attempt {attempt}: {type(error).__name__}", flush=True)
        if attempt < 10:
            time.sleep(20)
    print(f"{mode}: still failing after 10 attempts", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
