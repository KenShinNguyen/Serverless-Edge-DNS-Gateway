#!/usr/bin/env python3
"""Check the published Edge generation and the DNS policy on each route."""

import ipaddress
import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit

from doh_probe import probe, request


class DeploymentConfigurationError(ValueError):
    """A Pages setting that retrying the same deployment cannot change."""


def https_url(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Expected an HTTPS endpoint without credentials, query or fragment")
    return parts


def pages_health(base, token):
    try:
        try:
            body = request(base + "/health", token)[0]
        except HTTPError as error:
            if error.code != 503 or error.headers.get_content_type() != "application/json":
                raise
            body = error.read(65536)
        status = json.loads(body)
        if not isinstance(status, dict):
            raise ValueError("Pages /health returned an invalid JSON payload")
        return status
    except json.JSONDecodeError:
        raise ValueError("Pages /health did not return JSON; check the production URL and deployment") from None


def allowed(url, token, route="Pages"):
    rcode, ips, headers = probe(url, "google.com", token)
    if rcode == 2:
        # SERVFAIL usually means the upstream could not answer yet; retry instead of failing fast.
        raise ValueError(f"{route} control google.com: SERVFAIL (RCODE=2), upstream not answering")
    if rcode != 0 or not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips) or headers.get("X-Blocked"):
        raise DeploymentConfigurationError(
            f"{route} control google.com: DNS RCODE={rcode}, A records={len(ips)}, "
            f"edge_blocked={bool(headers.get('X-Blocked'))}"
        )


def check_service_bindings(url, token):
    # A conforming resolver may return NOERROR with zero records for these types.
    for qtype in (64, 65):
        rcode, _, headers = probe(url, "google.com", token, qtype=qtype)
        if rcode != 0 or headers.get("X-Blocked-Type"):
            raise ValueError(f"Edge control google.com: type {qtype}, RCODE={rcode}, "
                             f"edge_type_blocked={bool(headers.get('X-Blocked-Type'))}")


def served_blocklist_hash(status):
    """Return the /health field that hashes the same text this build produced.

    The R2 runtime reports the binary snapshot in blocklist_sha256 and the
    text blocklist it was compiled from in source_sha256. The legacy Pages
    runtime serves the text file itself, so blocklist_sha256 is the text hash.
    """
    if status.get("rules_source") == "r2":
        served = status.get("source_sha256")
        if not served:
            raise DeploymentConfigurationError(
                "Endpoint loads R2 rules but reports no source_sha256; republish the R2 snapshot"
            )
        return "source_sha256", served
    return "blocklist_sha256", status.get("blocklist_sha256")


def edge(base, token):
    with Path("rules/blocklists.txt").open() as file:
        fields = file.readline(128).split()
    if len(fields) != 4 or fields[1] != "sorted-ascii-v1":
        raise ValueError("Missing generated blocklist hash")
    status = pages_health(base, token)
    served_field, served = served_blocklist_hash(status)
    if not status.get("ready"):
        raise ValueError("Endpoint is not ready")
    if served != fields[-1]:
        raise ValueError(
            f"Endpoint (runtime={status.get('runtime')}, rules_source={status.get('rules_source')}, "
            f"version={status.get('version')}) serves {served_field}={str(served)[:12]}, "
            f"expected {fields[-1][:12]} from this build; if HEALTHCHECK_ENDPOINT is deployed "
            "from another branch, point it at this branch's deployment"
        )
    rcode, _, headers = probe(base + "/dns-query", "doubleclick.net", token)
    if rcode != 3 or headers.get("X-Blocked") != "doubleclick.net":
        raise ValueError("Edge canary was not blocked")
    allowed(base + "/dns-query", token)
    check_service_bindings(base + "/dns-query", token)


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
    status = pages_health(base, token)
    if expect_r2:
        ready = status.get("ready") is True
        source = status.get("rules_source")
        if source not in ("r2", "text", "embedded-fallback"):
            source = "unknown"
        upstream = status.get("gateway_upstream_configured") is True
        enforced = status.get("gateway_required") is True
        print(
            f"Pages health: ready={str(ready).lower()}, rules_source={source}, "
            f"gateway_required={str(enforced).lower()}, "
            f"gateway_upstream_configured={str(upstream).lower()}",
            flush=True,
        )
        if source == "text":
            raise DeploymentConfigurationError("Pages is using text rules; check the Production RULES_BUCKET binding")
        if not upstream:
            raise DeploymentConfigurationError("Pages does not report a configured Gateway UPSTREAM_PRIMARY")
        if not ready or source != "r2":
            raise ValueError("Pages has not loaded a valid R2 rules snapshot")
    if status["gateway_required"] is not required:
        raise ValueError(f"Expected gateway_required={str(required).lower()} on Pages")
    return direct


def gateway(base, token, *, required=True, expect_r2=False):
    direct = gateway_configuration(base, token, required=required, expect_r2=expect_r2)
    gateway_canary(direct, "", "Gateway direct")
    gateway_canary(base + "/dns-query", token, "Pages")


def gateway_canary(url, token, route="Pages"):
    domain = os.environ["GATEWAY_CANARY_DOMAIN"].lower().rstrip(".")
    allowed(url, token, route)
    rcode, ips, headers = probe(url, domain, token)
    if rcode != 0 or ips != ["0.0.0.0"] or headers.get("X-Blocked") or headers.get("X-Blocked-Private"):
        raise ValueError("Gateway canary did not return the policy block response")



def main():
    mode, = sys.argv[1:]
    base = os.environ.get("HEALTHCHECK_ENDPOINT", "").rstrip("/")
    if not base and mode == "edge":
        print("Cannot verify Edge: set HEALTHCHECK_ENDPOINT", file=sys.stderr)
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
        raise ValueError("HEALTHCHECK_ENDPOINT must be the Pages origin, without a path")
    token = os.environ.get("DOH_ACCESS_TOKEN") or os.environ.get("DOH_TOKEN", "")
    check = {
        "edge": edge,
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
            route = "Pages /health" if target.path == "/health" else (
                "Pages /dns-query" if endpoint and target.hostname == endpoint.hostname else "Gateway /dns-query"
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
