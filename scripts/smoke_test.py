"""Unauthenticated public deployment smoke checks.

Run after deployment:
    python -m scripts.smoke_test https://your-service.onrender.com
"""
from __future__ import annotations

import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def request(url: str, method: str = "GET", payload: dict | None = None):

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=30) as response:
            return (
                response.status,
                response.headers.get("Content-Type", ""),
                response.read(),
                {key.lower(): value for key, value in response.headers.items()},
            )
    except HTTPError as exc:
        return (
            exc.code,
            exc.headers.get("Content-Type", ""),
            exc.read(),
            {key.lower(): value for key, value in exc.headers.items()},
        )


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python -m scripts.smoke_test https://your-service.onrender.com")
        return 2

    base = sys.argv[1].rstrip("/")
    if not base.startswith("https://"):
        print("Use the public HTTPS service URL.")
        return 2

    checks = []

    try:
        status, content_type, body, headers = request(base + "/")
        homepage_ok = status == 200 and "text/html" in content_type
        checks.append(("homepage", homepage_ok))
        homepage_csp = headers.get("content-security-policy", "")
        checks.append((
            "homepage CSP blocks inline scripts",
            "script-src 'self'" in homepage_csp,
        ))

        status, content_type, body, headers = request(base + "/admin")
        admin_ok = status == 200 and "text/html" in content_type
        checks.append(("admin page served", admin_ok))
        admin_csp = headers.get("Content-Security-Policy", "")
        checks.append((
            "admin CSP blocks inline scripts",
            "script-src 'self'" in admin_csp,
        ))

        for asset in ("classifier.js", "admin.js"):
            asset_status, asset_type, _asset_body, _asset_headers = request(
                base + "/assets/" + asset
            )
            checks.append((
                f"{asset} served",
                asset_status == 200 and "javascript" in asset_type,
            ))

        status, _, body, _headers = request(base + "/openapi.json")
        checks.append(("API schema available", status == 200 and b'"/api/predict"' in body))

        status, _, body, _headers = request(base + "/api/health")
        health_ok = False
        if status == 200:
            try:
                health = json.loads(body)
                health_ok = health.get("status") == "ok" and health.get("model_loaded") is True and health.get("database") == "ok"
            except (ValueError, AttributeError):
                pass
        checks.append(("trained model ready", health_ok))

        status, _, _, _headers = request(base + "/api/stats")
        checks.append(("unverified stats request blocked", status == 401))

        status, _, _, _headers = request(base + "/api/admin/overview")
        checks.append(("unauthenticated admin request blocked", status == 401))

    except (URLError, TimeoutError, OSError) as exc:
        print(f"Could not reach service: {exc}")
        return 1

    for name, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {name}")

    failed = [name for name, passed in checks if not passed]
    if failed:
        print("Smoke checks failed: " + ", ".join(failed))
        return 1

    print("Public deployment smoke checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
