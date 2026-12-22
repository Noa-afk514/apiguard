"""Unauthenticated operational, documentation, and sensitive path exposure checks."""

from __future__ import annotations

from urllib.parse import urljoin

import httpx

from apiguard.models import Finding, Severity

EXPOSED_PATHS: list[tuple[str, str, str, Severity, float, str]] = [
    (
        "/api-docs/",
        "EXP-01",
        "Publicly Accessible API Documentation (Swagger UI)",
        Severity.LOW,
        3.7,
        "Restrict Swagger/OpenAPI endpoints to internal networks or authenticated engineers in production.",
    ),
    (
        "/swagger.json",
        "EXP-02",
        "Publicly Accessible OpenAPI / Swagger Specification",
        Severity.LOW,
        3.7,
        "Disable public OpenAPI JSON endpoints in production environments.",
    ),
    (
        "/metrics",
        "EXP-03",
        "Unauthenticated Prometheus Metrics Endpoint Exposed",
        Severity.MEDIUM,
        5.3,
        "Bind `/metrics` to an internal management interface or enforce authentication/IP allowlisting.",
    ),
    (
        "/ftp",
        "EXP-04",
        "Unauthenticated Sensitive File Directory Exposed (`/ftp`)",
        Severity.HIGH,
        7.5,
        "Disable directory indexing (`serveIndex`) and move operational/backup files outside the web root.",
    ),
    (
        "/encryptionkeys",
        "EXP-05",
        "Unauthenticated Encryption Keys Directory Exposed (`/encryptionkeys`)",
        Severity.HIGH,
        7.5,
        "Remove cryptographic key directories from web-accessible routes immediately.",
    ),
    (
        "/support/logs",
        "EXP-06",
        "Unauthenticated Application Logs Directory Exposed (`/support/logs`)",
        Severity.HIGH,
        7.5,
        "Store logs outside the web root and require admin authentication for log access.",
    ),
]


def _looks_like_spa_fallback(response: httpx.Response, path: str) -> bool:
    """Detect SPA HTML fallback pages so normal catch-all routes are not misflagged."""
    content_type = response.headers.get("content-type", "").lower()
    if path == "/metrics":
        return "text/html" in content_type
    if path == "/swagger.json":
        return "json" not in content_type
    if path in ("/ftp", "/encryptionkeys", "/support/logs"):
        body_lower = response.text[:1000].lower()
        return "<app-root" in body_lower or "listing directory" not in body_lower and "index of" not in body_lower
    if path == "/api-docs/":
        body_lower = response.text[:1500].lower()
        return "swagger" not in body_lower and "openapi" not in body_lower
    return False


def check_operational_exposure(client: httpx.Client, base_url: str) -> list[Finding]:
    """Check common API documentation, metrics, and sensitive operational directories."""
    findings: list[Finding] = []
    normalized_base = base_url.rstrip("/") + "/"

    for path, rule_id, title, severity, cvss, remediation in EXPOSED_PATHS:
        target = urljoin(normalized_base, path.lstrip("/"))
        try:
            response = client.get(target, follow_redirects=True)
        except httpx.HTTPError:
            continue

        if response.status_code != 200:
            continue
        if _looks_like_spa_fallback(response, path):
            continue

        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                category="A05:2021 Security Misconfiguration",
                severity=severity,
                cvss_score=cvss,
                target=target,
                evidence=(
                    f"GET {target} returned HTTP {response.status_code} "
                    f"({response.headers.get('content-type', 'unknown')}, {len(response.content)} bytes)."
                ),
                remediation=remediation,
            )
        )

    return findings
