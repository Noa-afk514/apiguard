"""Unauthenticated operational, documentation, and sensitive path exposure checks."""

from __future__ import annotations

from urllib.parse import urljoin

import httpx

from apiguard.models import Finding, Severity, is_incomplete_http_status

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
        "/docs",
        "EXP-01",
        "Publicly Accessible Interactive API Documentation (`/docs`)",
        Severity.LOW,
        3.7,
        "Disable or authenticate `/docs` (Swagger UI / ReDoc) in production environments.",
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
        "/v2/swagger.json",
        "EXP-02",
        "Publicly Accessible OpenAPI / Swagger Specification (`/v2/swagger.json`)",
        Severity.LOW,
        3.7,
        "Disable public OpenAPI JSON endpoints in production environments.",
    ),
    (
        "/openapi.json",
        "EXP-02",
        "Publicly Accessible OpenAPI Specification (`/openapi.json`)",
        Severity.LOW,
        3.7,
        "Disable public OpenAPI JSON endpoints in production environments.",
    ),
    (
        "/v3/api-docs",
        "EXP-02",
        "Publicly Accessible OpenAPI Specification (`/v3/api-docs`)",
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
    (
        "/.env",
        "EXP-07",
        "Unauthenticated Environment Configuration File Exposed (`/.env`)",
        Severity.CRITICAL,
        9.1,
        "Block access to dotfiles in web server config and rotate any exposed secrets immediately.",
    ),
    (
        "/actuator/health",
        "EXP-08",
        "Unauthenticated Spring Actuator Endpoint Exposed (`/actuator/health`)",
        Severity.LOW,
        3.7,
        "Restrict Spring Boot Actuator endpoints to internal networks or require admin authentication.",
    ),
]

JSON_DOC_PATHS = {"/swagger.json", "/v2/swagger.json", "/openapi.json", "/v3/api-docs", "/actuator/health"}
UI_DOC_PATHS = {"/api-docs/", "/docs"}
DIR_PATHS = {"/ftp", "/encryptionkeys", "/support/logs"}


def _looks_like_spa_fallback(response: httpx.Response, path: str) -> bool:
    """Detect SPA HTML fallback pages so normal catch-all routes are not misflagged."""
    content_type = response.headers.get("content-type", "").lower()
    body_lower = response.text[:1500].lower()

    if path == "/metrics":
        return "text/html" in content_type
    if path in JSON_DOC_PATHS:
        return "json" not in content_type
    if path in DIR_PATHS:
        return "<app-root" in body_lower or (
            "listing directory" not in body_lower and "index of" not in body_lower
        )
    if path in UI_DOC_PATHS:
        return "swagger" not in body_lower and "openapi" not in body_lower and "redoc" not in body_lower
    if path == "/.env":
        if "text/html" in content_type or "<html" in body_lower or "<!doctype" in body_lower:
            return True
        return "=" not in response.text[:1000]
    return False


def check_operational_exposure(client: httpx.Client, base_url: str) -> list[Finding]:
    """Check common API documentation, metrics, dotfile, and operational directories."""
    findings: list[Finding] = []
    normalized_base = base_url.rstrip("/") + "/"

    for path, rule_id, title, severity, cvss, remediation in EXPOSED_PATHS:
        target = urljoin(normalized_base, path.lstrip("/"))
        try:
            response = client.get(target, follow_redirects=True)
        except httpx.HTTPError as exc:
            findings.append(
                Finding(
                    rule_id="EXP-ERR",
                    title=f"Exposure Probe Failed ({path})",
                    category="Connectivity",
                    severity=Severity.INFO,
                    cvss_score=0.0,
                    target=target,
                    evidence=str(exc),
                    remediation="Ensure target endpoint is reachable; partial exposure scans are marked incomplete.",
                )
            )
            continue

        if is_incomplete_http_status(response.status_code):
            findings.append(
                Finding(
                    rule_id="EXP-ERR",
                    title=f"Exposure Probe Incomplete (HTTP {response.status_code}) ({path})",
                    category="ExecutionError",
                    severity=Severity.INFO,
                    cvss_score=0.0,
                    target=target,
                    evidence=f"GET {target} returned HTTP {response.status_code} (rate-limited or server error).",
                    remediation="Resolve rate limiting or server errors (HTTP 429/5xx) and re-run the exposure scan.",
                )
            )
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
