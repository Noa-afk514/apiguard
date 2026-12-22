"""HTTP security header, cookie flag, and server banner checks."""

from __future__ import annotations

import httpx

from apiguard.models import Finding, Severity

REQUIRED_HEADERS: list[tuple[str, str, str, Severity, float, str]] = [
    (
        "HDR-01",
        "content-security-policy",
        "Missing Content-Security-Policy (CSP) Header",
        Severity.MEDIUM,
        5.4,
        "Configure a strict Content-Security-Policy header restricting script-src and object-src.",
    ),
    (
        "HDR-02",
        "x-content-type-options",
        "Missing X-Content-Type-Options Header",
        Severity.LOW,
        3.7,
        "Set `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing.",
    ),
    (
        "HDR-03",
        "x-frame-options",
        "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        Severity.LOW,
        3.7,
        "Set `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
    ),
    (
        "HDR-04",
        "referrer-policy",
        "Missing Referrer-Policy Header",
        Severity.INFO,
        0.0,
        "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
    ),
]

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-recruiting")


def _check_cookies(headers: httpx.Headers, target_url: str, is_https: bool) -> list[Finding]:
    """Inspect Set-Cookie headers for missing security flags."""
    findings: list[Finding] = []
    for raw_cookie in headers.get_list("set-cookie"):
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        lower = raw_cookie.lower()
        missing: list[str] = []
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if is_https and "secure" not in lower:
            missing.append("Secure")
        if "samesite" not in lower:
            missing.append("SameSite")

        if missing:
            findings.append(
                Finding(
                    rule_id="COOKIE-01",
                    title=f"Insecure Cookie Attributes on '{cookie_name}'",
                    category="A05:2021 Security Misconfiguration",
                    severity=Severity.MEDIUM,
                    cvss_score=5.3,
                    target=target_url,
                    evidence=f"Set-Cookie `{cookie_name}` missing flags: {', '.join(missing)}",
                    remediation="Set `HttpOnly`, `Secure` (over HTTPS), and `SameSite=Lax` or `Strict`.",
                )
            )
    return findings


def check_security_headers(response: httpx.Response) -> list[Finding]:
    """Audit an HTTP response for missing defensive headers, leaky banners, and cookie flags."""
    findings: list[Finding] = []
    headers = response.headers
    target_url = str(response.url)
    is_https = response.url.scheme == "https"

    for rule_id, header_name, title, severity, cvss, remediation in REQUIRED_HEADERS:
        if header_name == "x-frame-options":
            csp = headers.get("content-security-policy", "").lower()
            if "frame-ancestors" in csp:
                continue
        if header_name not in headers:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    category="A05:2021 Security Misconfiguration",
                    severity=severity,
                    cvss_score=cvss,
                    target=target_url,
                    evidence=f"Response from {target_url} omitted `{header_name}` header.",
                    remediation=remediation,
                )
            )

    if "strict-transport-security" not in headers:
        findings.append(
            Finding(
                rule_id="HDR-05",
                title="Missing Strict-Transport-Security (HSTS) Header",
                category="A05:2021 Security Misconfiguration",
                severity=Severity.MEDIUM if is_https else Severity.LOW,
                cvss_score=5.3 if is_https else 3.1,
                target=target_url,
                evidence=(
                    f"HSTS header absent on {target_url}"
                    + (" (served over plain HTTP)." if not is_https else ".")
                ),
                remediation="Enforce HTTPS and send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            )
        )

    for leaky_header in DISCLOSURE_HEADERS:
        if leaky_header in headers:
            findings.append(
                Finding(
                    rule_id="HDR-06",
                    title=f"Information Disclosure via `{leaky_header}` Header",
                    category="A05:2021 Security Misconfiguration",
                    severity=Severity.INFO,
                    cvss_score=0.0,
                    target=target_url,
                    evidence=f"{leaky_header}: {headers[leaky_header]}",
                    remediation=f"Remove or suppress the `{leaky_header}` response header in production.",
                )
            )

    findings.extend(_check_cookies(headers, target_url, is_https))
    return findings
