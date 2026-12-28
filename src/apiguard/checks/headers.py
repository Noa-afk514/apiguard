"""HTTP security header, cookie flag, and server banner checks."""

from __future__ import annotations

import re

import httpx

from apiguard.models import Finding, Severity

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-recruiting")
MIN_HSTS_MAX_AGE = 15_768_000  # 6 months in seconds
MAX_AGE_RE = re.compile(r"(?:^|[;\s])max-age\s*=\s*(\d+)", re.IGNORECASE)


def _parse_csp_directives(csp_value: str) -> dict[str, list[str]]:
    """Parse a Content-Security-Policy header into {directive: [tokens]}."""
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
        tokens = raw_part.strip().lower().split()
        if not tokens:
            continue
        directives[tokens[0]] = tokens[1:]
    return directives


def _has_strong_frame_ancestors(csp_value: str) -> bool:
    """Return True if CSP defines a non-wildcard frame-ancestors directive."""
    directives = _parse_csp_directives(csp_value)
    ancestors = directives.get("frame-ancestors")
    if not ancestors:
        return False
    return "*" not in ancestors


def _check_csp(headers: httpx.Headers, target_url: str) -> list[Finding]:
    """Check Content-Security-Policy presence and dangerous directive tokens."""
    raw_csp = headers.get("content-security-policy")
    if raw_csp is None or not raw_csp.strip():
        return [
            Finding(
                rule_id="HDR-01",
                title="Missing Content-Security-Policy (CSP) Header",
                category="A05:2021 Security Misconfiguration",
                severity=Severity.MEDIUM,
                cvss_score=5.4,
                target=target_url,
                evidence=f"Response from {target_url} omitted `content-security-policy` header.",
                remediation="Configure a strict Content-Security-Policy header restricting script-src and object-src.",
            )
        ]

    directives = _parse_csp_directives(raw_csp)
    weaknesses: list[str] = []
    for directive_name in ("default-src", "script-src"):
        tokens = directives.get(directive_name, [])
        for bad in ("*", "'unsafe-inline'", "'unsafe-eval'"):
            if bad in tokens:
                weaknesses.append(f"{directive_name} contains {bad}")

    if weaknesses:
        return [
            Finding(
                rule_id="HDR-01",
                title="Weak Content-Security-Policy (CSP) Directives",
                category="A05:2021 Security Misconfiguration",
                severity=Severity.MEDIUM,
                cvss_score=5.4,
                target=target_url,
                evidence=f"CSP has permissive directives ({'; '.join(weaknesses)}).",
                remediation="Remove `*`, `'unsafe-inline'`, and `'unsafe-eval'` from script/default CSP directives.",
            )
        ]
    return []


def _check_cookies(headers: httpx.Headers, target_url: str, is_https: bool) -> list[Finding]:
    """Inspect Set-Cookie attributes (not substrings in cookie names) for security flags."""
    findings: list[Finding] = []
    for raw_cookie in headers.get_list("set-cookie"):
        segments = [seg.strip() for seg in raw_cookie.split(";") if seg.strip()]
        if not segments:
            continue
        cookie_name = segments[0].split("=", 1)[0].strip()

        attr_names: set[str] = set()
        samesite_val = ""
        for attr in segments[1:]:
            if "=" in attr:
                k, v = attr.split("=", 1)
                key = k.strip().lower()
                attr_names.add(key)
                if key == "samesite":
                    samesite_val = v.strip().lower()
            else:
                attr_names.add(attr.lower())

        missing: list[str] = []
        if "httponly" not in attr_names:
            missing.append("HttpOnly")
        if (is_https or samesite_val == "none") and "secure" not in attr_names:
            missing.append("Secure")
        if "samesite" not in attr_names:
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
                    remediation="Set `HttpOnly`, `Secure` (over HTTPS / SameSite=None), and `SameSite=Lax` or `Strict`.",
                )
            )
    return findings


def check_security_headers(response: httpx.Response) -> list[Finding]:
    """Audit an HTTP response for missing/weak defensive headers, banners, and cookie flags."""
    findings: list[Finding] = []
    headers = response.headers
    target_url = str(response.url)
    is_https = response.url.scheme == "https"

    findings.extend(_check_csp(headers, target_url))

    xcto = headers.get("x-content-type-options")
    if xcto is None or xcto.strip().lower() != "nosniff":
        evidence = (
            f"Response from {target_url} omitted `x-content-type-options` header."
            if xcto is None
            else f"Invalid `x-content-type-options: {xcto}` (expected `nosniff`)."
        )
        findings.append(
            Finding(
                rule_id="HDR-02",
                title="Missing or Invalid X-Content-Type-Options Header",
                category="A05:2021 Security Misconfiguration",
                severity=Severity.LOW,
                cvss_score=3.7,
                target=target_url,
                evidence=evidence,
                remediation="Set `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing.",
            )
        )

    csp_val = headers.get("content-security-policy", "")
    if not _has_strong_frame_ancestors(csp_val):
        xfo = headers.get("x-frame-options")
        xfo_norm = xfo.strip().upper() if xfo is not None else ""
        if xfo is None or xfo_norm not in {"DENY", "SAMEORIGIN"}:
            evidence = (
                f"Response from {target_url} omitted `x-frame-options` header."
                if xfo is None
                else f"Weak/invalid `x-frame-options: {xfo}` (expected `DENY` or `SAMEORIGIN`)."
            )
            findings.append(
                Finding(
                    rule_id="HDR-03",
                    title="Missing or Weak Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                    category="A05:2021 Security Misconfiguration",
                    severity=Severity.LOW,
                    cvss_score=3.7,
                    target=target_url,
                    evidence=evidence,
                    remediation="Set `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
                )
            )

    if not headers.get("referrer-policy", "").strip():
        findings.append(
            Finding(
                rule_id="HDR-04",
                title="Missing Referrer-Policy Header",
                category="A05:2021 Security Misconfiguration",
                severity=Severity.INFO,
                cvss_score=0.0,
                target=target_url,
                evidence=f"Response from {target_url} omitted `referrer-policy` header.",
                remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
            )
        )

    hsts = headers.get("strict-transport-security")
    hsts_match = MAX_AGE_RE.search(hsts) if hsts else None
    hsts_max_age = int(hsts_match.group(1)) if hsts_match else None
    if hsts is None or hsts_max_age is None or hsts_max_age < MIN_HSTS_MAX_AGE:
        if hsts is None:
            hsts_evidence = (
                f"HSTS header absent on {target_url}"
                + (" (served over plain HTTP)." if not is_https else ".")
            )
            hsts_title = "Missing Strict-Transport-Security (HSTS) Header"
        else:
            hsts_evidence = f"Weak HSTS header `{hsts}` (max-age should be >= {MIN_HSTS_MAX_AGE} seconds)."
            hsts_title = "Weak Strict-Transport-Security (HSTS) Policy"
        findings.append(
            Finding(
                rule_id="HDR-05",
                title=hsts_title,
                category="A05:2021 Security Misconfiguration",
                severity=Severity.MEDIUM if is_https else Severity.LOW,
                cvss_score=5.3 if is_https else 3.1,
                target=target_url,
                evidence=hsts_evidence,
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
