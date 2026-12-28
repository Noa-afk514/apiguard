"""CORS policy configuration auditing."""

from __future__ import annotations

import httpx

from apiguard.models import Finding, Severity

PROBE_ORIGIN = "https://untrusted.example"


def check_cors_policy(client: httpx.Client, base_url: str) -> list[Finding]:
    """Check whether the server exposes wildcard CORS or reflects untrusted/null origins."""
    findings: list[Finding] = []
    try:
        response = client.get(base_url, headers={"Origin": PROBE_ORIGIN})
    except httpx.HTTPError as exc:
        return [
            Finding(
                rule_id="CORS-ERR",
                title="CORS Probe Failed Due to Connection Error",
                category="Connectivity",
                severity=Severity.INFO,
                cvss_score=0.0,
                target=base_url,
                evidence=str(exc),
                remediation="Verify the target URL is reachable before running the audit.",
            )
        ]

    acao = response.headers.get("access-control-allow-origin", "").strip()
    acac = response.headers.get("access-control-allow-credentials", "").strip().lower()
    target = str(response.url)

    if acao == PROBE_ORIGIN:
        severity = Severity.HIGH if acac == "true" else Severity.MEDIUM
        cvss = 8.1 if acac == "true" else 5.4
        findings.append(
            Finding(
                rule_id="CORS-01",
                title="Arbitrary Origin Reflected in Access-Control-Allow-Origin",
                category="A05:2021 Security Misconfiguration",
                severity=severity,
                cvss_score=cvss,
                target=target,
                evidence=f"Sent Origin: {PROBE_ORIGIN} -> ACAO: {acao}, ACAC: {acac or 'absent'}",
                remediation="Validate Origin against a strict allowlist of trusted origins; never reflect arbitrary Origin headers.",
            )
        )
    elif acao == "*":
        note = (
            " (Allow-Credentials: true also set; browsers block credentialed `*` reads, "
            "but uncredentialed cross-origin reads remain open)"
            if acac == "true"
            else " (Allow-Credentials: absent)"
        )
        findings.append(
            Finding(
                rule_id="CORS-02",
                title="Permissive Wildcard CORS Policy (`Access-Control-Allow-Origin: *`)",
                category="A05:2021 Security Misconfiguration",
                severity=Severity.LOW,
                cvss_score=3.7,
                target=target,
                evidence=f"Access-Control-Allow-Origin: *{note}",
                remediation="Restrict `Access-Control-Allow-Origin` to explicit trusted frontend origins.",
            )
        )

    # Probe Origin: null (exploitable via sandboxed iframes / local file origins)
    try:
        null_resp = client.get(base_url, headers={"Origin": "null"})
    except httpx.HTTPError:
        return findings

    null_acao = null_resp.headers.get("access-control-allow-origin", "").strip()
    null_acac = null_resp.headers.get("access-control-allow-credentials", "").strip().lower()
    if null_acao.lower() == "null":
        severity = Severity.HIGH if null_acac == "true" else Severity.MEDIUM
        cvss = 8.1 if null_acac == "true" else 5.4
        findings.append(
            Finding(
                rule_id="CORS-03",
                title="Permissive `Origin: null` Accepted in CORS Policy",
                category="A05:2021 Security Misconfiguration",
                severity=severity,
                cvss_score=cvss,
                target=str(null_resp.url),
                evidence=f"Sent Origin: null -> ACAO: {null_acao}, ACAC: {null_acac or 'absent'}",
                remediation="Reject `Origin: null` in CORS allowlists; sandboxed iframes can forge `null` origins.",
            )
        )

    return findings
