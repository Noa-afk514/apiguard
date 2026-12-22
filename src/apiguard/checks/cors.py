"""CORS policy configuration auditing."""

from __future__ import annotations

import httpx

from apiguard.models import Finding, Severity

PROBE_ORIGIN = "https://untrusted.example"


def check_cors_policy(client: httpx.Client, base_url: str) -> list[Finding]:
    """Check whether the server exposes wildcard CORS or reflects untrusted origins."""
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
        findings.append(
            Finding(
                rule_id="CORS-02",
                title="Permissive Wildcard CORS Policy (`Access-Control-Allow-Origin: *`)",
                category="A05:2021 Security Misconfiguration",
                severity=Severity.MEDIUM if acac == "true" else Severity.LOW,
                cvss_score=5.3 if acac == "true" else 3.7,
                target=target,
                evidence=f"Access-Control-Allow-Origin: * (Allow-Credentials: {acac or 'absent'})",
                remediation="Restrict `Access-Control-Allow-Origin` to explicit trusted frontend origins.",
            )
        )

    return findings
