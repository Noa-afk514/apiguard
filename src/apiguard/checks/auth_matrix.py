"""Declarative role-based access-control (RBAC/BOLA) policy verifier."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx
import yaml

from apiguard.models import Finding, Severity


def load_policy_manifest(path: Path) -> dict[str, Any]:
    """Load an authorization policy YAML manifest from disk."""
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise TypeError("Policy manifest must be a YAML mapping")
    return data


def _build_auth_headers(role_cfg: dict[str, Any]) -> dict[str, str]:
    """Build request headers for a role definition in the policy manifest."""
    headers: dict[str, str] = {}
    if token := role_cfg.get("bearer_token"):
        headers["Authorization"] = f"Bearer {token}"
    for key, value in (role_cfg.get("headers") or {}).items():
        headers[str(key)] = str(value)
    return headers


def run_auth_matrix_checks(
    client: httpx.Client,
    base_url: str,
    policy: dict[str, Any],
) -> list[Finding]:
    """Verify endpoints enforce expected HTTP status codes across declared roles."""
    findings: list[Finding] = []
    roles: dict[str, dict[str, Any]] = policy.get("roles") or {"anonymous": {}}
    rules: list[dict[str, Any]] = policy.get("rules") or []
    normalized_base = base_url.rstrip("/") + "/"

    for idx, rule in enumerate(rules, start=1):
        method = str(rule.get("method", "GET")).upper()
        path = str(rule.get("path", "/"))
        role_name = str(rule.get("role", "anonymous"))
        expected = [int(code) for code in (rule.get("expected_statuses") or [401, 403])]
        description = str(rule.get("description") or f"{role_name} access to {method} {path}")
        severity_raw = str(rule.get("severity", "High"))
        severity = Severity(severity_raw) if severity_raw in {s.value for s in Severity} else Severity.HIGH
        cvss = float(rule.get("cvss_score", 7.5))

        role_cfg = roles.get(role_name)
        if role_cfg is None:
            continue

        target = urljoin(normalized_base, path.lstrip("/"))
        headers = _build_auth_headers(role_cfg)
        json_body = rule.get("json_body")

        try:
            response = client.request(method, target, headers=headers, json=json_body)
        except httpx.HTTPError as exc:
            findings.append(
                Finding(
                    rule_id=f"AUTHZ-{idx:02d}",
                    title=f"Policy Check Connection Error: {description}",
                    category="Connectivity",
                    severity=Severity.INFO,
                    cvss_score=0.0,
                    target=f"{method} {target}",
                    evidence=str(exc),
                    remediation="Ensure target endpoint is reachable during QA execution.",
                )
            )
            continue

        if response.status_code not in expected:
            findings.append(
                Finding(
                    rule_id=f"AUTHZ-{idx:02d}",
                    title=f"Authorization Policy Violation: {description}",
                    category="A01:2021 Broken Access Control / API1:2023 BOLA",
                    severity=severity,
                    cvss_score=cvss,
                    target=f"{method} {target}",
                    evidence=(
                        f"Role `{role_name}` received HTTP {response.status_code}; "
                        f"expected one of {expected}."
                    ),
                    remediation="Enforce server-side authentication and object/role ownership middleware before handler execution.",
                )
            )

    return findings
