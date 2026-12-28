"""Declarative role-based access-control (RBAC/BOLA) policy verifier."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import yaml

from apiguard.models import Finding, Severity, is_incomplete_http_status

ALLOWED_TOP_KEYS = {"roles", "rules"}
ALLOWED_RULE_KEYS = {
    "method",
    "path",
    "role",
    "type",
    "expected_statuses",
    "severity",
    "cvss_score",
    "description",
    "json_body",
    "follow_redirects",
    "positive_control",
}
RULE_TYPE_CATEGORIES = {
    "bola": "API1:2023 Broken Object Level Authorization",
    "bfla": "API5:2023 Broken Function Level Authorization",
    "auth": "API2:2023 Broken Authentication",
}
ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
MAX_SAME_ORIGIN_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _origin(url: str) -> tuple[str, str, int | None]:
    """Return normalized (scheme, host, port) origin tuple for a URL."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return (scheme, host, port)


def _validate_relative_path(raw_path: str, idx: int) -> str:
    """Reject paths containing a URL scheme, host/netloc, or protocol-relative prefix."""
    parsed = urlsplit(raw_path)
    if parsed.scheme or parsed.netloc or raw_path.startswith("//") or "\\" in raw_path:
        raise ValueError(
            f"Rule #{idx} path {raw_path!r} must be a relative path without scheme or host."
        )
    return raw_path


def _resolve_env_vars(value: Any, *, context: str) -> Any:
    """Interpolate `${ENV_VAR}` placeholders, failing hard if any referenced variable is missing."""
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            resolved = os.environ.get(var_name)
            if not resolved:
                raise ValueError(
                    f"Policy manifest {context} references environment variable "
                    f"'{var_name}', which is not set or empty."
                )
            return resolved

        return ENV_VAR_PATTERN.sub(_replace, value)
    if isinstance(value, dict):
        return {k: _resolve_env_vars(v, context=f"{context}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_env_vars(v, context=f"{context}[{i}]") for i, v in enumerate(value)]
    return value


def validate_policy_manifest(policy: dict[str, Any], *, resolve_env: bool = True) -> dict[str, Any]:
    """Validate policy manifest structure and values, raising ValueError on schema errors."""
    if not isinstance(policy, dict):
        raise TypeError("Policy manifest must be a YAML mapping.")

    unknown_top = set(policy.keys()) - ALLOWED_TOP_KEYS
    if unknown_top:
        raise ValueError(
            f"Unknown top-level key(s) in policy manifest: {sorted(unknown_top)}. "
            f"Expected keys: {sorted(ALLOWED_TOP_KEYS)}."
        )

    roles = policy.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise ValueError("Policy manifest must define a non-empty 'roles' mapping.")

    validated_roles: dict[str, dict[str, Any]] = {}
    for role_name, role_cfg in roles.items():
        if not isinstance(role_name, str) or not role_name.strip():
            raise ValueError("Each role name under 'roles' must be a non-empty string.")
        if role_cfg is None:
            role_cfg = {}
        if not isinstance(role_cfg, dict):
            raise TypeError(f"Role '{role_name}' configuration must be a mapping.")
        validated_roles[role_name] = (
            _resolve_env_vars(role_cfg, context=f"roles.{role_name}") if resolve_env else dict(role_cfg)
        )

    rules = policy.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("Policy manifest must define a non-empty 'rules' list.")

    validated_rules: list[dict[str, Any]] = []
    for idx, rule in enumerate(rules, start=1):
        if not isinstance(rule, dict):
            raise TypeError(f"Rule #{idx} must be a YAML mapping.")

        unknown_rule_keys = set(rule.keys()) - ALLOWED_RULE_KEYS
        if unknown_rule_keys:
            raise ValueError(
                f"Rule #{idx} has unknown key(s): {sorted(unknown_rule_keys)}."
            )

        method = str(rule.get("method", "GET")).strip().upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(
                f"Rule #{idx} has unsupported HTTP method {method!r}; "
                f"expected one of {sorted(ALLOWED_METHODS)}."
            )

        path = rule.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError(f"Rule #{idx} must specify a non-empty 'path' string.")
        resolved_path = _validate_relative_path(
            _resolve_env_vars(path.strip(), context=f"rules[{idx}].path")
            if resolve_env
            else path.strip(),
            idx,
        )

        positive_control = rule.get("positive_control", False)
        if not isinstance(positive_control, bool):
            raise TypeError(f"Rule #{idx} 'positive_control' must be a boolean.")

        role_name = rule.get("role", "anonymous")
        if not isinstance(role_name, str) or role_name not in validated_roles:
            raise ValueError(
                f"Rule #{idx} references undefined role {role_name!r}; "
                f"defined roles: {sorted(validated_roles)}."
            )

        default_statuses = [200] if positive_control else [401, 403]
        expected_raw = rule.get("expected_statuses", default_statuses)
        if not isinstance(expected_raw, list) or not expected_raw:
            raise ValueError(f"Rule #{idx} 'expected_statuses' must be a non-empty list of integers.")
        expected: list[int] = []
        for code in expected_raw:
            if isinstance(code, bool) or not isinstance(code, int) or not (100 <= code <= 599):
                raise ValueError(f"Rule #{idx} has invalid HTTP status code {code!r}.")
            if positive_control and not (200 <= code <= 299):
                raise ValueError(
                    f"Rule #{idx} positive_control requires 2xx expected_statuses, got {code}."
                )
            expected.append(code)

        severity_raw = rule.get("severity", "High")
        if not isinstance(severity_raw, str):
            raise TypeError(f"Rule #{idx} 'severity' must be a string.")
        severity = Severity.parse(severity_raw)

        cvss_raw = rule.get("cvss_score", 7.5)
        if isinstance(cvss_raw, bool) or not isinstance(cvss_raw, (int, float)):
            raise TypeError(f"Rule #{idx} 'cvss_score' must be numeric.")
        cvss = float(cvss_raw)
        if not (0.0 <= cvss <= 10.0):
            raise ValueError(f"Rule #{idx} 'cvss_score' must be between 0.0 and 10.0.")

        rule_type_raw = rule.get("type", "auth")
        if not isinstance(rule_type_raw, str):
            raise TypeError(f"Rule #{idx} 'type' must be a string.")
        rule_type = rule_type_raw.strip().lower()
        if rule_type not in RULE_TYPE_CATEGORIES:
            valid_types = sorted(RULE_TYPE_CATEGORIES)
            raise ValueError(
                f"Rule #{idx} has invalid type {rule_type_raw!r}; expected one of {valid_types}."
            )

        raw_description = str(rule.get("description") or f"{role_name} access to {method} {resolved_path}")
        resolved_description = (
            _resolve_env_vars(raw_description, context=f"rules[{idx}].description")
            if resolve_env
            else raw_description
        )

        validated_rules.append(
            {
                "method": method,
                "path": resolved_path,
                "role": role_name,
                "type": rule_type,
                "expected_statuses": expected,
                "severity": severity,
                "cvss_score": cvss,
                "description": resolved_description,
                "json_body": rule.get("json_body"),
                "follow_redirects": bool(rule.get("follow_redirects", False)),
                "positive_control": positive_control,
            }
        )

    return {"roles": validated_roles, "rules": validated_rules}


def load_policy_manifest(path: Path) -> dict[str, Any]:
    """Load, validate, and resolve environment variables in a YAML policy manifest."""
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if data is None:
        raise ValueError(f"Policy manifest '{path}' is empty.")
    return validate_policy_manifest(data, resolve_env=True)


def _build_auth_headers(role_cfg: dict[str, Any]) -> dict[str, str]:
    """Build request headers for a role definition in the policy manifest."""
    headers: dict[str, str] = {}
    if token := role_cfg.get("bearer_token"):
        headers["Authorization"] = f"Bearer {token}"
    for key, value in (role_cfg.get("headers") or {}).items():
        headers[str(key)] = str(value)
    return headers


def _send_same_origin_request(
    client: httpx.Client,
    method: str,
    target: str,
    *,
    base_origin: tuple[str, str, int | None],
    headers: dict[str, str],
    json_body: Any,
    follow_redirects: bool,
) -> httpx.Response:
    """Send request without ever transmitting credentials outside base_origin."""
    current_method = method
    current_url = target
    current_body = json_body

    for _ in range(MAX_SAME_ORIGIN_REDIRECTS + 1):
        if _origin(current_url) != base_origin:
            raise ValueError(
                f"Blocked request to {current_url}: origin differs from target origin."
            )
        response = client.request(
            current_method,
            current_url,
            headers=headers,
            json=current_body,
            follow_redirects=False,
        )
        if not follow_redirects or response.status_code not in REDIRECT_STATUSES:
            return response

        location = response.headers.get("location")
        if not location:
            return response

        next_url = urljoin(str(response.url), location)
        if _origin(next_url) != base_origin:
            raise ValueError(
                f"Blocked cross-origin redirect to {next_url} to protect role credentials."
            )

        if response.status_code in {301, 302, 303} and current_method not in {"GET", "HEAD"}:
            current_method = "GET"
            current_body = None
        current_url = next_url

    raise ValueError(f"Exceeded maximum same-origin redirects ({MAX_SAME_ORIGIN_REDIRECTS}).")


def run_auth_matrix_checks(
    client: httpx.Client,
    base_url: str,
    policy: dict[str, Any],
    *,
    safe_methods_only: bool = False,
) -> list[Finding]:
    """Verify endpoints enforce expected HTTP status codes across declared roles."""
    validated = validate_policy_manifest(policy, resolve_env=True)
    findings: list[Finding] = []
    roles: dict[str, dict[str, Any]] = validated["roles"]
    rules: list[dict[str, Any]] = validated["rules"]
    normalized_base = base_url.rstrip("/") + "/"
    base_origin = _origin(normalized_base)

    for idx, rule in enumerate(rules, start=1):
        method: str = rule["method"]
        if safe_methods_only and method in MUTATING_METHODS:
            continue

        path: str = rule["path"]
        role_name: str = rule["role"]
        expected: list[int] = rule["expected_statuses"]
        description: str = rule["description"]
        severity: Severity = rule["severity"]
        cvss: float = rule["cvss_score"]
        follow_redirects: bool = rule["follow_redirects"]
        positive_control: bool = rule["positive_control"]
        category: str = RULE_TYPE_CATEGORIES[rule["type"]]
        json_body = rule["json_body"]

        target = urljoin(normalized_base, path.lstrip("/"))
        headers = _build_auth_headers(roles[role_name])

        try:
            response = _send_same_origin_request(
                client,
                method,
                target,
                base_origin=base_origin,
                headers=headers,
                json_body=json_body,
                follow_redirects=follow_redirects,
            )
        except ValueError as exc:
            findings.append(
                Finding(
                    rule_id=f"CTRL-{idx:02d}" if positive_control else f"AUTHZ-ERR-{idx:02d}",
                    title=f"Cross-Origin Request Blocked: {description}",
                    category="ExecutionError",
                    severity=Severity.INFO,
                    cvss_score=0.0,
                    target=f"{method} {target}",
                    evidence=str(exc),
                    remediation="Ensure authorization rules and redirects stay within the target origin.",
                )
            )
            continue
        except httpx.HTTPError as exc:
            findings.append(
                Finding(
                    rule_id=f"CTRL-{idx:02d}" if positive_control else f"AUTHZ-{idx:02d}",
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
            location = response.headers.get("location")
            redirect_note = f" (Location: {location})" if location else ""
            if positive_control:
                findings.append(
                    Finding(
                        rule_id=f"CTRL-{idx:02d}",
                        title=f"Positive Control Failed: {description}",
                        category="ControlFailure",
                        severity=Severity.INFO,
                        cvss_score=0.0,
                        target=f"{method} {target}",
                        evidence=(
                            f"Positive control for role `{role_name}` received HTTP "
                            f"{response.status_code}{redirect_note}; expected one of {expected}."
                        ),
                        remediation=(
                            "Verify test user credentials, session tokens, and resource IDs; "
                            "BOLA checks cannot be trusted when positive controls fail."
                        ),
                    )
                )
            elif is_incomplete_http_status(response.status_code):
                findings.append(
                    Finding(
                        rule_id=f"AUTHZ-ERR-{idx:02d}",
                        title=f"Authorization Check Incomplete (HTTP {response.status_code}): {description}",
                        category="ExecutionError",
                        severity=Severity.INFO,
                        cvss_score=0.0,
                        target=f"{method} {target}",
                        evidence=(
                            f"Role `{role_name}` received HTTP {response.status_code} "
                            f"(rate-limited or server error); expected one of {expected}."
                        ),
                        remediation=(
                            "Resolve server errors or rate limiting (HTTP 429/5xx) on the target "
                            "before trusting authorization results."
                        ),
                    )
                )
            elif 300 <= response.status_code <= 399:
                findings.append(
                    Finding(
                        rule_id=f"AUTHZ-WARN-{idx:02d}",
                        title=(
                            f"Unexpected Redirect (HTTP {response.status_code}) "
                            f"During Authorization Check: {description}"
                        ),
                        category="RedirectWarning",
                        severity=Severity.INFO,
                        cvss_score=0.0,
                        target=f"{method} {target}",
                        evidence=(
                            f"Role `{role_name}` received HTTP {response.status_code}{redirect_note}; "
                            f"expected one of {expected}. Unexpected redirects leave access unverified."
                        ),
                        remediation=(
                            "Verify the redirect target (e.g., login page) and list the redirect "
                            "status in `expected_statuses` or enable `follow_redirects: true`."
                        ),
                    )
                )
            elif response.status_code == 404:
                findings.append(
                    Finding(
                        rule_id=f"AUTHZ-WARN-{idx:02d}",
                        title=f"Unexpected 404 Not Found During Authorization Check: {description}",
                        category="Authorization Warning",
                        severity=Severity.INFO,
                        cvss_score=0.0,
                        target=f"{method} {target}",
                        evidence=(
                            f"Role `{role_name}` received HTTP 404; expected one of {expected}. "
                            "404 may indicate intentional object masking or a missing path/ID."
                        ),
                        remediation=(
                            "Confirm the target resource exists via a positive control, or include "
                            "404 in `expected_statuses` if the API intentionally hides unauthorized IDs."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id=f"AUTHZ-{idx:02d}",
                        title=f"Authorization Policy Violation: {description}",
                        category=category,
                        severity=severity,
                        cvss_score=cvss,
                        target=f"{method} {target}",
                        evidence=(
                            f"Role `{role_name}` received HTTP {response.status_code}{redirect_note}; "
                            f"expected one of {expected}."
                        ),
                        remediation=(
                            "Enforce server-side authentication and object/role ownership middleware "
                            "before handler execution."
                        ),
                    )
                )

    return findings
