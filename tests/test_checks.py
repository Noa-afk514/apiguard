"""Unit tests for ApiGuard security checks, policy verification, and reporting."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
from typer.testing import CliRunner

from apiguard.checks import (
    check_cors_policy,
    check_operational_exposure,
    check_security_headers,
    inspect_jwt_token,
    run_auth_matrix_checks,
)
from apiguard.cli import app
from apiguard.models import AuditReport, Finding, Severity
from apiguard.reporter import write_html_report, write_json_report


def _b64json(data: dict[str, object]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_security_headers_detects_missing_and_cookies() -> None:
    response = httpx.Response(
        200,
        headers=[
            ("x-powered-by", "Express"),
            ("set-cookie", "session=abc123; Path=/"),
        ],
        request=httpx.Request("GET", "https://api.example.com/"),
    )
    findings = check_security_headers(response)
    rule_ids = {f.rule_id for f in findings}
    assert {"HDR-01", "HDR-02", "HDR-03", "HDR-04", "HDR-05", "HDR-06", "COOKIE-01"} <= rule_ids


def test_security_headers_accepts_csp_frame_ancestors_as_clickjacking_defense() -> None:
    response = httpx.Response(
        200,
        headers={
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "strict-transport-security": "max-age=31536000",
            "referrer-policy": "no-referrer",
        },
        request=httpx.Request("GET", "https://api.example.com/"),
    )
    findings = check_security_headers(response)
    assert findings == []


def test_cors_detects_arbitrary_origin_reflection_with_credentials() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin", "")
        return httpx.Response(
            200,
            headers={
                "access-control-allow-origin": origin,
                "access-control-allow-credentials": "true",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings = check_cors_policy(client, "https://api.example.com/")

    assert len(findings) == 1
    assert findings[0].rule_id == "CORS-01"
    assert findings[0].severity == Severity.HIGH


def test_operational_exposure_ignores_spa_html_fallback() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/metrics":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="# HELP http_requests_total")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html><app-root></app-root></html>")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings = check_operational_exposure(client, "http://localhost:3000")

    assert [f.rule_id for f in findings] == ["EXP-03"]


def test_jwt_inspector_flags_alg_none_missing_exp_and_sensitive_claim() -> None:
    token = ".".join(
        [
            _b64json({"alg": "none", "typ": "JWT"}),
            _b64json({"sub": "42", "user": {"password": "exposed"}}),
            "",
        ]
    )
    findings = inspect_jwt_token(token)
    rule_ids = {f.rule_id for f in findings}
    assert {"JWT-01", "JWT-03", "JWT-05"} <= rule_ids


def test_auth_matrix_flags_unprotected_endpoint() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/private":
            return httpx.Response(200, json={"secret": True})
        return httpx.Response(401)

    policy = {
        "roles": {"anonymous": {}},
        "rules": [
            {
                "method": "GET",
                "path": "/api/private",
                "role": "anonymous",
                "expected_statuses": [401, 403],
                "severity": "High",
                "cvss_score": 8.2,
            },
            {
                "method": "GET",
                "path": "/api/secure",
                "role": "anonymous",
                "expected_statuses": [401, 403],
            },
        ],
    }

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings = run_auth_matrix_checks(client, "https://api.example.com", policy)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTHZ-01"
    assert findings[0].cvss_score == 8.2


def test_reporters_generate_valid_json_and_html(tmp_path: Path) -> None:
    report = AuditReport(target_url="https://api.example.com")
    report.add(
        Finding(
            rule_id="HDR-01",
            title="Missing CSP",
            category="A05:2021",
            severity=Severity.MEDIUM,
            cvss_score=5.4,
            target="https://api.example.com",
            evidence="Header missing",
            remediation="Add CSP",
        )
    )
    json_path = tmp_path / "report.json"
    html_path = tmp_path / "report.html"
    write_json_report(report, json_path)
    write_html_report(report, html_path)

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["summary"]["total"] == 1
    assert parsed["summary"]["by_severity"]["Medium"] == 1
    assert "Missing CSP" in html_path.read_text(encoding="utf-8")


def test_cli_inspect_jwt_command() -> None:
    token = ".".join([_b64json({"alg": "HS256"}), _b64json({"sub": "1", "iat": 100, "exp": 200}), "sig"])
    runner = CliRunner()
    result = runner.invoke(app, ["inspect-jwt", token])
    assert result.exit_code == 0
    assert "ApiGuard Audit Summary" in result.stdout


def test_cli_version_flag() -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "ApiGuard v" in result.stdout
