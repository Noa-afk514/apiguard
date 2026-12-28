"""Unit tests for ApiGuard security checks, policy verification, CLI, and reporting."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from apiguard.checks import (
    check_cors_policy,
    check_operational_exposure,
    check_security_headers,
    inspect_jwt_token,
    run_auth_matrix_checks,
)
from apiguard.checks.auth_matrix import load_policy_manifest, validate_policy_manifest
from apiguard.cli import app
from apiguard.models import AuditReport, Finding, Severity
from apiguard.reporter import write_html_report, write_json_report


def _b64json(data: object) -> str:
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


def test_security_headers_flags_weak_header_values_and_cookie_name_spoof() -> None:
    response = httpx.Response(
        200,
        headers=[
            ("content-security-policy", "default-src *; script-src 'unsafe-inline' 'unsafe-eval'"),
            ("strict-transport-security", "max-age=0"),
            ("x-content-type-options", "banana"),
            ("x-frame-options", "ALLOWALL"),
            ("referrer-policy", "no-referrer"),
            ("set-cookie", "secure_httponly_samesite=abc; Path=/"),
        ],
        request=httpx.Request("GET", "https://api.example.com/"),
    )
    findings = check_security_headers(response)
    rule_ids = {f.rule_id for f in findings}
    assert {"HDR-01", "HDR-02", "HDR-03", "HDR-05", "COOKIE-01"} <= rule_ids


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


def test_cors_detects_arbitrary_and_null_origin_reflection() -> None:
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

    assert [f.rule_id for f in findings] == ["CORS-01", "CORS-03"]
    assert all(f.severity == Severity.HIGH for f in findings)


def test_operational_exposure_ignores_spa_fallback_and_detects_v2_swagger_and_env() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/metrics":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="# HELP http_requests_total")
        if request.url.path == "/v2/swagger.json":
            return httpx.Response(200, headers={"content-type": "application/json"}, json={"swagger": "2.0"})
        if request.url.path == "/.env":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="DB_PASSWORD=secret\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html><app-root></app-root></html>")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings = check_operational_exposure(client, "http://localhost:3000")

    assert [f.rule_id for f in findings] == ["EXP-02", "EXP-03", "EXP-07"]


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


def test_jwt_inspector_handles_expired_non_numeric_long_ttl_and_non_object_header() -> None:
    now = 1_700_000_000.0
    non_obj_token = ".".join([_b64json(["alg"]), _b64json({"sub": "1"}), "sig"])
    assert [f.rule_id for f in inspect_jwt_token(non_obj_token, now=now)] == ["JWT-00"]

    bad_exp_token = ".".join([_b64json({"alg": "RS256"}), _b64json({"exp": "never"}), "sig"])
    assert [f.rule_id for f in inspect_jwt_token(bad_exp_token, now=now)] == ["JWT-03"]

    expired_token = ".".join([_b64json({"alg": "RS256"}), _b64json({"exp": int(now - 60)}), "sig"])
    assert [f.rule_id for f in inspect_jwt_token(expired_token, now=now)] == ["JWT-06"]

    ten_year_no_iat = ".".join(
        [_b64json({"alg": "RS256"}), _b64json({"exp": int(now + 10 * 365 * 86400)}), "sig"]
    )
    assert [f.rule_id for f in inspect_jwt_token(ten_year_no_iat, now=now)] == ["JWT-04"]


def test_auth_matrix_does_not_follow_login_redirects_by_default() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/private":
            return httpx.Response(302, headers={"location": "/login"})
        return httpx.Response(200, text="Login page")

    policy = {
        "roles": {"anonymous": {}},
        "rules": [
            {
                "method": "GET",
                "path": "/private",
                "role": "anonymous",
                "expected_statuses": [302, 401, 403],
            }
        ],
    }

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
        findings = run_auth_matrix_checks(client, "https://api.example.com", policy)

    assert findings == []


def test_auth_matrix_flags_unprotected_endpoint_and_two_user_bola() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/rest/basket/1":
            if not auth:
                return httpx.Response(401)
            # Vulnerable: returns 200 to both User A and User B (BOLA)
            return httpx.Response(200, json={"basketId": 1})
        return httpx.Response(403)

    policy = {
        "roles": {
            "anonymous": {},
            "user_a": {"bearer_token": "tok-a"},
            "user_b": {"bearer_token": "tok-b"},
        },
        "rules": [
            {
                "method": "GET",
                "path": "/rest/basket/1",
                "role": "anonymous",
                "expected_statuses": [401, 403],
                "severity": "critical",
                "cvss_score": 9.1,
            },
            {
                "method": "GET",
                "path": "/rest/basket/1",
                "role": "user_b",
                "expected_statuses": [401, 403],
                "severity": "High",
                "cvss_score": 8.1,
            },
        ],
    }

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings = run_auth_matrix_checks(client, "https://api.example.com", policy)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTHZ-02"
    assert findings[0].severity == Severity.HIGH


def test_policy_schema_validation_fails_hard_and_resolves_env_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="Unknown top-level key"):
        validate_policy_manifest({"roles": {"anonymous": {}}, "rule": []})

    with pytest.raises(ValueError, match="undefined role 'anonymus'"):
        validate_policy_manifest(
            {
                "roles": {"anonymous": {}},
                "rules": [{"method": "GET", "path": "/x", "role": "anonymus", "expected_statuses": [401]}],
            }
        )

    with pytest.raises(ValueError, match="Invalid severity"):
        validate_policy_manifest(
            {
                "roles": {"anonymous": {}},
                "rules": [{"method": "GET", "path": "/x", "role": "anonymous", "severity": "urgent"}],
            }
        )

    parsed = validate_policy_manifest(
        {
            "roles": {"anonymous": {}},
            "rules": [{"method": "GET", "path": "/x", "role": "anonymous", "severity": "critical"}],
        }
    )
    assert parsed["rules"][0]["severity"] == Severity.CRITICAL

    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        'roles:\n  user_a:\n    bearer_token: "${APIGUARD_TEST_TOKEN}"\n'
        'rules:\n  - method: GET\n    path: /x\n    role: user_a\n    expected_statuses: [403]\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("APIGUARD_TEST_TOKEN", raising=False)
    with pytest.raises(ValueError, match="APIGUARD_TEST_TOKEN"):
        load_policy_manifest(policy_file)

    monkeypatch.setenv("APIGUARD_TEST_TOKEN", "secret-jwt-val")
    loaded = load_policy_manifest(policy_file)
    assert loaded["roles"]["user_a"]["bearer_token"] == "secret-jwt-val"


def test_reporters_generate_valid_json_html_and_escape_rich_markup(tmp_path: Path) -> None:
    report = AuditReport(target_url="https://api.example.com/[evil]")
    report.add(
        Finding(
            rule_id="HDR-06",
            title="Information Disclosure via `x-powered-by` Header",
            category="A05:2021",
            severity=Severity.MEDIUM,
            cvss_score=5.4,
            target="https://api.example.com/[evil]",
            evidence="x-powered-by: [/x] [bold red]boom[/]",
            remediation="Suppress header",
        )
    )
    json_path = tmp_path / "report.json"
    html_path = tmp_path / "report.html"
    write_json_report(report, json_path)
    write_html_report(report, html_path)

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["summary"]["total"] == 1
    assert parsed["summary"]["by_severity"]["Medium"] == 1
    assert "[/x]" in html_path.read_text(encoding="utf-8")

    # Ensure Rich console printer does not raise MarkupError on [/x]
    from io import StringIO

    from rich.console import Console

    from apiguard.reporter import print_console_report

    buf = StringIO()
    print_console_report(report, console=Console(file=buf, force_terminal=False, width=120))
    assert "[/x]" in buf.getvalue()


def test_cli_audit_fail_on_case_insensitive_and_connectivity_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "roles:\n  anonymous: {}\nrules:\n  - method: GET\n    path: /boom\n    role: anonymous\n"
        "    expected_statuses: [401]\n    severity: High\n",
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/boom":
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(
            200,
            headers={
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "strict-transport-security": "max-age=31536000",
                "referrer-policy": "no-referrer",
                "x-powered-by": "[/x]",
            },
        )

    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("apiguard.cli.httpx.Client", patched_client)
    runner = CliRunner()
    json_out = tmp_path / "out.json"

    # Connectivity error with --fail-on high must NOT pass green (exits 2)
    result = runner.invoke(
        app,
        [
            "audit",
            "https://api.example.com",
            "--policy",
            str(policy_file),
            "--json-out",
            str(json_out),
            "--fail-on",
            "high",
        ],
    )
    assert result.exit_code == 2
    assert json_out.exists()


def test_cli_fail_on_gate_triggers_exit_1_and_safe_methods_skips_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "roles:\n  anonymous: {}\nrules:\n"
        "  - method: DELETE\n    path: /api/admin/1\n    role: anonymous\n    expected_statuses: [403]\n    severity: Critical\n"
        "  - method: GET\n    path: /api/secret\n    role: anonymous\n    expected_statuses: [403]\n    severity: Critical\n",
        encoding="utf-8",
    )

    seen_methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_methods.append(f"{request.method} {request.url.path}")
        if request.url.path == "/api/secret":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(
            200,
            headers={
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "strict-transport-security": "max-age=31536000",
                "referrer-policy": "no-referrer",
            },
        )

    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("apiguard.cli.httpx.Client", patched_client)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "audit",
            "https://api.example.com",
            "--policy",
            str(policy_file),
            "--safe-methods-only",
            "--fail-on",
            "critical",
        ],
    )
    assert result.exit_code == 1
    assert "DELETE /api/admin/1" not in seen_methods
    assert "GET /api/secret" in seen_methods


def test_policy_env_vars_in_rule_paths_and_positive_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_file = tmp_path / "bola-policy.yaml"
    policy_file.write_text(
        'roles:\n  user_a:\n    bearer_token: "${TOK_A}"\n  user_b:\n    bearer_token: "${TOK_B}"\n'
        "rules:\n"
        "  - method: GET\n    path: /rest/basket/${BID_A}\n    role: user_a\n    expected_statuses: [200]\n    positive_control: true\n"
        "  - method: GET\n    path: /rest/basket/${BID_B}\n    role: user_b\n    expected_statuses: [200]\n    positive_control: true\n"
        "  - method: GET\n    path: /rest/basket/${BID_B}\n    role: user_a\n    expected_statuses: [401, 403]\n    severity: High\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("TOK_A", "token-a")
    monkeypatch.setenv("TOK_B", "token-b")
    monkeypatch.setenv("BID_A", "11")
    monkeypatch.delenv("BID_B", raising=False)
    with pytest.raises(ValueError, match="BID_B"):
        load_policy_manifest(policy_file)

    monkeypatch.setenv("BID_B", "22")
    loaded = load_policy_manifest(policy_file)
    assert loaded["rules"][0]["path"] == "/rest/basket/11"
    assert loaded["rules"][2]["path"] == "/rest/basket/22"

    # When positive controls pass (200) and BOLA check fails (200 instead of 401/403), only AUTHZ-03 fires
    def bola_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"basket": request.url.path})

    with httpx.Client(transport=httpx.MockTransport(bola_handler)) as client:
        findings = run_auth_matrix_checks(client, "https://api.example.com", loaded)

    assert [f.rule_id for f in findings] == ["AUTHZ-03"]


def test_failed_positive_control_is_not_bola_and_exits_2_even_with_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_file = tmp_path / "ctrl-fail.yaml"
    policy_file.write_text(
        "roles:\n  user_a:\n    bearer_token: tok-a\nrules:\n"
        "  - method: GET\n    path: /rest/basket/1\n    role: user_a\n    expected_statuses: [200]\n    positive_control: true\n"
        "  - method: GET\n    path: /rest/basket/2\n    role: user_a\n    expected_statuses: [401, 403]\n    severity: High\n",
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/basket/1":
            return httpx.Response(401)  # positive control fails
        if request.url.path == "/rest/basket/2":
            return httpx.Response(200)  # BOLA finding also exists
        return httpx.Response(200)  # root lacks CSP/HSTS -> findings exist

    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("apiguard.cli.httpx.Client", patched_client)
    json_out = tmp_path / "report.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "audit",
            "https://api.example.com",
            "--policy",
            str(policy_file),
            "--json-out",
            str(json_out),
            "--fail-on",
            "High",
        ],
    )
    assert result.exit_code == 2
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["summary"]["audit_incomplete"] is True
    ctrl_findings = [f for f in parsed["findings"] if f["rule_id"].startswith("CTRL-")]
    assert len(ctrl_findings) == 1
    assert ctrl_findings[0]["category"] == "ControlFailure"
    assert any(f["rule_id"] == "AUTHZ-02" for f in parsed["findings"])


def test_exposure_probe_error_marks_audit_incomplete_and_exits_2_with_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/metrics":
            raise httpx.ReadTimeout("timed out", request=request)
        return httpx.Response(200)  # root triggers HDR findings too

    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("apiguard.cli.httpx.Client", patched_client)
    json_out = tmp_path / "exp-err.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "audit",
            "https://api.example.com",
            "--json-out",
            str(json_out),
            "--fail-on",
            "Medium",
        ],
    )
    assert result.exit_code == 2
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["summary"]["audit_incomplete"] is True
    assert parsed["summary"]["has_execution_errors"] is True
    assert any(f["rule_id"] == "EXP-ERR" and f["category"] == "Connectivity" for f in parsed["findings"])


def test_auth_matrix_404_is_warning_and_429_500_mark_incomplete_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/missing":
            return httpx.Response(404)
        if request.url.path == "/throttled":
            return httpx.Response(429)
        if request.url.path == "/crashed":
            return httpx.Response(500)
        return httpx.Response(
            200,
            headers={
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "strict-transport-security": "max-age=31536000",
                "referrer-policy": "no-referrer",
            },
        )

    # 1) 404 produces Info warning AUTHZ-WARN-01 (not High BOLA)
    policy_404 = {
        "roles": {"anonymous": {}},
        "rules": [{"method": "GET", "path": "/missing", "role": "anonymous", "expected_statuses": [401, 403], "severity": "High"}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings_404 = run_auth_matrix_checks(client, "https://api.example.com", policy_404)
    assert len(findings_404) == 1
    assert findings_404[0].rule_id == "AUTHZ-WARN-01"
    assert findings_404[0].severity == Severity.INFO

    # 2) 429 and 500 produce AUTHZ-ERR-* (ExecutionError) and CLI exits 2
    policy_file = tmp_path / "err-policy.yaml"
    policy_file.write_text(
        "roles:\n  anonymous: {}\nrules:\n"
        "  - method: GET\n    path: /missing\n    role: anonymous\n    expected_statuses: [401, 403]\n    severity: High\n"
        "  - method: GET\n    path: /throttled\n    role: anonymous\n    expected_statuses: [401, 403]\n    severity: High\n"
        "  - method: GET\n    path: /crashed\n    role: anonymous\n    expected_statuses: [401, 403]\n    severity: High\n",
        encoding="utf-8",
    )

    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("apiguard.cli.httpx.Client", patched_client)
    json_out = tmp_path / "status-err.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "audit",
            "https://api.example.com",
            "--policy",
            str(policy_file),
            "--json-out",
            str(json_out),
            "--fail-on",
            "High",
        ],
    )
    assert result.exit_code == 2
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["summary"]["audit_incomplete"] is True
    by_id = {f["rule_id"]: f for f in parsed["findings"]}
    assert by_id["AUTHZ-WARN-01"]["severity"] == "Info"
    assert by_id["AUTHZ-ERR-02"]["category"] == "ExecutionError"
    assert by_id["AUTHZ-ERR-03"]["category"] == "ExecutionError"


def test_positive_control_defaults_to_200_and_rejects_non_2xx() -> None:
    parsed = validate_policy_manifest(
        {
            "roles": {"user_a": {"bearer_token": "tok-a"}},
            "rules": [{"method": "GET", "path": "/rest/basket/1", "role": "user_a", "positive_control": True}],
        }
    )
    assert parsed["rules"][0]["expected_statuses"] == [200]

    with pytest.raises(ValueError, match="2xx"):
        validate_policy_manifest(
            {
                "roles": {"user_a": {"bearer_token": "tok-a"}},
                "rules": [
                    {
                        "method": "GET",
                        "path": "/rest/basket/1",
                        "role": "user_a",
                        "positive_control": True,
                        "expected_statuses": [403],
                    }
                ],
            }
        )


def test_429_5xx_on_exposure_cors_and_root_mark_audit_incomplete_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) Exposure probe 429 -> EXP-ERR (ExecutionError)
    def exp_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/metrics":
            return httpx.Response(429)
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(exp_handler)) as client:
        exp_findings = check_operational_exposure(client, "https://api.example.com")
    assert any(f.rule_id == "EXP-ERR" and f.category == "ExecutionError" for f in exp_findings)

    # 2) CORS probe 503 -> CORS-ERR (ExecutionError)
    def cors_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("origin") == "null":
            return httpx.Response(503)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(cors_handler)) as client:
        cors_findings = check_cors_policy(client, "https://api.example.com")
    assert any(f.rule_id == "CORS-ERR" and f.category == "ExecutionError" for f in cors_findings)

    # 3) Root request 502 via CLI -> ROOT-ERR (ExecutionError) and exit code 2
    def root_502_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and "origin" not in request.headers:
            return httpx.Response(502)
        return httpx.Response(404)

    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(root_502_handler)
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("apiguard.cli.httpx.Client", patched_client)
    json_out = tmp_path / "root-502.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["audit", "https://api.example.com/", "--json-out", str(json_out), "--fail-on", "High"],
    )
    assert result.exit_code == 2
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["summary"]["audit_incomplete"] is True
    assert any(f["rule_id"] == "ROOT-ERR" and f["category"] == "ExecutionError" for f in parsed["findings"])


def test_rejects_rule_paths_with_scheme_or_host_and_blocks_cross_origin_redirect_credentials() -> None:
    for bad_path in (
        "https://evil.example/steal",
        "http://api.example.com/private",
        "//evil.example/steal",
    ):
        with pytest.raises(ValueError, match="relative path"):
            validate_policy_manifest(
                {
                    "roles": {"anonymous": {}},
                    "rules": [{"method": "GET", "path": bad_path, "role": "anonymous"}],
                }
            )

    seen_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        if request.url.host == "api.example.com" and request.url.path == "/bounce":
            return httpx.Response(302, headers={"location": "https://evil.example/leak"})
        return httpx.Response(200)

    policy = {
        "roles": {
            "user_a": {
                "bearer_token": "super-secret-jwt",
                "headers": {"X-API-Key": "super-secret-key"},
            }
        },
        "rules": [
            {
                "method": "GET",
                "path": "/bounce",
                "role": "user_a",
                "expected_statuses": [200],
                "follow_redirects": True,
            }
        ],
    }

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
        findings = run_auth_matrix_checks(client, "https://api.example.com", policy)

    assert "evil.example" not in seen_hosts
    assert len(findings) == 1
    assert findings[0].category == "ExecutionError"


def test_rule_type_bola_bfla_auth_sets_category_and_rejects_invalid() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    policy = {
        "roles": {"anonymous": {}, "user_a": {"bearer_token": "tok-a"}},
        "rules": [
            {"method": "GET", "path": "/a", "role": "anonymous", "expected_statuses": [401]},
            {"method": "GET", "path": "/b", "role": "user_a", "type": "bola", "expected_statuses": [403]},
            {"method": "DELETE", "path": "/c", "role": "user_a", "type": "bfla", "expected_statuses": [403]},
        ],
    }

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        findings = run_auth_matrix_checks(client, "https://api.example.com", policy)

    assert len(findings) == 3
    assert findings[0].category == "API2:2023 Broken Authentication"
    assert findings[1].category == "API1:2023 Broken Object Level Authorization"
    assert findings[2].category == "API5:2023 Broken Function Level Authorization"

    with pytest.raises(ValueError, match="type"):
        validate_policy_manifest(
            {
                "roles": {"anonymous": {}},
                "rules": [{"method": "GET", "path": "/x", "role": "anonymous", "type": "xss"}],
            }
        )


def test_unexpected_3xx_is_warning_and_incomplete_while_expected_3xx_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/private", "/expected-redir"}:
            return httpx.Response(302, headers={"location": "/login"})
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={
                    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                    "x-content-type-options": "nosniff",
                    "strict-transport-security": "max-age=31536000",
                    "referrer-policy": "no-referrer",
                },
            )
        return httpx.Response(404)

    policy_pass = {
        "roles": {"anonymous": {}},
        "rules": [{"method": "GET", "path": "/expected-redir", "role": "anonymous", "expected_statuses": [302, 401, 403]}],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert run_auth_matrix_checks(client, "https://api.example.com", policy_pass) == []

    policy_file = tmp_path / "redir-warn.yaml"
    policy_file.write_text(
        "roles:\n  anonymous: {}\nrules:\n"
        "  - method: GET\n    path: /private\n    role: anonymous\n"
        "    expected_statuses: [401, 403]\n    severity: High\n",
        encoding="utf-8",
    )

    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("apiguard.cli.httpx.Client", patched_client)
    json_out = tmp_path / "redir-warn.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "audit",
            "https://api.example.com",
            "--policy",
            str(policy_file),
            "--json-out",
            str(json_out),
            "--fail-on",
            "High",
        ],
    )
    assert result.exit_code == 2
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["summary"]["audit_incomplete"] is True
    assert parsed["summary"]["by_severity"]["High"] == 0
    assert parsed["findings"][0]["rule_id"] == "AUTHZ-WARN-01"
    assert parsed["findings"][0]["severity"] == "Info"


def test_cli_inspect_jwt_stdin_and_version_flag() -> None:
    future_exp = int(time.time()) + 3600
    token = ".".join([_b64json({"alg": "HS256"}), _b64json({"sub": "1", "iat": int(time.time()), "exp": future_exp}), "sig"])
    runner = CliRunner()
    result = runner.invoke(app, ["inspect-jwt", "-"], input=token)
    assert result.exit_code == 0
    assert "ApiGuard Audit Summary" in result.stdout

    version_res = runner.invoke(app, ["--version"])
    assert version_res.exit_code == 0
    assert "ApiGuard v" in version_res.stdout
