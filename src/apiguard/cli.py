"""Command-line interface for ApiGuard."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import httpx
import typer

from apiguard import __version__
from apiguard.checks import (
    check_cors_policy,
    check_operational_exposure,
    check_security_headers,
    inspect_jwt_token,
    run_auth_matrix_checks,
)
from apiguard.checks.auth_matrix import load_policy_manifest
from apiguard.models import SEVERITY_ORDER, AuditReport, Severity
from apiguard.reporter import print_console_report, write_html_report, write_json_report

app = typer.Typer(
    name="apiguard",
    help="Automated REST API Security Posture, Header, CORS, JWT & Authorization Policy Auditor.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    """Print the installed ApiGuard version and exit."""
    if value:
        typer.echo(f"ApiGuard v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show the ApiGuard version and exit.",
        ),
    ] = None,
) -> None:
    """ApiGuard CLI entrypoint."""


def _should_fail(report: AuditReport, fail_on: Severity | None) -> bool:
    """Return True if any finding meets or exceeds the configured CI severity gate."""
    if fail_on is None:
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER[f.severity] <= threshold for f in report.findings)


@app.command()
def audit(
    url: Annotated[str, typer.Argument(help="Base URL of the API or web application to audit.")],
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            "-p",
            exists=True,
            readable=True,
            help="Optional YAML authorization policy manifest for role/access checks.",
        ),
    ] = None,
    jwt_token: Annotated[
        str | None,
        typer.Option(
            "--jwt",
            help="Optional JWT token to lint offline for algorithm, lifetime, and claim hygiene.",
        ),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Write machine-readable JSON report to this path."),
    ] = None,
    html_out: Annotated[
        Path | None,
        typer.Option("--html-out", help="Write self-contained HTML report to this path."),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if any finding meets or exceeds this severity (CI/CD gate).",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="HTTP request timeout in seconds."),
    ] = 10.0,
) -> None:
    """Run security header, CORS, endpoint exposure, and optional policy/JWT audits."""
    report = AuditReport(target_url=url)

    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        try:
            root_resp = client.get(url)
            report.extend(check_security_headers(root_resp))
        except httpx.HTTPError as exc:
            typer.echo(f"Error connecting to {url}: {exc}", err=True)
            raise typer.Exit(code=2) from exc

        report.extend(check_cors_policy(client, url))
        report.extend(check_operational_exposure(client, url))

        if policy is not None:
            manifest = load_policy_manifest(policy)
            report.extend(run_auth_matrix_checks(client, url, manifest))

    if jwt_token is not None:
        report.extend(inspect_jwt_token(jwt_token, target_label="--jwt CLI input"))

    print_console_report(report)

    if json_out is not None:
        write_json_report(report, json_out)
    if html_out is not None:
        write_html_report(report, html_out)

    if _should_fail(report, fail_on):
        raise typer.Exit(code=1)


@app.command("inspect-jwt")
def inspect_jwt(
    token: Annotated[str, typer.Argument(help="JWT token string to inspect offline.")],
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Optional JSON output path."),
    ] = None,
) -> None:
    """Perform offline JWT header and claim hygiene checks."""
    report = AuditReport(target_url="offline-jwt-inspection")
    report.extend(inspect_jwt_token(token))
    print_console_report(report)

    if json_out is not None:
        write_json_report(report, json_out)
