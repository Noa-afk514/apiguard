"""Report rendering (Rich console summary, JSON, and self-contained HTML)."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Template
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from apiguard.models import AuditReport, Severity

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "blue",
}

HTML_TEMPLATE = Template(
    """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>ApiGuard Security Report</title>
  <style>
    body { font-family: "Segoe UI", Arial, sans-serif; margin: 32px; color: #111827; background: #f8fafc; }
    .wrap { max-width: 1020px; margin: 0 auto; background: #ffffff; padding: 28px 34px; border: 1px solid #cbd5e1; border-radius: 6px; }
    h1 { margin: 0 0 6px 0; color: #0f172a; font-size: 22px; }
    .meta { color: #475569; font-size: 13px; margin-bottom: 18px; }
    .kpis { display: flex; gap: 12px; margin-bottom: 20px; }
    .kpi { flex: 1; padding: 10px 12px; border: 1px solid #e2e8f0; border-top: 4px solid #0f172a; background: #f8fafc; text-align: center; }
    .kpi .num { font-size: 20px; font-weight: 700; }
    .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #475569; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #0f172a; color: #ffffff; }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 3px; color: #fff; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .Critical { background: #991b1b; }
    .High { background: #dc2626; }
    .Medium { background: #d97706; }
    .Low { background: #0284c7; }
    .Info { background: #475569; }
    code { background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>ApiGuard Security &amp; Policy Audit Report</h1>
    <div class="meta"><strong>Target:</strong> <code>{{ report.target_url }}</code> &nbsp;|&nbsp; <strong>Generated:</strong> {{ report.generated_at }}</div>
    <div class="kpis">
      <div class="kpi"><div class="num">{{ findings|length }}</div><div class="lbl">Total</div></div>
      {% for sev, count in counts.items() %}
      <div class="kpi"><div class="num">{{ count }}</div><div class="lbl">{{ sev }}</div></div>
      {% endfor %}
    </div>
    <table>
      <thead>
        <tr>
          <th style="width: 9%;">Rule</th>
          <th style="width: 10%;">Severity</th>
          <th style="width: 7%;">CVSS</th>
          <th style="width: 24%;">Finding</th>
          <th style="width: 25%;">Evidence</th>
          <th style="width: 25%;">Remediation</th>
        </tr>
      </thead>
      <tbody>
        {% for f in findings %}
        <tr>
          <td><code>{{ f.rule_id }}</code></td>
          <td><span class="badge {{ f.severity.value }}">{{ f.severity.value }}</span></td>
          <td>{{ "%.1f"|format(f.cvss_score) }}</td>
          <td><strong>{{ f.title }}</strong><br /><small>{{ f.category }}</small></td>
          <td><code>{{ f.evidence }}</code></td>
          <td>{{ f.remediation }}</td>
        </tr>
        {% else %}
        <tr><td colspan="6">No findings detected.</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</body>
</html>
""",
    autoescape=True,
)


def print_console_report(report: AuditReport, console: Console | None = None) -> None:
    """Render a structured summary table to the terminal."""
    out = console or Console()
    out.print(f"\n[bold]ApiGuard Audit Summary[/bold] — Target: [cyan]{escape(report.target_url)}[/cyan]")

    counts = report.severity_counts()
    summary_line = " | ".join(f"{sev}: {cnt}" for sev, cnt in counts.items())
    out.print(f"Total Findings: [bold]{len(report.findings)}[/bold] ({summary_line})")
    if report.has_execution_errors():
        out.print("[bold yellow]Status: INCOMPLETE[/bold yellow] (connectivity error or failed positive control)")
    out.print()

    table = Table(show_header=True, header_style="bold white on navy_blue")
    table.add_column("Rule", style="dim", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("CVSS", justify="right", no_wrap=True)
    table.add_column("Title")
    table.add_column("Evidence")

    for finding in report.sorted_findings():
        color = SEVERITY_COLORS[finding.severity]
        table.add_row(
            escape(finding.rule_id),
            f"[{color}]{escape(finding.severity.value)}[/{color}]",
            f"{finding.cvss_score:.1f}",
            escape(finding.title),
            escape(finding.evidence),
        )

    out.print(table)


def write_json_report(report: AuditReport, output_path: Path) -> None:
    """Write the audit report to a formatted JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")


def write_html_report(report: AuditReport, output_path: Path) -> None:
    """Write a self-contained HTML audit report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html = HTML_TEMPLATE.render(
        report=report,
        findings=report.sorted_findings(),
        counts=report.severity_counts(),
    )
    output_path.write_text(html, encoding="utf-8")
