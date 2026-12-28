"""Core data models for ApiGuard findings and audit reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


class Severity(StrEnum):
    """Normalized severity ratings aligned with CVSS qualitative tiers."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @classmethod
    def parse(cls, raw: str) -> Severity:
        """Parse a severity string case-insensitively or raise ValueError."""
        normalized = raw.strip().lower()
        for member in cls:
            if member.value.lower() == normalized:
                return member
        valid = ", ".join(m.value for m in cls)
        raise ValueError(f"Invalid severity {raw!r}; expected one of: {valid}.")


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def is_incomplete_http_status(status_code: int) -> bool:
    """Return True if an HTTP 429 or 5xx status prevented reliable evaluation."""
    return status_code == 429 or 500 <= status_code <= 599


@dataclass(slots=True)
class Finding:
    """Represents a single verified security or configuration finding."""

    rule_id: str
    title: str
    category: str
    severity: Severity
    cvss_score: float
    target: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        """Serialize finding into a JSON-friendly dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class AuditReport:
    """Aggregates findings and metadata for an ApiGuard assessment run."""

    target_url: str
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    findings: list[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        """Append a finding to the report."""
        self.findings.append(finding)

    def extend(self, findings: list[Finding]) -> None:
        """Append multiple findings to the report."""
        self.findings.extend(findings)

    def has_execution_errors(self) -> bool:
        """Return True if any probe failed, hit 429/5xx, redirected unexpectedly, or failed control."""
        return any(
            f.category in {"Connectivity", "ControlFailure", "ExecutionError", "RedirectWarning"}
            for f in self.findings
        )

    def sorted_findings(self) -> list[Finding]:
        """Return findings sorted from highest to lowest severity."""
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER[f.severity], -f.cvss_score, f.rule_id),
        )

    def severity_counts(self) -> dict[str, int]:
        """Count findings grouped by severity label."""
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, object]:
        """Serialize full report to a dictionary."""
        return {
            "target_url": self.target_url,
            "generated_at": self.generated_at,
            "summary": {
                "total": len(self.findings),
                "audit_incomplete": self.has_execution_errors(),
                "has_execution_errors": self.has_execution_errors(),
                "by_severity": self.severity_counts(),
            },
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
