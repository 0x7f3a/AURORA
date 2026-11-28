"""Result models for an assessment run.

A finding states what was observed, where, how sure the tool is, and whether it
was *verified* or merely *possible*. Those two axes are separate on purpose: a
reflected payload proves the application echoed markup back, it does not prove a
browser executed anything, so the finding is ``POTENTIAL`` even when the
reflection itself is ``CONFIRMED``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

__all__ = ["Finding", "ScanResult", "Severity", "count_by_severity"]


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

#: Report order, most severe first.
ORDERED_SEVERITIES: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


@dataclass(frozen=True, slots=True)
class Finding:
    """One observation that is worth an operator's attention."""

    check_id: str
    title: str
    severity: Severity
    url: str
    description: str
    evidence: str
    remediation: str
    confidence: str = "high"
    verification: str = "CONFIRMED"

    def sort_key(self) -> tuple[int, str, str]:
        return (-self.severity.rank, self.url, self.check_id)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Everything the report needs to be written without the network."""

    target: str
    scope_rule: str
    started_at: str
    finished_at: str
    duration_seconds: float
    pages: tuple[str, ...]
    findings: tuple[Finding, ...]
    errors: tuple[str, ...]
    skipped: tuple[str, ...]
    requests_made: int
    passive_only: bool


def count_by_severity(findings: tuple[Finding, ...] | list[Finding]) -> dict[Severity, int]:
    counts = {severity: 0 for severity in ORDERED_SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts
