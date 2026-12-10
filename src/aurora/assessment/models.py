"""Result models for an assessment run.

A finding states what was observed, where, how sure the tool is, and how far the
security effect was validated. Those axes are separate on purpose:

* ``description`` is the **detected condition** — what was seen in the response;
* ``impact`` is what that condition means, and only what this run supports;
* ``confidence`` is how sure the observation itself is (``low``/``medium``/
  ``high``);
* ``verification`` is how far the *security effect* was demonstrated:

  - ``CONFIRMED`` — this run reproduced the effect the check claims (a traversal
    read a file, the application issued an off-origin redirect, a listed file
    was served);
  - ``POTENTIAL`` — the condition was observed but its impact was not
    demonstrated (a missing header, a reflected marker, an absent CSRF token);
  - ``INCONCLUSIVE`` — something was observed that could not be attributed or
    settled either way (a credential-shaped string whose validity is unverified).

A confirmed observation is therefore not automatically a confirmed
vulnerability: a missing header is certain, and still ``POTENTIAL``, because the
run did not show it being used.

Alongside the narrative evidence

Alongside the narrative evidence, a finding may carry :class:`Evidence`
records — the request metadata that produced it. They are structured so a JSON
consumer can replay the request, and redacted at construction so a report can
never quote a cookie or a token.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from aurora.observability.redaction import redact_text, redact_url

if TYPE_CHECKING:  # pragma: no cover - import for annotations only
    from aurora.net.result import FetchResult

__all__ = [
    "CONFIRMED",
    "Evidence",
    "Finding",
    "INCONCLUSIVE",
    "ORDERED_SEVERITIES",
    "ORDERED_VERIFICATIONS",
    "POTENTIAL",
    "ScanResult",
    "Severity",
    "count_by_severity",
    "count_by_verification",
]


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

#: How the security effect in a finding was validated by this run.
CONFIRMED = "CONFIRMED"
POTENTIAL = "POTENTIAL"
INCONCLUSIVE = "INCONCLUSIVE"

#: Report order, strongest claim first. A report groups by this, not by severity.
ORDERED_VERIFICATIONS: tuple[str, ...] = (CONFIRMED, POTENTIAL, INCONCLUSIVE)

_CLIP = 320


def _clip(text: str, limit: int = _CLIP) -> str:
    collapsed = " ".join(text.split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1] + "…"


@dataclass(frozen=True, slots=True)
class Evidence:
    """One request made during validation, and what it showed.

    ``status_code`` is 0 for a probe whose redirect was refused before the
    second hop was contacted; ``observed`` then carries the refusal.
    """

    label: str
    method: str
    url: str
    status_code: int
    content_type: str
    bytes_received: int
    elapsed_seconds: float
    observed: str = ""

    @classmethod
    def from_result(
        cls,
        label: str,
        result: "FetchResult",
        *,
        observed: str = "",
        method: str = "GET",
    ) -> "Evidence":
        """Build a record from a transport result, with the URL redacted."""

        headers = {name.lower(): value for name, value in result.headers.items()}
        return cls(
            label=label,
            method=method,
            url=redact_url(result.final_url),
            status_code=result.status_code,
            content_type=headers.get("content-type", ""),
            bytes_received=len(result.body),
            elapsed_seconds=round(float(result.elapsed_seconds), 3),
            observed=_clip(redact_text(observed)) if observed else "",
        )

    def describe(self) -> str:
        """A short block for the report, never longer than a few lines."""

        detail = ""
        if self.content_type:
            detail = (
                f" ({self.content_type}, {self.bytes_received} bytes, "
                f"{self.elapsed_seconds:.3f}s)"
            )
        line = f"{self.label}: {self.method} {self.url} -> {self.status_code}{detail}"
        if self.observed:
            line += f"\n  observed: {self.observed}"
        return line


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
    #: Defaults to the weaker claim: a check that forgets to state its
    #: verification must not silently present itself as proved.
    verification: str = POTENTIAL
    impact: str = ""
    cvss_vector: str = ""
    cvss_score: float = 0.0
    records: tuple[Evidence, ...] = ()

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
    #: State-changing actions taken on the operator's behalf (form replays),
    #: recorded so a run never hides what it wrote.
    activity: tuple[str, ...] = ()


def count_by_severity(findings: tuple[Finding, ...] | list[Finding]) -> dict[Severity, int]:
    counts = {severity: 0 for severity in ORDERED_SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def count_by_verification(
    findings: tuple[Finding, ...] | list[Finding],
) -> dict[str, int]:
    counts = {state: 0 for state in ORDERED_VERIFICATIONS}
    for finding in findings:
        counts[finding.verification] = counts.get(finding.verification, 0) + 1
    return counts
