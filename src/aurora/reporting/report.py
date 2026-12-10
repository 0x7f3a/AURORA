"""Report rendering.

Three formats, one data model. Markdown is for reading and sharing, plain text
is for a terminal, a ticket or an email that mangles markup, and JSON is for a
pipeline that wants to re-score or diff results.

Nothing here makes a request or reads the database: a report is a pure function
of a :class:`aurora.assessment.models.ScanResult`, so it can be re-rendered
later without touching the target again.

Findings are grouped by verification state before severity, because "we proved
this" and "this looks likely" are different claims and a reader must not have to
infer which is which from a severity colour. Evidence is reproduced as captured,
except cookie evidence, which the checks already reduce to the cookie name and
flags — a report must never contain a session token.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from aurora import DISPLAY_VERSION
from aurora.assessment.models import (
    ORDERED_SEVERITIES,
    ORDERED_VERIFICATIONS,
    Finding,
    ScanResult,
    count_by_severity,
    count_by_verification,
)

__all__ = [
    "ReportContext",
    "render_json",
    "render_markdown",
    "render_text",
    "write_reports",
]

_LIMITATIONS = (
    "Only GET is sent unless the operator asks for it: a POST is used only by "
    "the opt-in form replay, only to the origin of a discovered form, only when "
    "the form carries an anti-CSRF token, and never to a password field. "
    "AURORA does not log in: a session is supplied as a cookie jar. No "
    "JavaScript is executed, so findings that need client-side rendering are "
    "out of reach.",
    "Validation confirms the effect it probes and nothing further: a traversal "
    "finding reproduces the read of one well-known file, an error-based SQL "
    "injection finding reproduces a database error, an open redirect finding "
    "reproduces the Location the application issued. No data is extracted and no "
    "exploit chain is completed.",
    "Missing-header findings are hardening observations and stay POTENTIAL: the "
    "header's absence is certain, its impact is not. Severity rises only when "
    "another finding from the same run supplies that impact (a reflected injection "
    "raising the CSP finding, a password form raising the framing finding).",
    "Coverage is bounded by the page and request caps of the run, by the scope "
    "rules in config.json, and by links reachable from the target without "
    "logging in.",
    "Absence of a finding is not proof of absence. This is a baseline "
    "assessment, not a guarantee.",
)


@dataclass(frozen=True, slots=True)
class ReportContext:
    """Metadata that is not part of the scan itself."""

    operator: str
    version: str = DISPLAY_VERSION
    program: str = "AURORA"


def _severity_summary(result: ScanResult) -> list[tuple[str, int]]:
    counts = count_by_severity(result.findings)
    return [(severity.value.upper(), counts[severity]) for severity in ORDERED_SEVERITIES]


def _verification_summary(result: ScanResult) -> list[tuple[str, int]]:
    counts = count_by_verification(result.findings)
    return [(state, counts[state]) for state in ORDERED_VERIFICATIONS]


_GROUP_TITLES = {
    "CONFIRMED": "Confirmed findings",
    "POTENTIAL": "Potential findings",
    "INCONCLUSIVE": "Inconclusive findings",
}


def _groups(result: ScanResult) -> list[tuple[str, list[Finding]]]:
    """Split findings by verification state, strongest claim first."""

    grouped: dict[str, list[Finding]] = {state: [] for state in ORDERED_VERIFICATIONS}
    for finding in result.findings:
        grouped.setdefault(finding.verification, []).append(finding)
    return [
        (_GROUP_TITLES.get(state, f"{state.title()} findings"), grouped[state])
        for state in ORDERED_VERIFICATIONS
        if grouped[state]
    ]


def _mode(result: ScanResult) -> str:
    return "passive only" if result.passive_only else "passive + active validation"


def _finding_markdown(index: int, finding: Finding) -> list[str]:
    score = (
        f"{finding.cvss_score:.1f} ({finding.cvss_vector})"
        if finding.cvss_vector
        else "not scored"
    )
    lines = [
        f"### {index}. [{finding.severity.value.upper()}] {finding.title}",
        "",
        f"- **Check:** `{finding.check_id}`",
        f"- **URL:** `{finding.url}`",
        f"- **CVSS:** {score}",
        f"- **Confidence:** {finding.confidence}",
        f"- **Verification:** {finding.verification}",
        "",
        "**Observed**",
        "",
        finding.description,
        "",
    ]
    if finding.impact:
        lines.extend(["**Impact**", "", finding.impact, ""])
    lines.extend(["**Evidence**", ""])
    for record in finding.records:
        for record_line in record.describe().splitlines():
            lines.append(f"    {record_line}")
    # Indented code block: evidence is reproduced verbatim and must not be
    # reinterpreted as Markdown.
    for evidence_line in finding.evidence.splitlines() or [""]:
        lines.append(f"    {evidence_line}" if evidence_line.strip() else "")
    lines.extend(["", "**Remediation**", "", finding.remediation, ""])
    return lines


def render_markdown(result: ScanResult, context: ReportContext) -> str:
    """Render the report as Markdown."""

    lines: list[str] = [
        f"# {context.program} assessment report",
        "",
        f"**Target:** `{result.target}`  ",
        f"**Scope rule:** `{result.scope_rule}`  ",
        f"**Operator:** {context.operator}  ",
        f"**{context.program}:** {context.version}  ",
        f"**Started:** {result.started_at}  ",
        f"**Finished:** {result.finished_at}  ",
        f"**Duration:** {result.duration_seconds:.1f}s  ",
        f"**Requests:** {result.requests_made}  ",
        f"**Mode:** {_mode(result)}  ",
        "",
        "## Summary",
        "",
        "| Severity | Findings |",
        "| --- | --- |",
    ]
    for label, count in _severity_summary(result):
        lines.append(f"| {label} | {count} |")
    lines.append(f"| **Total** | **{len(result.findings)}** |")
    lines.append("")
    lines.extend(["| Verification | Findings |", "| --- | --- |"])
    for state, count in _verification_summary(result):
        lines.append(f"| {state} | {count} |")
    lines.append("")
    lines.append(
        "CONFIRMED means this run demonstrated the security effect the check "
        "describes: a file was read from outside the web root, a redirect was "
        "issued to another origin, an exposed file was served. POTENTIAL means "
        "the condition was observed but its impact was not demonstrated — a "
        "missing header, a reflected marker, an absent CSRF token. INCONCLUSIVE "
        "means something was observed that could not be settled, such as a "
        "credential-shaped string whose validity is unverified. A confirmed "
        "observation is therefore not automatically a confirmed vulnerability."
    )
    lines.append("")

    if not result.findings:
        lines.extend(
            [
                "No findings were produced by the checks that ran. See Coverage and "
                "Limitations before reading that as a clean result.",
                "",
            ]
        )

    index = 0
    for heading, group in _groups(result):
        if not group:
            continue
        lines.extend([f"## {heading} ({len(group)})", ""])
        for finding in group:
            index += 1
            lines.extend(_finding_markdown(index, finding))

    lines.extend(["## Coverage", "", f"Pages fetched ({len(result.pages)}):", ""])
    if result.pages:
        lines.extend([f"- `{page}`" for page in result.pages])
    else:
        lines.append("- none — the target did not return a usable response")
    lines.append("")

    if result.activity:
        lines.extend(["Activity (state-changing actions taken):", ""])
        lines.extend([f"- {item}" for item in result.activity])
        lines.append("")
    if result.skipped:
        lines.extend(["Skipped (scope or redirect refusal):", ""])
        lines.extend([f"- {item}" for item in result.skipped])
        lines.append("")
    if result.errors:
        lines.extend(["Errors during the run:", ""])
        lines.extend([f"- {item}" for item in result.errors])
        lines.append("")

    lines.extend(["## Limitations", ""])
    lines.extend([f"- {item}" for item in _LIMITATIONS])
    lines.append("")
    return "\n".join(lines)


def _text_finding(index: int, finding: Finding) -> list[str]:
    lines = [
        f"[{index}] {finding.severity.value.upper()}  {finding.title}",
        f"    check       {finding.check_id}",
        f"    url         {finding.url}",
        f"    cvss        {finding.cvss_score:.1f} {finding.cvss_vector}".rstrip(),
        f"    confidence  {finding.confidence}",
        f"    verified    {finding.verification}",
        "    observed",
    ]
    for line in finding.description.splitlines() or [""]:
        lines.append(f"      {line}")
    if finding.impact:
        lines.append("    impact")
        for line in finding.impact.splitlines():
            lines.append(f"      {line}")
    lines.append("    evidence")
    for record in finding.records:
        for line in record.describe().splitlines():
            lines.append(f"      {line}")
    for line in finding.evidence.splitlines() or [""]:
        lines.append(f"      {line}")
    lines.append("    remediation")
    for line in finding.remediation.splitlines() or [""]:
        lines.append(f"      {line}")
    lines.append("")
    return lines


def render_text(result: ScanResult, context: ReportContext) -> str:
    """Render the report as plain text."""

    heading = f"{context.program} ASSESSMENT REPORT"
    lines = [
        heading,
        "=" * len(heading),
        "",
        f"target      {result.target}",
        f"scope       {result.scope_rule}",
        f"operator    {context.operator}",
        f"version     {context.version}",
        f"started     {result.started_at}",
        f"finished    {result.finished_at}",
        f"duration    {result.duration_seconds:.1f}s",
        f"requests    {result.requests_made}",
        f"mode        {_mode(result)}",
        "",
        "SUMMARY",
        "-" * 7,
    ]
    for label, count in _severity_summary(result):
        lines.append(f"  {label.lower():<10}{count}")
    lines.append(f"  {'total':<10}{len(result.findings)}")
    for state, count in _verification_summary(result):
        lines.append(f"  {state.lower():<13}{count}")
    lines.append("")

    if result.findings:
        index = 0
        for heading_text, group in _groups(result):
            if not group:
                continue
            lines.extend([heading_text.upper(), "-" * len(heading_text), ""])
            for finding in group:
                index += 1
                lines.extend(_text_finding(index, finding))
    else:
        lines.extend(
            [
                "FINDINGS",
                "-" * 8,
                "No findings were produced by the checks that ran.",
                "",
            ]
        )

    lines.extend(["COVERAGE", "-" * 8, f"pages fetched: {len(result.pages)}"])
    for page in result.pages or ["none"]:
        lines.append(f"  {page}")
    if result.activity:
        lines.append(f"activity: {len(result.activity)}")
        for item in result.activity:
            lines.append(f"  {item}")
    if result.skipped:
        lines.append(f"skipped: {len(result.skipped)}")
        for item in result.skipped:
            lines.append(f"  {item}")
    if result.errors:
        lines.append(f"errors: {len(result.errors)}")
        for item in result.errors:
            lines.append(f"  {item}")
    lines.append("")

    lines.extend(["LIMITATIONS", "-" * 11])
    for item in _LIMITATIONS:
        lines.append(f"  - {item}")
    lines.append("")
    return "\n".join(lines)


def _finding_json(finding: Finding) -> dict[str, object]:
    return {
        "check_id": finding.check_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "verification": finding.verification,
        "confidence": finding.confidence,
        "url": finding.url,
        "description": finding.description,
        "impact": finding.impact,
        "cvss": {
            "vector": finding.cvss_vector,
            "score": finding.cvss_score,
        },
        "evidence": {
            "summary": finding.evidence,
            "requests": [
                {
                    "label": record.label,
                    "method": record.method,
                    "url": record.url,
                    "status_code": record.status_code,
                    "content_type": record.content_type,
                    "bytes_received": record.bytes_received,
                    "elapsed_seconds": record.elapsed_seconds,
                    "observed": record.observed,
                }
                for record in finding.records
            ],
        },
        "remediation": finding.remediation,
    }


def render_json(result: ScanResult, context: ReportContext) -> str:
    """Render the report as JSON, with the same content as the other formats."""

    payload = {
        "schema": "aurora.report/1",
        "program": context.program,
        "version": context.version,
        "operator": context.operator,
        "target": result.target,
        "scope_rule": result.scope_rule,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "duration_seconds": round(result.duration_seconds, 3),
        "mode": "passive" if result.passive_only else "passive+active",
        "requests_made": result.requests_made,
        "summary": {
            "total": len(result.findings),
            "severity": {
                label.lower(): count for label, count in _severity_summary(result)
            },
            "verification": {
                state.lower(): count for state, count in _verification_summary(result)
            },
        },
        "findings": [_finding_json(finding) for finding in result.findings],
        "coverage": {
            "pages": list(result.pages),
            "skipped": list(result.skipped),
            "errors": list(result.errors),
            "activity": list(result.activity),
        },
        "limitations": list(_LIMITATIONS),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _safe_host(target: str) -> str:
    authority = target.split("://", 1)[-1].split("/", 1)[0]
    return "".join(
        character if character.isalnum() or character in ".-" else "-"
        for character in authority
    ).strip("-") or "target"


def default_stem(result: ScanResult) -> str:
    stamp = result.started_at.replace("-", "").replace(":", "").replace("T", "-").rstrip("Z")
    return f"scan-{_safe_host(result.target)}-{stamp}"


def write_reports(
    result: ScanResult,
    directory: Path,
    context: ReportContext,
    *,
    formats: tuple[str, ...] = ("md", "txt"),
    stem: str | None = None,
) -> list[Path]:
    """Write the requested formats and return the paths, in render order."""

    directory.mkdir(parents=True, exist_ok=True)
    name = stem or default_stem(result)
    written: list[Path] = []
    for kind in formats:
        if kind == "md":
            path = directory / f"{name}.md"
            path.write_text(render_markdown(result, context), encoding="utf-8")
        elif kind == "txt":
            path = directory / f"{name}.txt"
            path.write_text(render_text(result, context), encoding="utf-8")
        elif kind == "json":
            path = directory / f"{name}.json"
            path.write_text(render_json(result, context), encoding="utf-8")
        else:  # pragma: no cover - guarded by the CLI choices
            raise ValueError(f"unsupported report format {kind!r}")
        written.append(path)
    return written
