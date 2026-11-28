"""Report rendering.

Two formats, one data model. Markdown is for reading and sharing; plain text is
for a terminal, a ticket or an email that mangles markup.

Nothing here makes a request or reads the database: a report is a pure function
of a :class:`aurora.assessment.models.ScanResult`, so it can be re-rendered
later without touching the target again.

Evidence is reproduced as captured, except cookie evidence, which the checks
already reduce to the cookie name and flags — a report must never contain a
session token.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from aurora import DISPLAY_VERSION
from aurora.assessment.models import (
    ORDERED_SEVERITIES,
    Finding,
    ScanResult,
    count_by_severity,
)

__all__ = ["ReportContext", "render_markdown", "render_text", "write_reports"]

_LIMITATIONS = (
    "Only GET requests are sent. No form is submitted, no authentication is "
    "performed and no JavaScript is executed, so findings that need a session or "
    "client-side rendering are out of reach.",
    "Reflected-input and database-error findings are reported as POTENTIAL: the "
    "response changed in a way that indicates the flaw, but no payload was "
    "weaponised and no data was extracted.",
    "Missing-header findings are hardening observations, not exploitable defects "
    "on their own; severity stays low or informational for that reason.",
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
        f"**Mode:** {'passive only' if result.passive_only else 'passive + active probes'}  ",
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

    if not result.findings:
        lines.extend(
            [
                "No findings were produced by the checks that ran. See Coverage and "
                "Limitations before reading that as a clean result.",
                "",
            ]
        )

    if result.findings:
        lines.extend(["## Findings", ""])
        for index, finding in enumerate(result.findings, start=1):
            lines.extend(
                [
                    f"### {index}. [{finding.severity.value.upper()}] {finding.title}",
                    "",
                    f"- **Check:** `{finding.check_id}`",
                    f"- **URL:** `{finding.url}`",
                    f"- **Confidence:** {finding.confidence}",
                    f"- **Verification:** {finding.verification}",
                    "",
                    finding.description,
                    "",
                    "**Evidence**",
                    "",
                ]
            )
            # Indented code block: evidence is reproduced verbatim and must not
            # be reinterpreted as Markdown.
            for evidence_line in finding.evidence.splitlines() or [""]:
                lines.append(f"    {evidence_line}" if evidence_line.strip() else "")
            lines.extend(["", "**Remediation**", "", finding.remediation, ""])

    lines.extend(["## Coverage", "", f"Pages fetched ({len(result.pages)}):", ""])
    if result.pages:
        lines.extend([f"- `{page}`" for page in result.pages])
    else:
        lines.append("- none — the target did not return a usable response")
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
        f"    confidence  {finding.confidence}",
        f"    verified    {finding.verification}",
        "    description",
    ]
    for line in finding.description.splitlines() or [""]:
        lines.append(f"      {line}")
    lines.append("    evidence")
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
        f"mode        {'passive only' if result.passive_only else 'passive + active probes'}",
        "",
        "SUMMARY",
        "-" * 7,
    ]
    for label, count in _severity_summary(result):
        lines.append(f"  {label.lower():<10}{count}")
    lines.append(f"  {'total':<10}{len(result.findings)}")
    lines.append("")

    if result.findings:
        lines.extend(["FINDINGS", "-" * 8, ""])
        for index, finding in enumerate(result.findings, start=1):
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
        else:  # pragma: no cover - guarded by the CLI choices
            raise ValueError(f"unsupported report format {kind!r}")
        written.append(path)
    return written
