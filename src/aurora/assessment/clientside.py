"""Checks over the JavaScript a page ships.

A single-page application keeps its behaviour in script, so the server response
is only the shell: the routes, the sinks and the configuration live in the
script text. This module reads that text, never executes it, and keeps the same
separation between detection and effect as the rest of the tool:

* a credential-shaped string in shipped script is ``INCONCLUSIVE``: it is
  published to every visitor, and whether it is live was not verified;
* a sink (a place where a runtime value becomes markup, a navigation target or
  an authorization decision) is observed code, so the finding is ``POTENTIAL``:
  the run did not execute it and cannot show the effect.

Only same-origin script files are fetched, through the enforcing transport, so
the scope policy, the request budget and the rate limiter apply exactly as they
do everywhere else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from aurora.assessment.checks import secret_matches
from aurora.assessment.models import Evidence, Finding, Severity
from aurora.errors import AuroraError
from aurora.observability.redaction import redact_text
from aurora.scope.urls import normalize_url

__all__ = ["SINK_RULES", "SinkRule", "analyze_script", "script_references"]


@dataclass(frozen=True, slots=True)
class SinkRule:
    """One pattern in shipped script, and what it supports claiming.

    ``pattern`` is the sink itself. ``support`` patterns must all match
    somewhere in the same script, ``source`` patterns record whether a runtime
    source is read in the same script, and ``absent`` patterns disqualify the
    finding (for example an origin check next to a message handler).
    """

    check_id: str
    title: str
    severity: Severity
    confidence: str
    pattern: re.Pattern[str]
    description: str
    impact: str
    remediation: str
    support: tuple[re.Pattern[str], ...] = ()
    source: tuple[re.Pattern[str], ...] = ()
    absent: tuple[re.Pattern[str], ...] = ()


#: Sinks worth reporting. Each states what the code does, not what an attacker
#: achieved: the run never executes script, so every one of these is POTENTIAL.
SINK_RULES: tuple[SinkRule, ...] = (
    SinkRule(
        check_id="content.postmessage-sink",
        title="Script accepts cross-window messages and writes them as markup",
        severity=Severity.MEDIUM,
        confidence="high",
        pattern=re.compile(r"""(?i)addEventListener\s*\(\s*["']message["']"""),
        description=(
            "The served script listens for window messages and assigns message "
            "data to innerHTML. The handler carries no origin check, so any "
            "window that can post to this page can put markup into it."
        ),
        impact=(
            "A message from another window reaches markup in this page. The run "
            "did not send one, so the execution was not reproduced."
        ),
        remediation=(
            "Compare the message origin against an allowlist before using the "
            "data, and assign it with textContent rather than innerHTML."
        ),
        support=(re.compile(r"\binnerHTML\b"),),
        absent=(
            re.compile(r"(?i)\borigin\b"),
            re.compile(r"(?i)event\.source\b|\be\.source\b"),
        ),
    ),
    SinkRule(
        check_id="content.dom-html-sink",
        title="Script builds page markup from a runtime value with innerHTML",
        severity=Severity.MEDIUM,
        confidence="medium",
        pattern=re.compile(r"\binnerHTML\s*="),
        description=(
            "A script shipped by the page assigns markup through innerHTML "
            "from a value it reads at runtime, so markup in that value becomes "
            "part of the document."
        ),
        impact=(
            "Markup from that value runs as script in this origin. No script "
            "was executed by this run, so the sink is observed in shipped code "
            "and the injection was not demonstrated."
        ),
        remediation=(
            "Build DOM nodes with createElement/textContent, or sanitise the "
            "value with a reviewed library before assigning it as markup."
        ),
        source=(
            re.compile(
                r"location\.(?:hash|search|href|pathname)|document\.URL|"
                r"URLSearchParams|decodeURIComponent|localStorage|sessionStorage"
            ),
        ),
    ),
    SinkRule(
        check_id="content.open-redirect-sink",
        title="Script navigates to a URL it reads from the page's own state",
        severity=Severity.LOW,
        confidence="medium",
        pattern=re.compile(
            r"location\.(?:href\s*=|assign\s*\(|replace\s*\()|window\.location\s*="
        ),
        description=(
            "The script assigns a value read at runtime to the browser "
            "location. If that value is attacker-influenced, the visitor can "
            "be sent to another origin."
        ),
        impact=(
            "The run did not cause a navigation, so no redirect was "
            "reproduced; the assignment is observed in shipped code."
        ),
        remediation=(
            "Resolve redirect targets against an allowlist of paths on this "
            "origin instead of assigning a caller-supplied URL."
        ),
        source=(
            re.compile(
                r"URLSearchParams|location\.(?:hash|search)|params\.get|"
                r"decodeURIComponent"
            ),
        ),
    ),
    SinkRule(
        check_id="content.client-authorization",
        title="Script decides what the visitor may do from browser storage",
        severity=Severity.MEDIUM,
        confidence="high",
        pattern=re.compile(r"(?i)\brole\b\s*===?\s*[\"'][^\"']+[\"']"),
        description=(
            "The script compares a role read from browser storage and renders "
            "privileged content when it matches, so the decision lives on the "
            "client."
        ),
        impact=(
            "Anyone who can edit that storage value changes the decision. The "
            "run did not attempt it, so no access was obtained and the server "
            "side was not tested."
        ),
        remediation=(
            "Enforce authorization on the server for every privileged resource; "
            "the client may only hide what the server already refused to send."
        ),
        support=(
            re.compile(
                r"(?i)\blocalStorage\b|\bsessionStorage\b|\bls\.get\b|"
                r"\bgetItem\b"
            ),
        ),
    ),
    SinkRule(
        check_id="content.jwt-client-side",
        title="Script decodes a JWT and trusts its claims",
        severity=Severity.MEDIUM,
        confidence="medium",
        pattern=re.compile(r"\batob\s*\([^)]*split\s*\(\s*[\"']\.[\"']"),
        description=(
            "The script decodes the JWT payload itself and reads its claims "
            "locally; nothing in the page verifies the signature."
        ),
        impact=(
            "A token the page cannot verify is only as trustworthy as whoever "
            "supplied it. No token was forged or replayed by this run."
        ),
        remediation=(
            "Keep token verification on the server and never gate privileged "
            "content on claims the browser decoded itself."
        ),
        support=(re.compile(r"(?i)\brole\b|\bclaims\b|\bJWT\b|\bsub\b"),),
    ),
    SinkRule(
        check_id="content.prototype-merge",
        title="Query parameters are merged into an object without a prototype guard",
        severity=Severity.LOW,
        confidence="medium",
        pattern=re.compile(r"\bmerge\s*\("),
        description=(
            "The script merges query parameters into a plain object and renders "
            "the result. A key such as __proto__ would change every object in "
            "the page rather than one property."
        ),
        impact=(
            "Prototype pollution can change behaviour far from the merge site. "
            "The run did not send such a key, so the effect was not shown."
        ),
        remediation=(
            "Merge into Object.create(null), skip __proto__ and constructor "
            "keys, or use a library that does both."
        ),
        support=(
            re.compile(
                r"qsToObj|URLSearchParams|Object\.fromEntries|parse_qs|"
                r"searchParams"
            ),
        ),
        absent=(re.compile(r"__proto__|Object\.create\(\s*null\s*\)"),),
    ),
)

_SECRET_TITLE = "Client-side script contains a credential-shaped string"
_SECRET_DESCRIPTION = (
    "A script shipped to every visitor contains a string shaped like {label}. "
    "Anyone who loads the page can read it. Whether it is a live credential "
    "was not verified, and this tool does not use credentials to find out."
)
_SECRET_IMPACT = (
    "If the value is live, whoever reads the page holds it. Validity is "
    "unverified, so the finding states a published credential-shaped string, "
    "not a compromised account."
)
_SECRET_REMEDIATION = (
    "Keep secrets on the server and ship only what the browser may see. Rotate "
    "any value that was published."
)


def _context(text: str, needle: str, *, width: int = 180) -> str:
    index = text.find(needle)
    if index < 0:
        start = 0
    else:
        start = max(0, index - width // 3)
    return " ".join(redact_text(text[start : start + width]).split())


_COMMENTS = re.compile(r"(?m)(?<=\s)//[^\n]*|^//[^\n]*|/\*.*?\*/", re.DOTALL)


def _strip_comments(text: str) -> str:
    """Drop script comments before the structural checks.

    A comment such as ``// postMessage without origin check`` contains the very
    word a rule looks for to disqualify the finding, so the prose would hide
    the code it describes. Comments stay in the evidence snippet.
    """

    return _COMMENTS.sub(" ", text)


def analyze_script(
    text: str,
    url: str,
    record: Evidence,
    *,
    label: str = "inline script",
) -> list[Finding]:
    """Report credentials and sinks in one script, without executing it."""

    if not text.strip():
        return []

    findings: list[Finding] = []
    secrets = secret_matches(text)
    if secrets:
        labels = list(dict.fromkeys(shape for shape, _value in secrets))
        # Mask the whole script before cutting the snippet, so a value that
        # falls on the window edge is redacted too instead of half-printed.
        masked_text = text
        for _shape, value in secrets:
            masked_text = masked_text.replace(value, "<redacted>")
        evidence = _context(masked_text, "<redacted>")
        findings.append(
            Finding(
                check_id="content.hardcoded-secret",
                title=_SECRET_TITLE,
                severity=Severity.MEDIUM,
                url=url,
                description=_SECRET_DESCRIPTION.format(
                    label=" and ".join(labels)
                ),
                evidence=evidence,
                remediation=_SECRET_REMEDIATION,
                confidence="medium",
                verification="INCONCLUSIVE",
                impact=_SECRET_IMPACT,
                records=(record,),
            )
        )

    code = _strip_comments(text)
    for rule in SINK_RULES:
        match = rule.pattern.search(code)
        if match is None:
            continue
        if rule.support and not all(
            pattern.search(code) for pattern in rule.support
        ):
            continue
        if rule.absent and any(
            pattern.search(code) for pattern in rule.absent
        ):
            continue
        evidence = _context(text, match.group(0))
        if rule.source and any(pattern.search(code) for pattern in rule.source):
            evidence += (
                " A runtime source for it is read in the same script, so both "
                "ends of the flow are in shipped code."
            )
        findings.append(
            Finding(
                check_id=rule.check_id,
                title=rule.title,
                severity=rule.severity,
                url=url,
                description=rule.description,
                evidence=evidence,
                remediation=rule.remediation,
                confidence=rule.confidence,
                verification="POTENTIAL",
                impact=rule.impact,
                records=(record,),
            )
        )
    return findings


def script_references(page: object) -> tuple[str, ...]:
    """Same-origin script files referenced by *page*, resolved in order."""

    document = getattr(page, "document", None)
    final_url = getattr(page, "final_url", None)
    if document is None or not final_url:
        return []
    try:
        base = normalize_url(final_url)
    except AuroraError:
        return []

    references: list[str] = []
    for source in document.scripts:
        try:
            resolved = normalize_url(source, base=final_url)
        except AuroraError:
            continue  # data:, javascript:, malformed — not a file to fetch
        if (resolved.scheme, resolved.host, resolved.port) != (
            base.scheme,
            base.host,
            base.port,
        ):
            continue
        text = resolved.to_url()
        if text not in references:
            references.append(text)
    return tuple(references)
