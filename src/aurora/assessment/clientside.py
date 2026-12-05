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

A sink is judged on a bounded region around it — the registered handler's body,
or a window of the surrounding script — never on the whole file: a page ships a
single large script, and an unrelated ``innerHTML`` elsewhere in it says
nothing about the value a particular assignment receives. A rule that names a
runtime source is skipped when that source is not in the same region, because
an assignment of a fixed value is code style rather than a flow this tool can
claim.

Only same-origin script files are fetched, through the enforcing transport, so
the scope policy, the request budget and the rate limiter apply exactly as they
do everywhere else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from aurora.assessment.checks import mask_secrets, secret_matches
from aurora.assessment.models import Evidence, Finding, Severity
from aurora.errors import AuroraError
from aurora.observability.redaction import redact_text
from aurora.scope.urls import normalize_url

__all__ = ["SINK_RULES", "SinkRule", "analyze_script", "script_references"]


@dataclass(frozen=True, slots=True)
class WeakTier:
    """What a sink states when its value is built at runtime but no
    recognised source is in the region.

    The assignment is certain; the attacker's reach is not. Reporting it at a
    lower confidence keeps a markup sink fed by a function argument or a
    template interpolation from disappearing, without ranking it beside a
    sink whose runtime source is visible in the same region.
    """

    confidence: str
    description: str
    impact: str


@dataclass(frozen=True, slots=True)
class SinkRule:
    """One pattern in shipped script, and what it supports claiming.

    ``pattern`` is the sink itself. ``support`` patterns must all match in the
    region around it, ``source`` patterns record whether a runtime source is
    read there — a rule that declares one is skipped without it — and
    ``absent`` patterns disqualify the finding (for example an origin check
    inside the message handler). ``window`` is how far either side of the
    match that region reaches; ``handler`` narrows it to the body of the
    handler registered at the match.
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
    window: int = 400
    handler: bool = False
    #: The weaker statement a rule falls back to when its value is built at
    #: runtime but no declared source matches. ``None`` keeps the rule
    #: silent in that case.
    weak: WeakTier | None = None


#: Sinks worth reporting. Each states what the code does, not what an attacker
#: achieved: the run never executes script, so every one of these is POTENTIAL.
SINK_RULES: tuple[SinkRule, ...] = (
    SinkRule(
        check_id="content.postmessage-sink",
        title="Script accepts cross-window messages and writes them as markup",
        severity=Severity.MEDIUM,
        confidence="high",
        pattern=re.compile(r"""(?i)addEventListener\s*\(\s*["']message["']"""),
        handler=True,
        description=(
            "The served script listens for window messages and its handler "
            "assigns message data to innerHTML. No origin check appears in "
            "that handler, so any window that can post to this page can put "
            "markup into it."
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
            "from a value it also reads at runtime in the same region, so "
            "markup in that value becomes part of the document."
        ),
        impact=(
            "Markup from that value becomes part of the document, and injected "
            "markup executes as script in this origin. No script was executed "
            "by this run, so both ends of the flow are observed in shipped "
            "code and the injection was not demonstrated."
        ),
        remediation=(
            "Build DOM nodes with createElement/textContent, or sanitise the "
            "value with a reviewed library before assigning it as markup."
        ),
        source=(
            re.compile(
                r"location\.(?:hash|search|href|pathname)|document\.URL|"
                r"URLSearchParams|decodeURIComponent|localStorage|sessionStorage|"
                r"\b(?:e|event|evt|msg|message)\.data\b"
            ),
        ),
        weak=WeakTier(
            confidence="low",
            description=(
                "A script shipped by the page assigns markup through "
                "innerHTML from a value it builds at runtime in the same "
                "region, such as a template interpolation or a function "
                "argument. No recognised runtime source for that value was "
                "found, so whether it can carry attacker-controlled markup "
                "was not established."
            ),
            impact=(
                "Markup from that value becomes part of the document. No "
                "recognised source for it was found in this run, so the "
                "injection is not established and no script was executed."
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
            "The script assigns a value read at runtime in the same region to "
            "the browser location. If that value is attacker-influenced, the "
            "visitor can be sent to another origin."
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
            "The script decodes the JWT payload itself and reads its claims in "
            "the browser beside that decode. Whether the server also verifies "
            "the token was not tested."
        ),
        impact=(
            "A claim the browser decoded itself is only as trustworthy as "
            "whoever supplied the token. No token was forged or replayed by "
            "this run."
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
        pattern=re.compile(r"(?<!\.)\bmerge\s*\("),
        description=(
            "The script merges a runtime value into a plain object without a "
            "prototype guard and renders the result. A key such as __proto__ "
            "would change every object in the page rather than one property."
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


#: A value that is only a string literal, so nothing in it is read at
#: runtime. Concatenation, a call, a template interpolation and a bare
#: identifier all fall outside it on purpose: those are the values the weak
#: tier reports instead of dropping.
_FIXED_VALUE = re.compile(
    r"\s*(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`[^`$]*`)\s*(?=;|,|\)|\}|\n|$)"
)


_BOUNDARIES = frozenset(" \t\r\n;{}")


def _left_boundary(text: str, index: int) -> int:
    """Move *index* back to the start of the token it falls inside."""

    while index > 0 and text[index - 1] not in _BOUNDARIES:
        index -= 1
    return index


def _right_boundary(text: str, index: int) -> int:
    """Move *index* forward to the end of the token it falls inside."""

    while index < len(text) and text[index] not in _BOUNDARIES:
        index += 1
    return index


def _masked_context(text: str, start: int, end: int, *, width: int = 260) -> str:
    """A masked snippet around ``text[start:end]`` cut on token edges.

    Cutting at a fixed offset produced snippets that began in the middle of an
    identifier and ended in the middle of a call, which reads as a broken quote
    and hides what the enclosing statement does. Every credential-shaped value
    in the region is masked, including placeholders.
    """

    begin = _left_boundary(text, max(0, start - width // 3))
    stop = _right_boundary(text, min(len(text), begin + width))
    prefix = "…" if begin > 0 else ""
    suffix = "…" if stop < len(text) else ""
    snippet = mask_secrets(text[begin:stop])
    return prefix + " ".join(redact_text(snippet).split()) + suffix


def _fixed_value(code: str, match: re.Match[str]) -> bool:
    """Whether the sink's right-hand side is only a string literal."""

    return bool(_FIXED_VALUE.match(code[match.end() : match.end() + 400]))


def _handler_body(code: str, start: int) -> tuple[int, int] | None:
    """The balanced ``{...}`` body of the handler registered after *start*."""

    opening = code.find("{", start)
    if opening < 0:
        return None
    depth = 0
    for index in range(opening, len(code)):
        character = code[index]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return opening, index + 1
    return None


def _scope(code: str, match: re.Match[str], rule: SinkRule) -> tuple[int, int]:
    """The region a rule is judged on: its handler body or a bounded window."""

    if rule.handler:
        body = _handler_body(code, match.end())
        if body is not None:
            return body
        # A concise handler (no braces) still has to be judged, so fall back
        # to a narrow window after the registration.
        return match.end(), match.end() + rule.window
    return max(0, match.start() - rule.window), match.end() + rule.window


def _declaration(code: str, match: re.Match[str]) -> bool:
    """Whether the match is a function definition rather than a call."""

    head = code[max(0, match.start() - 12) : match.start()].rstrip()
    return head.endswith("function")


def _distance(
    match: re.Match[str], rule: SinkRule, scope: str, scope_start: int
) -> int:
    """How close the rule's other end is to this match, in characters."""

    best = len(scope) + 1
    for pattern in rule.source or rule.support:
        for found in pattern.finditer(scope):
            best = min(best, abs(scope_start + found.start() - match.start()))
    return best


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
        # Mask the whole region around the first reported value, not only the
        # values that were reported: a value under a credential-named key is
        # masked even when it is too short or too placeholder-like to report.
        first_value = secrets[0][1]
        index = text.find(first_value)
        evidence = _masked_context(
            text,
            index if index >= 0 else 0,
            index + len(first_value) if index >= 0 else 0,
        )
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
        candidates: list[tuple[bool, bool, int, re.Match[str]]] = []
        for match in rule.pattern.finditer(code):
            start, stop = _scope(code, match, rule)
            scope = code[start:stop]
            if rule.support and not all(
                pattern.search(scope) for pattern in rule.support
            ):
                continue
            if rule.absent and any(
                pattern.search(scope) for pattern in rule.absent
            ):
                continue
            sourced = bool(rule.source) and any(
                pattern.search(scope) for pattern in rule.source
            )
            weak = False
            if rule.source and not sourced:
                # The rule states a flow between a runtime source and this
                # sink. Without the source in the region the assignment may
                # be a fixed value — code style — or a value built at
                # runtime from something this tool does not recognise; the
                # second is still worth reporting, at a lower confidence.
                if rule.weak is None or _fixed_value(code, match):
                    continue
                weak = True
            candidates.append(
                (
                    weak,
                    _declaration(code, match),
                    _distance(match, rule, scope, start),
                    match,
                )
            )
        if not candidates:
            continue
        # A sink whose source is in its region outranks a weak one; among
        # equals, a call beside the query parsing is worth quoting, so a
        # definition only wins when nothing else matches.
        candidates.sort(
            key=lambda item: (item[0], item[1], item[2], item[3].start())
        )
        weak = candidates[0][0]
        match = candidates[0][3]
        tier = rule.weak if weak else None
        evidence = _masked_context(code, match.start(), match.end())
        if tier is None and rule.source:
            evidence += (
                " A runtime source for it is read in the same region of "
                "the script, so both ends of the flow are in shipped code."
            )
        findings.append(
            Finding(
                check_id=rule.check_id,
                title=rule.title,
                severity=rule.severity,
                url=url,
                description=tier.description if tier else rule.description,
                evidence=evidence,
                remediation=rule.remediation,
                confidence=tier.confidence if tier else rule.confidence,
                verification="POTENTIAL",
                impact=tier.impact if tier else rule.impact,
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
