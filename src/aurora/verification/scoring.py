"""The scoring rule table: one vector and one impact statement per check.

Keeping this in a single table rather than inline in each check has two
effects. The numbers can be reviewed and argued about without reading the
probes, and a check cannot quietly pick a flattering vector for itself.

Severity is not assigned by a check in this module: the table supplies the
vector, and :func:`calibrate` raises a hardening observation only when another
finding from the same run supplies the impact it was missing. A missing header
stays an informational or low observation unless the application was *shown*
doing the thing that makes it matter.

An empty ``impact`` on a finding is filled from the table; a non-empty one is
kept, because a check that matched a specific line knows more about what it
proved than a family-wide sentence does.
"""

from __future__ import annotations

from dataclasses import replace

from aurora.assessment.models import POTENTIAL, Finding, Severity
from aurora.errors import AuroraError
from aurora.scope.urls import url_origin
from aurora.verification.cvss import CvssError, base_score, severity_band

__all__ = ["ELEVATED", "IMPACT_DEFAULT", "VECTORS", "apply", "calibrate", "score"]

#: Vectors that describe an effect the check actually demonstrated.
VECTORS: dict[str, tuple[str, str]] = {
    "xss.reflected": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "An attacker who gets a crafted link opened can run script in the "
        "victim's session, read page content and act as the user. The probe "
        "shows the markup is reflected unencoded; script execution itself was "
        "not driven by this run.",
    ),
    "sqli.error-based": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A quote in this parameter reaches the database and changes the query. "
        "That is the condition for reading arbitrary data from it; no data was "
        "read and no write was attempted.",
    ),
    "sqli.boolean-differential": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A tautology and a contradiction in this value return different results, "
        "so the value is read as SQL rather than passed as a parameter. That is "
        "the condition for reading arbitrary data from the database; no data "
        "outside the rendered pages was read and no write was attempted.",
    ),
    "idor.object-reference": (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
        "A client with no session reached another record by counting identifiers. "
        "Whether that record belongs to a different user, and whether the "
        "endpoint authorizes per user, was not established: the run did not sign "
        "in and did not read the record's contents.",
    ),
    "lfi.path-traversal": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A traversal sequence in this parameter returns a file from outside the "
        "web root. Whoever can send the request reads files the application can "
        "read — configuration, credentials, source. Only /etc/passwd was read.",
    ),
    "ssti.expression-evaluated": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        "An attacker can run expressions in the server-side template engine. "
        "That reaches the engine's own objects and, depending on the engine, "
        "code execution; this run demonstrated arithmetic evaluation only.",
    ),
    "access-control.differential": (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "A second authenticated account reads the same protected document as "
        "the first, while an unauthenticated request does not. Whether the "
        "document is specific to one account was not determined; review the "
        "content for account data before treating it as a full disclosure.",
    ),
    "forms.csrf-not-enforced": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "The anti-CSRF token is present in the form but not validated, so "
        "another site can submit this form on a signed-in visitor's behalf "
        "and change the data it writes. The probes were same-origin; no "
        "cross-site request was submitted.",
    ),
    "open-redirect.parameter": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "The application will redirect a visitor to a URL taken from this "
        "parameter, so a link on the trusted domain can land on an attacker's "
        "look-alike page. It also weakens OAuth and SSO redirect-URI checks.",
    ),
    "forms.password-over-http": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Credentials submitted without transport encryption are readable by "
        "anyone on the network path.",
    ),
    "forms.password-in-query": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "The password travels in the URL, where it is retained by browser "
        "history, proxies, logs and the Referer header of linked resources.",
    ),
    "forms.csrf-token": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "If the server does not validate an origin or token, another site can "
        "submit this form as a logged-in visitor. The token's absence is shown; "
        "the server-side check could not be exercised without a session.",
    ),
    "forms.cross-origin-action": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "Form data is sent to a host outside the application's trust boundary "
        "if that destination is not operated by the same owner.",
    ),
    "content.directory-listing": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Files that are not linked from anywhere appear in the listing and can "
        "be requested by name. The listing itself was served; the files in it "
        "were not fetched by this run.",
    ),
    "transport.plaintext": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Anything on the network path can read or modify the session, because "
        "the traffic is not encrypted or authenticated.",
    ),
    "cookies.httponly": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "Any script on the origin can read this cookie, so one cross-site "
        "scripting flaw escalates from page tampering to session theft. No such "
        "script was found by this run.",
    ),
    "cookies.secure": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "One plaintext request to the same host discloses the cookie to anyone "
        "watching the connection.",
    ),
    "cookies.samesite": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "The cookie is attached to cross-site requests, the precondition for "
        "most cross-site request forgery. No cross-site request was submitted.",
    ),
    "headers.content-security-policy": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No policy limits the scripts this page may load. That is the control "
        "that would contain an injection flaw; on its own it changes nothing "
        "and no injection was demonstrated on this page.",
    ),
    "headers.clickjacking": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "The page can be framed by another origin. Clickjacking needs a victim "
        "to interact with attacker-controlled content over this page; the "
        "framing permission alone was observed.",
    ),
}

#: Prefix rules for check families that share one effect.
_PREFIX_VECTORS: tuple[tuple[str, str, str], ...] = (
    (
        "exposure.",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "The file is served to anonymous visitors. What it contains was matched "
        "against this check's signature only; no value from it was used, and "
        "what else the file holds was not enumerated.",
    ),
    (
        "disclosure.",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "The response maps part of the system that the operator did not intend "
        "to publish.",
    ),
)

#: A missing control becomes part of a demonstrated attack path. The condition
#: is unchanged — the header is still absent — but the impact sentence is now
#: supported by another finding from the same run, so the severity moves with
#: it. The vector is scored with the specification, and the severity is taken
#: from its band rather than written by hand next to it.
ELEVATED: dict[str, tuple[str, str]] = {
    "headers.content-security-policy": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "Unencoded markup was reflected by this origin during the same run, and "
        "no Content-Security-Policy limits what the browser will execute. The "
        "absence therefore has a demonstrated injection to matter for. The "
        "script itself was still not executed by this tool.",
    ),
}

#: Checks that demonstrate an injection point on the origin they touch.
_INJECTION_CHECKS = frozenset({"xss.reflected"})

_DEFAULT_VECTORS: dict[Severity, str] = {
    Severity.CRITICAL: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    Severity.HIGH: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    Severity.MEDIUM: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
    Severity.LOW: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    Severity.INFO: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N",
}

#: What the severity band means when no check-specific statement exists.
IMPACT_DEFAULT: dict[Severity, str] = {
    Severity.CRITICAL: "Demonstrated impact reaches code execution or full data compromise.",
    Severity.HIGH: "Demonstrated impact exposes sensitive data or privileges.",
    Severity.MEDIUM: "Demonstrated impact weakens a control the application relies on.",
    Severity.LOW: "The weakness is real but needs a second condition to matter.",
    Severity.INFO: "An observation worth fixing; no direct impact was demonstrated.",
}

_BAND_SEVERITY: dict[str, Severity] = {
    "none": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def _lookup(check_id: str) -> tuple[str, str] | None:
    if check_id in VECTORS:
        return VECTORS[check_id]
    for prefix, vector, impact in _PREFIX_VECTORS:
        if check_id.startswith(prefix):
            return vector, impact
    return None


def score(check_id: str, severity: Severity) -> tuple[str, float, str]:
    """Return ``(vector, base score, impact statement)`` for one check.

    An informational finding scores 0.0 even when its check family has a
    vector: the observation did not demonstrate impact, and quoting 3.7 next to
    the word "info" would contradict itself.
    """

    entry = None if severity is Severity.INFO else _lookup(check_id)
    vector, impact = entry if entry is not None else (
        _DEFAULT_VECTORS[severity],
        IMPACT_DEFAULT[severity],
    )
    try:
        value = base_score(vector)
    except CvssError:  # pragma: no cover - the table is validated by tests
        return "", 0.0, impact
    return vector, value, impact


def apply(findings: tuple[Finding, ...] | list[Finding]) -> tuple[Finding, ...]:
    """Attach the vector and score, and fill in an impact only where it is empty.

    A check that matched a specific line of a specific file writes its own
    ``impact``; replacing that with a family-wide sentence would lose the one
    thing the check knows better than the table.
    """

    scored: list[Finding] = []
    for finding in findings:
        if finding.cvss_vector:
            scored.append(finding)
            continue
        vector, value, impact = score(finding.check_id, finding.severity)
        scored.append(
            replace(
                finding,
                cvss_vector=vector,
                cvss_score=value,
                impact=finding.impact or impact,
            )
        )
    return tuple(scored)


def _origin(url: str) -> str | None:
    try:
        return url_origin(url)
    except AuroraError:  # pragma: no cover - findings hold canonical URLs
        return None


def calibrate(findings: tuple[Finding, ...] | list[Finding]) -> tuple[Finding, ...]:
    """Raise severity only where another finding supplies the missing impact.

    A missing Content-Security-Policy is a hardening observation until the same
    run demonstrates an injection point on the same origin. Then the header is
    no longer hypothetical, and the severity follows the evidence rather than
    the check's default. Nothing is lowered here: absence of a reflection is not
    evidence that the header is fine.
    """

    injection_origins = {
        origin
        for finding in findings
        if finding.check_id in _INJECTION_CHECKS
        for origin in (_origin(finding.url),)
        if origin is not None
    }
    if not injection_origins:
        return tuple(findings)

    calibrated: list[Finding] = []
    for finding in findings:
        entry = ELEVATED.get(finding.check_id)
        if entry is None or _origin(finding.url) not in injection_origins:
            calibrated.append(finding)
            continue
        vector, impact = entry
        value = base_score(vector)
        calibrated.append(
            replace(
                finding,
                severity=_BAND_SEVERITY.get(severity_band(value), finding.severity),
                cvss_vector=vector,
                cvss_score=value,
                impact=impact,
                verification=POTENTIAL,
            )
        )
    return tuple(calibrated)

