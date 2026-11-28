"""The scoring rule table: one vector and one impact statement per check.

Keeping this in a single table rather than inline in each check has two
effects. The numbers can be reviewed and argued about without reading the
probes, and a check cannot quietly pick a flattering vector for itself.

A check that has no entry falls back to a vector chosen for its severity band,
which is deliberately conservative: a missing header is not worth dressing up
as a remote code execution because the page happened to be interesting.
"""

from __future__ import annotations

from dataclasses import replace

from aurora.assessment.models import Finding, Severity
from aurora.verification.cvss import CvssError, base_score

__all__ = ["IMPACT_DEFAULT", "VECTORS", "apply", "score"]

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
    "lfi.path-traversal": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A traversal sequence in this parameter returns a file from outside the "
        "web root. Whoever can send the request reads files the application can "
        "read — configuration, credentials, source.",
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
        "Unlinked files in this directory can be enumerated and fetched.",
    ),
    "transport.plaintext": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Anything on the network path can read or modify the session, because "
        "the traffic is not encrypted or authenticated.",
    ),
    "cookies.httponly": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "Any script on the origin can read this cookie, so one cross-site "
        "scripting flaw escalates from page tampering to session theft.",
    ),
    "cookies.secure": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "One plaintext request to the same host discloses the cookie to anyone "
        "watching the connection.",
    ),
    "cookies.samesite": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "The cookie is attached to cross-site requests, the precondition for "
        "most cross-site request forgery.",
    ),
}

#: Prefix rules for check families that share one effect.
_PREFIX_VECTORS: tuple[tuple[str, str, str], ...] = (
    (
        "exposure.",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "The file is readable by anyone who asks, and it holds material that "
        "lets an attacker move further: credentials, source, configuration or "
        "data.",
    ),
    (
        "disclosure.",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "The response maps part of the system that the operator did not intend "
        "to publish.",
    ),
)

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
    """Attach the vector, score and impact to every finding that lacks them."""

    scored: list[Finding] = []
    for finding in findings:
        if finding.cvss_vector:
            scored.append(finding)
            continue
        vector, value, impact = score(finding.check_id, finding.severity)
        scored.append(
            replace(finding, cvss_vector=vector, cvss_score=value, impact=impact)
        )
    return tuple(scored)
