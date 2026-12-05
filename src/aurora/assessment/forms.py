"""One opt-in state-changing action: replaying a discovered form.

A form is submitted only when the operator explicitly allows it
(``--submit-forms``), only to the origin of the page that carried it, never
when it has a password field, and only when it has a hidden anti-CSRF token to
test. The token is the test: the form is submitted once with its token and
once with the token removed, with a unique marker in every writable field, and
the two responses are compared. When the application answers both the same
way, the token is not being validated, and another site can submit the form on
a signed-in visitor's behalf.

Two consequences are deliberate. Nothing is submitted without a token to test,
because a state change with no hypothesis is risk without evidence. And the
values sent are unique markers, so the operator can find and undo what the run
wrote. The marker is the only value this module introduces; hidden fields keep
the values the page gave them, and a password field is never touched.
"""

from __future__ import annotations

from collections.abc import Callable
from urllib.parse import urlencode

from aurora.assessment.authorization import similarity
from aurora.assessment.models import CONFIRMED, Evidence, Finding, Severity
from aurora.discovery.crawler import Page
from aurora.discovery.html import Form
from aurora.errors import AuroraError
from aurora.net.protocol import HttpFetcher
from aurora.scope.urls import NormalizedURL, normalize_url

__all__ = ["replay"]

#: Field types that can carry the marker. Numbers, dates and files are left
#: alone: a marker in them would be rejected or would write something else.
_WRITABLE = frozenset({"text", "search", "email", "url", "tel"})
#: Final paths that mean the submission was bounced to a sign-in page.
_LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/session", "/auth")


def _origin(url: NormalizedURL) -> tuple[str, str, int]:
    return url.scheme, url.host, url.port


def _accepted(result) -> bool:  # noqa: ANN001 - FetchResult
    """2xx/3xx, and not a redirect to a sign-in page."""

    if not 200 <= result.status_code < 400:
        return False
    try:
        path = normalize_url(result.final_url).path.lower()
    except AuroraError:  # pragma: no cover - the transport canonicalised it
        return False
    return not any(marker in path for marker in _LOGIN_PATHS)


def _fields(
    form: Form,
    marker: str,
    *,
    with_token: bool,
) -> list[tuple[str, str]]:
    """The form's values for one submission, with the marker in text fields."""

    token = form.csrf_field
    pairs: list[tuple[str, str]] = []
    for field in form.fields:
        if field.type == "hidden":
            if token is not None and field.name == token.name and not with_token:
                continue
            pairs.append((field.name, field.value))
        elif field.type in _WRITABLE:
            pairs.append((field.name, marker))
    return pairs


async def _submit(
    fetcher: HttpFetcher,
    action: NormalizedURL,
    form: Form,
    pairs: list[tuple[str, str]],
):  # noqa: ANN201 - FetchResult
    encoded = urlencode(pairs)
    if form.method == "post":
        return await fetcher.fetch(
            action.to_url(),
            method="POST",
            body=encoded.encode("utf-8"),
            content_type="application/x-www-form-urlencoded",
        )
    separator = "&" if action.query else ""
    return await fetcher.fetch(f"{action.to_url()}{separator}{encoded}")


async def replay(
    fetcher: HttpFetcher,
    pages: tuple[Page, ...],
    *,
    limit: int = 5,
    marker_prefix: str,
    on_event: Callable[[str], None] | None = None,
) -> tuple[list[Finding], list[str], tuple[str, ...]]:
    """Replay discovered forms with and without their anti-CSRF token.

    *limit* bounds the requests spent, not the number of forms inspected.
    """

    notify = on_event or (lambda _message: None)
    findings: list[Finding] = []
    errors: list[str] = []
    activity: list[str] = []
    requests = 0

    for page in pages:
        if requests >= limit:
            break
        try:
            page_url = normalize_url(page.final_url)
        except AuroraError:  # pragma: no cover - the crawler canonicalised it
            continue
        for index, form in enumerate(page.document.forms):
            if requests >= limit:
                break
            token = form.csrf_field
            if token is None or form.has_password:
                continue
            if form.method not in {"get", "post"} or not form.text_fields:
                continue
            try:
                action = normalize_url(
                    form.action or page.final_url, base=page.final_url
                )
            except AuroraError:
                continue
            if _origin(action) != _origin(page_url):
                # A cross-origin action would send the marker to another
                # origin; the passive check reports it, the replay does not
                # follow it.
                continue

            marker = f"{marker_prefix}-{requests}"
            notify(f"submit {action.to_url()} (form {index}, token present)")
            try:
                accepted = await _submit(
                    fetcher, action, form, _fields(form, marker, with_token=True)
                )
            except AuroraError as exc:
                errors.append(f"{action.to_url()}: {exc}")
                continue
            requests += 1
            if not _accepted(accepted):
                activity.append(
                    f"form {action.to_url()}: submission with its token was "
                    f"not accepted ({accepted.status_code})"
                )
                continue

            notify(f"submit {action.to_url()} (form {index}, token removed)")
            try:
                without = await _submit(
                    fetcher, action, form, _fields(form, marker, with_token=False)
                )
            except AuroraError as exc:
                errors.append(f"{action.to_url()}: {exc}")
                continue
            requests += 1
            if not _accepted(without):
                activity.append(
                    f"form {action.to_url()}: the token is validated "
                    f"(without it: {without.status_code})"
                )
                continue
            ratio = similarity(accepted.body, without.body)
            if ratio < 0.90:
                activity.append(
                    f"form {action.to_url()}: the token produced a different "
                    f"response (similarity {ratio:.3f})"
                )
                continue

            findings.append(
                Finding(
                    check_id="forms.csrf-not-enforced",
                    title="The anti-CSRF token is not validated",
                    severity=Severity.MEDIUM,
                    url=action.to_url(),
                    description=(
                        "The form accepted the same submission with its "
                        "anti-CSRF token and with that token removed. The "
                        "token is present in the markup but not checked, so "
                        "another site can submit this form on a signed-in "
                        "visitor's behalf and change the data it writes."
                    ),
                    evidence=(
                        f"POST {action.to_url()} with the token -> "
                        f"{accepted.status_code}; without the token -> "
                        f"{without.status_code}; similarity {ratio:.3f}; "
                        f"marker written to the text fields: {marker!r}"
                    ),
                    remediation=(
                        "Validate the anti-CSRF token on the server for every "
                        "state-changing request, bind it to the session, and "
                        "reject the request when it is missing or wrong."
                    ),
                    confidence="high",
                    verification=CONFIRMED,
                    records=(
                        Evidence.from_result("with token", accepted),
                        Evidence.from_result("without token", without),
                    ),
                )
            )

    return findings, errors, tuple(activity)
