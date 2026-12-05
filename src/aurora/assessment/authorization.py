"""Authorization differential: the same URL asked as two identities.

The crawl runs as the operator's primary session, so every page it collected is
the page that account was shown. This module asks each collected URL again —
once with no cookies, once as a second cookie jar — and compares the documents:

* anonymous answers the same document → the page is public, and there is no
  authorization question to ask;
* the second identity answers the same document while anonymous does not →
  a second account read what the first account was shown. That is what the
  finding reports; whether the document is specific to one account is not
  something a response can prove, and the report says so;
* the second identity is refused or shown something else → the application
  authorizes per account, which is the expected result.

Content is compared, not guessed: two responses count as the same document
when at least 90% of their normalized text agrees, so a per-request token or a
timestamp does not hide a match. Requests still go through the enforcing
transport, so scope, redirect, budget and rate rules apply exactly as they do
elsewhere.
"""

from __future__ import annotations

import difflib
from collections.abc import Callable

from aurora.assessment.models import CONFIRMED, Evidence, Finding, Severity
from aurora.discovery.crawler import Page, is_html
from aurora.errors import AuroraError
from aurora.net.protocol import IdentityFetcher

__all__ = ["compare_identities", "similar", "similarity"]

#: How much of the two documents must agree to call them the same page.
_SIMILARITY = 0.90
#: Comparing the whole of a large page is quadratic; the head is enough.
_WINDOW = 20_000


def _text(body: bytes | str) -> str:
    value = body.decode("latin-1", "replace") if isinstance(body, bytes) else body
    return " ".join(value[:_WINDOW].split())


def similarity(left: bytes | str, right: bytes | str) -> float:
    """How alike two response bodies are, from 0.0 to 1.0."""

    return difflib.SequenceMatcher(
        None, _text(left), _text(right), autojunk=False
    ).ratio()


def similar(left: bytes | str, right: bytes | str) -> bool:
    return similarity(left, right) >= _SIMILARITY


def _content_type(page: Page) -> str:
    return {name.lower(): value for name, value in page.headers.items()}.get(
        "content-type", ""
    )


def _page_record(page: Page) -> Evidence:
    return Evidence(
        label="baseline",
        method="GET",
        url=page.url,
        status_code=page.status_code,
        content_type=_content_type(page),
        bytes_received=page.body_bytes,
        elapsed_seconds=round(float(page.elapsed_seconds), 3),
        observed="the page the crawl collected as the primary identity",
    )


async def compare_identities(
    fetcher: IdentityFetcher,
    pages: tuple[Page, ...],
    *,
    identity: str,
    limit: int = 12,
    on_event: Callable[[str], None] | None = None,
) -> tuple[list[Finding], list[str]]:
    """Compare collected pages across two identities and report a match."""

    notify = on_event or (lambda _message: None)
    findings: list[Finding] = []
    errors: list[str] = []
    compared = 0

    for page in pages:
        if compared >= limit:
            break
        if not 200 <= page.status_code < 300 or not is_html(_content_type(page)):
            continue

        notify(f"compare {page.url} (no session)")
        try:
            anonymous = await fetcher.fetch_as(None, page.url)
        except AuroraError as exc:
            errors.append(f"{page.url}: {exc}")
            continue
        if 200 <= anonymous.status_code < 300 and similar(page.body, anonymous.body):
            # Anonymous already receives the page: a public document cannot
            # demonstrate anything about authorization.
            continue

        notify(f"compare {page.url} ({identity})")
        try:
            other = await fetcher.fetch_as(identity, page.url)
        except AuroraError as exc:
            errors.append(f"{page.url}: {exc}")
            continue
        if not 200 <= other.status_code < 300:
            continue
        ratio = similarity(page.body, other.body)
        if ratio < _SIMILARITY:
            continue

        compared += 1
        findings.append(
            Finding(
                check_id="access-control.differential",
                title="A second identity receives the same protected page",
                severity=Severity.HIGH,
                url=page.url,
                description=(
                    "The same URL returned the same document to two different "
                    "sessions, while the unauthenticated request did not. A "
                    "second account can read the page the first account was "
                    "shown, so the response is not authorized per account. "
                    "Whether the document is specific to one account was not "
                    "determined: content that every signed-in account may see "
                    "is a weaker finding than one account reading another's "
                    "data, and the report asks the operator to review it."
                ),
                evidence=(
                    f"baseline: GET {page.url} -> {page.status_code} "
                    f"({page.body_bytes} bytes); anonymous -> "
                    f"{anonymous.status_code} ({len(anonymous.body)} bytes); "
                    f"second identity ({identity}) -> {other.status_code} "
                    f"({len(other.body)} bytes); content similarity "
                    f"{ratio:.3f}"
                ),
                remediation=(
                    "Authorize every object read against the requesting "
                    "account on the server — an ownership check per record — "
                    "rather than only by whether a page is linked or a session "
                    "exists."
                ),
                confidence="medium",
                verification=CONFIRMED,
                records=(
                    _page_record(page),
                    Evidence.from_result("anonymous", anonymous),
                    Evidence.from_result("second identity", other),
                ),
            )
        )

    return findings, errors
