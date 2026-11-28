"""Same-origin, in-scope crawling.

The crawler is intentionally shallow and small:

* only the starting origin is followed — a link to another host is dropped, not
  fetched, so discovery can never widen the assessment beyond the scope rule the
  operator authorised;
* every candidate URL is re-evaluated against the scope policy before it is
  queued, so an exclusion such as ``!https://lab.test/logout`` is honoured even
  when the page links to it;
* the page count is capped, and the transport's own request budget is the hard
  ceiling beneath that;
* HTML is the only thing parsed. Anything else is still recorded (its headers
  are worth checking) but produces no links.

Failures are per page. One dead link does not end the scan: the error is kept in
:attr:`CrawlResult.errors` and reported as coverage, not as a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Mapping

from aurora.discovery.html import HtmlDocument, parse_html
from aurora.errors import AuroraError
from aurora.net.errors import BudgetExhausted, ScopeViolation
from aurora.net.protocol import HttpFetcher
from aurora.scope.policy import ScopePolicy
from aurora.scope.urls import NormalizedURL, normalize_url

__all__ = ["CrawlResult", "Page", "crawl", "decode_body", "is_html"]

_CHARSET = re.compile(r"charset\s*=\s*\"?([A-Za-z0-9._-]+)", re.IGNORECASE)
_HTML_TYPES = ("text/html", "application/xhtml+xml")
_MAX_BODY_CHARS = 2_000_000


@dataclass(frozen=True, slots=True)
class Page:
    """One successfully fetched page, with its parsed HTML."""

    url: str
    final_url: str
    status_code: int
    headers: Mapping[str, str]
    raw_headers: tuple[tuple[str, str], ...]
    body: str
    document: HtmlDocument
    elapsed_seconds: float
    body_bytes: int = 0

    @property
    def scheme(self) -> str:
        return "https" if self.url.startswith("https://") else "http"


@dataclass(frozen=True, slots=True)
class CrawlResult:
    pages: tuple[Page, ...] = ()
    errors: tuple[str, ...] = ()
    skipped: tuple[str, ...] = field(default=())


def is_html(content_type: str) -> bool:
    if not content_type:
        # No Content-Type at all: parse it rather than assume, since a page
        # served as text/plain is common in lab applications.
        return True
    return content_type.split(";", 1)[0].strip().lower() in _HTML_TYPES


def decode_body(content_type: str, body: bytes) -> str:
    """Decode a body using the declared charset, falling back to UTF-8."""

    match = _CHARSET.search(content_type or "")
    candidates = [match.group(1)] if match else []
    candidates.extend(["utf-8", "cp1252"])
    for encoding in candidates:
        try:
            return body[:_MAX_BODY_CHARS].decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return body[:_MAX_BODY_CHARS].decode("latin-1", "replace")


def _same_origin(left: NormalizedURL, right: NormalizedURL) -> bool:
    return (left.scheme, left.host, left.port) == (right.scheme, right.host, right.port)


async def crawl(
    fetcher: HttpFetcher,
    policy: ScopePolicy,
    start: NormalizedURL,
    *,
    max_pages: int = 20,
    on_event: Callable[[str], None] | None = None,
) -> CrawlResult:
    """Breadth-first crawl of *start*, staying on its origin and inside scope."""

    notify = on_event or (lambda _message: None)
    queue: list[NormalizedURL] = [start]
    seen: set[str] = {start.to_url()}
    pages: list[Page] = []
    errors: list[str] = []
    skipped: list[str] = []

    while queue and len(pages) < max_pages:
        current = queue.pop(0)
        decision = policy.evaluate(current)
        if not decision.allowed:
            skipped.append(f"{current.to_url()} ({decision.reason})")
            continue

        notify(f"fetch  {current.to_url()}")
        try:
            result = await fetcher.fetch(current.to_url())
        except BudgetExhausted as exc:
            errors.append(str(exc))
            break
        except ScopeViolation as exc:
            skipped.append(str(exc))
            continue
        except AuroraError as exc:
            errors.append(f"{current.to_url()}: {exc}")
            continue

        # Header casing is whatever the server sent, so normalise before lookup.
        content_type = {name.lower(): value for name, value in result.headers.items()}.get(
            "content-type", ""
        )
        body = decode_body(content_type, result.body)
        document = parse_html(body) if is_html(content_type) else HtmlDocument()
        page = Page(
            url=result.requested_url,
            final_url=result.final_url,
            status_code=result.status_code,
            headers=result.headers,
            raw_headers=result.raw_headers,
            body=body,
            document=document,
            elapsed_seconds=result.elapsed_seconds,
            body_bytes=len(result.body),
        )
        pages.append(page)

        for link in document.links:
            if len(pages) + len(queue) >= max_pages * 4:
                break
            try:
                candidate = normalize_url(link, base=result.final_url)
            except AuroraError:
                continue  # mailto:, javascript:, malformed — not our problem
            if not _same_origin(candidate, start):
                continue
            key = candidate.to_url()
            if key in seen:
                continue
            seen.add(key)
            if not policy.evaluate(candidate).allowed:
                skipped.append(f"{key} (out of scope)")
                continue
            queue.append(candidate)

    return CrawlResult(pages=tuple(pages), errors=tuple(errors), skipped=tuple(skipped))
