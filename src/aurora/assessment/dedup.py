"""Canonical finding identities, and de-duplication that keeps the evidence.

A crawl reaches the same resource more than once: ``/app`` and ``/app/`` link to
each other, the same query is written with its parameters in a different order,
and a redirect can land on a URL that was already fetched. The checks are cheap
and would happily report the same problem per occurrence, which inflates the
finding count without adding a single fact.

Two things are kept apart deliberately:

* the **identity** used for grouping — scheme, host, port, the path with a
  trailing slash removed (the root excepted) and the query as a sorted set of
  pairs, so parameter order cannot create a second finding. Host-wide checks
  (headers, cookies, transport, banners, platform fingerprints) group by origin,
  because "this origin sends no CSP" is one fact no matter how many pages were
  read;
* the **evidence** — merged rather than discarded. Three pages missing the same
  header become one finding carrying three request records, which is the
  difference between "reported once because it happened once" and "reported once
  because the other occurrences were thrown away".

Merging prefers the most severe, best-verified and most confident of the
duplicates, so collapsing cannot downgrade a finding.
"""

from __future__ import annotations

from dataclasses import replace
from urllib.parse import parse_qsl

from aurora.assessment.models import Evidence, Finding
from aurora.errors import AuroraError
from aurora.scope.urls import normalize_url, url_origin

__all__ = ["deduplicate", "group_key", "identity"]

#: Checks whose claim is about the origin rather than about one URL.
_ORIGIN_WIDE_PREFIXES = (
    "headers.",
    "transport.",
    "cookies.",
    "disclosure.",
    "fingerprint.",
)

_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
_VERIFICATION_PREFERENCE = {"CONFIRMED": 0, "POTENTIAL": 1, "INCONCLUSIVE": 2}


def identity(url: str) -> tuple[object, ...]:
    """A comparable form of *url*: trailing slash and query order do not matter.

    The URL itself is normalised first, so an explicit default port, a host in
    mixed case or a percent-encoded unreserved character cannot produce a second
    identity for the same resource. A URL that will not normalise (which the
    checks never produce) falls back to its literal text rather than merging
    with something else.
    """

    try:
        parsed = normalize_url(url)
    except AuroraError:
        return ("raw", url)
    path = parsed.path.rstrip("/") or "/"
    query = tuple(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return ("url", parsed.scheme, parsed.host, parsed.port, path, query)


def group_key(finding: Finding) -> tuple[str, str, str]:
    """Identify a finding for de-duplication.

    The title is part of the key: two comments on one page that were classified
    differently ("credential-shaped string" and "TODO note") are two findings,
    not one.
    """

    if finding.check_id.startswith(_ORIGIN_WIDE_PREFIXES):
        try:
            where = "origin:" + url_origin(finding.url)
        except AuroraError:  # pragma: no cover - checks always hold valid URLs
            where = finding.url
        return (finding.check_id, finding.title, where)
    return (finding.check_id, finding.title, repr(identity(finding.url)))


def _preference(finding: Finding) -> tuple[int, int, int]:
    """Sort key for which duplicate becomes the finding that is reported."""

    return (
        finding.severity.rank,
        -_VERIFICATION_PREFERENCE.get(finding.verification, 3),
        _CONFIDENCE_RANK.get(finding.confidence, 0),
    )


def _record_key(record: Evidence) -> tuple[object, ...]:
    return (
        record.label,
        record.method,
        record.url,
        record.status_code,
        record.bytes_received,
        record.observed,
    )


def _merge_records(findings: list[Finding]) -> tuple[Evidence, ...]:
    merged: list[Evidence] = []
    seen: set[tuple[object, ...]] = set()
    for finding in findings:
        for record in finding.records:
            key = _record_key(record)
            if key in seen:
                continue
            seen.add(key)
            merged.append(record)
    return tuple(merged)


def deduplicate(findings: tuple[Finding, ...] | list[Finding]) -> tuple[Finding, ...]:
    """Collapse equivalent findings, keeping every distinct piece of evidence."""

    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for finding in findings:
        groups.setdefault(group_key(finding), []).append(finding)

    merged: list[Finding] = []
    for group in groups.values():
        primary = max(group, key=_preference)
        records = _merge_records(group)
        if records != primary.records:
            primary = replace(primary, records=records)
        merged.append(primary)
    return tuple(merged)
