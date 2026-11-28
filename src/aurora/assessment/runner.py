"""The assessment runner: discovery, checks, findings.

One run performs, in order:

1. a bounded same-origin crawl of the target;
2. passive checks over every response the crawl already fetched;
3. active probes, if enabled — reflection tests on discovered parameters,
   a single-quote database-error probe, a fixed sensitive-path list and
   robots.txt;
4. deduplication and ordering of findings.

Every request goes through the enforcing transport, so the scope policy, the
request budget and the rate limiter apply exactly as they do elsewhere. A
probe that fails is recorded as an error and the run continues; only an
exhausted budget stops the run early, because continuing would violate the
envelope the operator authorised.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import parse_qsl

from aurora.assessment import checks
from aurora.assessment.models import Finding, ScanResult
from aurora.discovery.crawler import Page, crawl
from aurora.errors import AuroraError
from aurora.net.errors import BudgetExhausted
from aurora.net.protocol import HttpFetcher
from aurora.scope.policy import ScopePolicy
from aurora.scope.urls import NormalizedURL, normalize_url

__all__ = ["ScanOptions", "parameter_targets", "run_scan"]


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )


@dataclass(frozen=True, slots=True)
class ScanOptions:
    max_pages: int = 20
    max_active_requests: int = 60
    active: bool = True


@dataclass(frozen=True, slots=True)
class _ParameterTarget:
    url: NormalizedURL
    index: int
    name: str


def _parameterized(url: NormalizedURL) -> list[_ParameterTarget]:
    pairs = parse_qsl(url.query, keep_blank_values=True)
    return [
        _ParameterTarget(url=url, index=index, name=name)
        for index, (name, _value) in enumerate(pairs)
    ]


def parameter_targets(pages: tuple[Page, ...], *, limit: int = 12) -> tuple[_ParameterTarget, ...]:
    """Collect parameterised URLs worth probing, deterministically."""

    candidates: list[NormalizedURL] = []
    for page in pages:
        try:
            candidates.append(normalize_url(page.url))
        except AuroraError:  # pragma: no cover - page.url is already normalised
            pass
        for link in page.document.links:
            try:
                resolved = normalize_url(link, base=page.final_url)
            except AuroraError:
                continue
            if resolved.query:
                candidates.append(resolved)

    targets: list[_ParameterTarget] = []
    seen: set[tuple[str, int]] = set()
    for url in candidates:
        if not url.query:
            continue
        for target in _parameterized(url):
            key = (target.url.to_url(), target.index)
            if key in seen:
                continue
            seen.add(key)
            targets.append(target)
            if len(targets) >= limit:
                return tuple(targets)
    return tuple(targets)


async def _active_checks(
    fetcher: HttpFetcher,
    target: NormalizedURL,
    pages: tuple[Page, ...],
    *,
    limit: int,
    notify: Callable[[str], None],
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    budget = max(0, limit)

    async def fetch(url: str):  # noqa: ANN202 - local helper
        nonlocal budget
        if budget < 1:
            raise BudgetExhausted(f"active probe budget of {limit} requests reached")
        budget -= 1
        return await fetcher.fetch(url)

    baselines: dict[str, str] = {}

    for parameter in parameter_targets(pages):
        url_text = parameter.url.to_url()
        if url_text not in baselines:
            try:
                baseline = await fetch(url_text)
            except BudgetExhausted as exc:
                errors.append(str(exc))
                break
            except AuroraError as exc:
                errors.append(f"{url_text}: {exc}")
                continue
            baselines[url_text] = baseline.body.decode("latin-1", "replace")
            notify(f"probe  {url_text} (baseline)")

        notify(f"probe  {url_text} → {parameter.name}")
        if budget < 1:
            errors.append(f"active probe budget of {limit} requests reached")
            break
        try:
            reflection = await checks.probe_reflection(
                fetcher, parameter.url, parameter.index, parameter.name
            )
            budget -= 1
        except BudgetExhausted as exc:
            errors.append(str(exc))
            break
        except AuroraError as exc:
            errors.append(f"{url_text}: {exc}")
            reflection = None
        if reflection is not None:
            findings.append(reflection)

        if budget < 1:
            errors.append(f"active probe budget of {limit} requests reached")
            break
        try:
            injection = await checks.probe_sql_error(
                fetcher,
                parameter.url,
                parameter.index,
                parameter.name,
                baselines[url_text],
            )
            budget -= 1
        except BudgetExhausted as exc:
            errors.append(str(exc))
            break
        except AuroraError as exc:
            errors.append(f"{url_text}: {exc}")
            injection = None
        if injection is not None:
            findings.append(injection)

    try:
        exposed, exposure_errors = await checks.probe_sensitive_paths(fetcher, target)
    except BudgetExhausted as exc:
        exposed, exposure_errors = [], [str(exc)]
    findings.extend(exposed)
    errors.extend(exposure_errors)

    try:
        robots, robots_errors = await checks.probe_robots(fetcher, target)
    except BudgetExhausted as exc:
        robots, robots_errors = None, [str(exc)]
    if robots is not None:
        findings.append(robots)
    errors.extend(robots_errors)

    return findings, errors


async def run_scan(
    fetcher: HttpFetcher,
    policy: ScopePolicy,
    target: NormalizedURL,
    *,
    options: ScanOptions | None = None,
    on_event: Callable[[str], None] | None = None,
) -> ScanResult:
    """Scan *target* and return the findings and coverage for the report."""

    options = options or ScanOptions()
    notify = on_event or (lambda _message: None)
    started_at = _utc_now_iso()
    started = time.monotonic()

    crawled = await crawl(
        fetcher,
        policy,
        target,
        max_pages=options.max_pages,
        on_event=notify,
    )
    notify(f"crawl  {len(crawled.pages)} page(s)")

    findings: list[Finding] = []
    for page in crawled.pages:
        notify(f"check  {page.url}")
        findings.extend(checks.check_transport(page))
        findings.extend(checks.check_security_headers(page))
        findings.extend(checks.check_cookies(page))
        findings.extend(checks.check_disclosure(page))
        findings.extend(checks.check_comments(page))
        findings.extend(checks.check_directory_listing(page))
        findings.extend(checks.check_forms(page))

    errors = list(crawled.errors)
    if options.active and crawled.pages:
        notify("probe  active checks")
        active_findings, active_errors = await _active_checks(
            fetcher,
            target,
            crawled.pages,
            limit=options.max_active_requests,
            notify=notify,
        )
        findings.extend(active_findings)
        errors.extend(active_errors)

    unique: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        unique.setdefault(_group_key(finding), finding)
    ordered = tuple(sorted(unique.values(), key=Finding.sort_key))

    decision = policy.evaluate(target)
    scope_rule = decision.rule.describe() if decision.rule is not None else "custom policy"

    return ScanResult(
        target=target.to_url(),
        scope_rule=scope_rule,
        started_at=started_at,
        finished_at=_utc_now_iso(),
        duration_seconds=max(0.0, time.monotonic() - started),
        pages=tuple(page.url for page in crawled.pages),
        findings=ordered,
        errors=tuple(dict.fromkeys(errors)),
        skipped=crawled.skipped,
        requests_made=0,
        passive_only=not options.active,
    )


def _group_key(finding: Finding) -> tuple[str, str, str]:
    """Identify a finding for de-duplication.

    A missing header on ten pages is one finding about the origin, so the key is
    the origin for checks that describe the host as a whole. A reflected
    parameter, an exposed file or a comment is about one URL and keeps its own
    key, otherwise two different injection points would collapse into one.
    """

    if finding.check_id.startswith(("headers.", "transport.", "cookies.", "disclosure.")):
        try:
            origin = normalize_url(finding.url).origin
        except AuroraError:  # pragma: no cover - findings always hold valid URLs
            origin = finding.url
        return (finding.check_id, finding.title, origin)
    return (finding.check_id, finding.title, finding.url)


def with_request_count(result: ScanResult, requests_made: int) -> ScanResult:
    """Attach the transport's own count, which the runner cannot see."""

    return replace(result, requests_made=requests_made)
