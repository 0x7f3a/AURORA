"""The assessment runner: discovery, checks, validation, findings.

One run performs, in order:

1. a bounded same-origin crawl of the target;
2. passive checks over every response the crawl already fetched;
3. client-side script analysis: the inline scripts and the same-origin
   script files a page ships are scanned for credential-shaped strings and for
   sinks (markup assignment, message handlers, location assignments,
   client-side JWT decoding, storage-based authorization). Nothing is executed;
4. active validation, if enabled:

   * a marker payload per discovered parameter, to see whether output is
     reflected unencoded;
   * a single quote per parameter, to provoke a database error;
   * a traversal payload for parameters that name a file or path, which either
     returns ``/etc/passwd`` or does not;
   * an off-origin URL for parameters that name a redirect target;
   * a fixed sensitive-path list and robots.txt;

5. de-duplication of equivalent findings (with their evidence merged),
   evidence-driven severity calibration, CVSS scoring from the rule table and
   ordering.

Which of the optional probes runs is decided by the parameter's name and value,
so the request budget is spent where the application's own vocabulary suggests
it will matter.

Every request goes through the enforcing transport, so the scope policy, the
request budget and the rate limiter apply exactly as they do elsewhere. A probe
that fails is recorded as an error and the run continues; only an exhausted
budget stops the run early, because continuing would violate the envelope the
operator authorised.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from urllib.parse import parse_qsl

from aurora.assessment import checks, clientside, dedup
from aurora.assessment.authorization import compare_identities
from aurora.assessment.forms import replay as replay_forms
from aurora.assessment.models import Evidence, Finding, ScanResult
from aurora.discovery.crawler import Page, crawl, decode_body
from aurora.errors import AuroraError
from aurora.net.errors import BudgetExhausted
from aurora.net.protocol import HttpFetcher, IdentityFetcher
from aurora.observability.redaction import redact_url
from aurora.scope.policy import ScopePolicy
from aurora.scope.urls import NormalizedURL, normalize_url
from aurora.verification import scoring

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
    #: A second cookie-jar identity to compare collected pages against.
    compare_identity: str | None = None
    #: Replay a discovered form with and without its anti-CSRF token.
    submit_forms: bool = False
    max_form_submissions: int = 5


@dataclass(frozen=True, slots=True)
class _ParameterTarget:
    url: NormalizedURL
    index: int
    name: str
    value: str


def _parameterized(url: NormalizedURL) -> list[_ParameterTarget]:
    pairs = parse_qsl(url.query, keep_blank_values=True)
    return [
        _ParameterTarget(url=url, index=index, name=name, value=value)
        for index, (name, value) in enumerate(pairs)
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
    exhausted = f"active probe budget of {limit} requests reached"

    async def fetch(url: str):  # noqa: ANN202 - local helper
        nonlocal budget
        if budget < 1:
            raise BudgetExhausted(exhausted)
        budget -= 1
        return await fetcher.fetch(url)

    async def validate(
        parameter: _ParameterTarget,
        label: str,
        run: Callable[[], Awaitable[Finding | None]],
        *,
        cost: int = 1,
    ) -> Finding | None:
        """Run one probe, charging its requests whether or not it succeeds.

        ``cost`` is the number of requests the probe sends, so a two-request
        probe cannot quietly take the budget a one-request probe declared.
        """

        nonlocal budget
        notify(f"probe  {parameter.url.to_url()} → {parameter.name} ({label})")
        try:
            result = await run()
        except BudgetExhausted:
            raise
        except AuroraError as exc:
            budget -= cost
            errors.append(f"{parameter.url.to_url()}: {exc}")
            return None
        budget -= cost
        return result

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

        kind = checks.parameter_kind(parameter.name, parameter.value)
        baseline_body = baselines[url_text]
        probes: list[tuple[str, int, Callable[[], Awaitable[Finding | None]]]] = [
            (
                "reflection",
                1,
                lambda p=parameter: checks.probe_reflection(  # noqa: B023 - bound per iteration
                    fetcher, p.url, p.index, p.name
                ),
            ),
            (
                "database",
                1,
                lambda p=parameter, body=baseline_body: checks.probe_sql_error(  # noqa: B023
                    fetcher, p.url, p.index, p.name, body
                ),
            ),
        ]
        if kind == "identifier":
            probes.append(
                (
                    "object-reference",
                    1,
                    lambda p=parameter, body=baseline_body: checks.probe_object_reference(  # noqa: B023
                        fetcher, p.url, p.index, p.name, body
                    ),
                )
            )
        elif kind == "path":
            probes.append(
                (
                    "traversal",
                    1,
                    lambda p=parameter, body=baseline_body: checks.probe_path_traversal(  # noqa: B023
                        fetcher, p.url, p.index, p.name, body
                    ),
                )
            )
        elif kind == "redirect":
            probes.append(
                (
                    "redirect",
                    1,
                    lambda p=parameter: checks.probe_open_redirect(  # noqa: B023
                        fetcher, p.url, p.index, p.name
                    ),
                )
            )
        elif kind != "identifier":
            probes.append(
                (
                    "template",
                    1,
                    lambda p=parameter, body=baseline_body: checks.probe_template_injection(  # noqa: B023
                        fetcher, p.url, p.index, p.name, body
                    ),
                )
            )

        found: list[Finding] = []
        for label, cost, probe in probes:
            if budget < cost:
                errors.append(exhausted)
                break
            try:
                finding = await validate(parameter, label, probe, cost=cost)
            except BudgetExhausted:
                break
            if finding is not None:
                found.append(finding)

        # The true/false pair only runs when the error message did not already
        # settle the question, so a parameter costs two extra requests at most.
        if (
            kind != "path"
            and not any(item.check_id.startswith("sqli.") for item in found)
            and budget >= 2
        ):
            try:
                finding = await validate(
                    parameter,
                    "boolean-differential",
                    lambda p=parameter, body=baseline_body: (  # noqa: B023
                        checks.probe_sql_boolean_differential(
                            fetcher, p.url, p.index, p.name, body
                        )
                    ),
                    cost=2,
                )
            except BudgetExhausted:
                finding = None
            if finding is not None:
                found.append(finding)

        findings.extend(found)
        if budget < 1:
            break

    # Records addressed by number in the path: /users/12 → /users/13. These
    # never appear as a parameter, so they are collected separately and capped.
    path_targets: list[NormalizedURL] = []
    seen_paths: set[str] = set()
    for page in pages:
        for link in (page.url, *page.document.links):
            try:
                candidate = normalize_url(link, base=page.final_url)
            except AuroraError:
                continue
            if not checks.has_object_path(candidate.path):
                continue
            key = candidate.to_url()
            if key in seen_paths:
                continue
            seen_paths.add(key)
            path_targets.append(candidate)
            if len(path_targets) >= 3:
                break
        if len(path_targets) >= 3:
            break

    for candidate in path_targets:
        if budget < 2:
            break
        try:
            baseline = await fetch(candidate.to_url())
        except BudgetExhausted as exc:
            errors.append(str(exc))
            break
        except AuroraError as exc:
            errors.append(f"{candidate.to_url()}: {exc}")
            continue
        if baseline.status_code != 200:
            continue
        baseline_body = baseline.body.decode("latin-1", "replace")
        try:
            finding = await validate(
                _ParameterTarget(url=candidate, index=0, name="path", value=""),
                "object-reference",
                lambda c=candidate, body=baseline_body: (  # noqa: B023
                    checks.probe_object_reference_path(fetcher, c, body)
                ),
            )
        except BudgetExhausted:
            break
        if finding is not None:
            findings.append(finding)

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


def _page_evidence(page: Page) -> Evidence:
    """The request that produced a passive finding, as report metadata."""

    content_type = {name.lower(): value for name, value in page.headers.items()}.get(
        "content-type", ""
    )
    return Evidence(
        label="page",
        method="GET",
        url=redact_url(page.url),
        status_code=page.status_code,
        content_type=content_type,
        bytes_received=page.body_bytes,
        elapsed_seconds=round(float(page.elapsed_seconds), 3),
    )


async def _script_findings(
    fetcher: HttpFetcher,
    page: Page,
    errors: list[str],
    notify: Callable[[str], None],
) -> list[Finding]:
    """Scan the script a page ships; fetch only same-origin files."""

    findings: list[Finding] = []
    page_record = _page_evidence(page)
    for inline in page.document.inline_scripts:
        notify(f"script  {page.url} (inline)")
        findings.extend(clientside.analyze_script(inline, page.url, page_record))
    for url in clientside.script_references(page):
        notify(f"script  {url}")
        try:
            result = await fetcher.fetch(url)
        except AuroraError as exc:
            errors.append(f"{url}: {exc}")
            continue
        headers = {name.lower(): value for name, value in result.headers.items()}
        body = decode_body(headers.get("content-type", ""), result.body)
        findings.extend(
            clientside.analyze_script(
                body, url, Evidence.from_result("script", result)
            )
        )
    return findings


def _with_page_evidence(page: Page, findings: list[Finding]) -> list[Finding]:
    if not findings:
        return []
    record = _page_evidence(page)
    return [
        finding if finding.records else replace(finding, records=(record,))
        for finding in findings
    ]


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

    errors = list(crawled.errors)
    findings: list[Finding] = []
    for page in crawled.pages:
        notify(f"check  {page.url}")
        page_findings: list[Finding] = []
        page_findings.extend(checks.check_transport(page))
        page_findings.extend(checks.check_security_headers(page))
        page_findings.extend(checks.check_cookies(page))
        page_findings.extend(checks.check_disclosure(page))
        page_findings.extend(checks.check_fingerprint(page))
        page_findings.extend(checks.check_comments(page))
        page_findings.extend(checks.check_directory_listing(page))
        page_findings.extend(checks.check_forms(page))
        page_findings.extend(await _script_findings(fetcher, page, errors, notify))
        findings.extend(_with_page_evidence(page, page_findings))

    if options.active and crawled.pages:
        notify("probe  active validation")
        active_findings, active_errors = await _active_checks(
            fetcher,
            target,
            crawled.pages,
            limit=options.max_active_requests,
            notify=notify,
        )
        findings.extend(active_findings)
        errors.extend(active_errors)

    activity: list[str] = []
    if options.active and options.compare_identity and crawled.pages:
        if isinstance(fetcher, IdentityFetcher):
            notify(f"compare  collected pages as {options.compare_identity}")
            compare_findings, compare_errors = await compare_identities(
                fetcher,
                crawled.pages,
                identity=options.compare_identity,
                limit=12,
                on_event=notify,
            )
            findings.extend(compare_findings)
            errors.extend(compare_errors)
        else:
            errors.append(
                "authorization differential skipped: this transport has no "
                "identity support"
            )

    if options.submit_forms and crawled.pages:
        notify("submit  discovered forms (token replay)")
        form_findings, form_errors, replayed = await replay_forms(
            fetcher,
            crawled.pages,
            limit=max(0, options.max_form_submissions),
            marker_prefix=f"aurora-{int(time.time())}",
            on_event=notify,
        )
        findings.extend(form_findings)
        errors.extend(form_errors)
        activity.extend(replayed)

    unique = dedup.deduplicate(findings)
    calibrated = scoring.calibrate(unique)
    scored = scoring.apply(calibrated)
    ordered = tuple(sorted(scored, key=Finding.sort_key))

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
        activity=tuple(activity),
    )


def with_request_count(result: ScanResult, requests_made: int) -> ScanResult:
    """Attach the transport's own count, which the runner cannot see."""

    return replace(result, requests_made=requests_made)
