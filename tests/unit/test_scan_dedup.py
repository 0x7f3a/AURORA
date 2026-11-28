"""Canonical identities and evidence-preserving de-duplication."""

from __future__ import annotations

from aurora.assessment import dedup
from aurora.assessment.models import Evidence, Finding, Severity


def _finding(
    check_id: str = "headers.content-security-policy",
    *,
    url: str = "https://lab.test/app",
    title: str = "Content-Security-Policy is not set",
    severity: Severity = Severity.LOW,
    verification: str = "POTENTIAL",
    records: tuple[Evidence, ...] = (),
) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        severity=severity,
        url=url,
        description="description",
        evidence="evidence",
        remediation="remediation",
        verification=verification,
        records=records,
    )


def _record(url: str, observed: str = "") -> Evidence:
    return Evidence(
        label="page",
        method="GET",
        url=url,
        status_code=200,
        content_type="text/html",
        bytes_received=10,
        elapsed_seconds=0.01,
        observed=observed,
    )


def test_trailing_slash_is_the_same_resource():
    findings = [
        _finding("content.directory-listing", url="https://lab.test/app/"),
        _finding("content.directory-listing", url="https://lab.test/app"),
    ]
    merged = dedup.deduplicate(findings)
    assert len(merged) == 1


def test_query_order_does_not_create_a_second_finding():
    findings = [
        _finding("forms.csrf-token", url="https://lab.test/s?q=1&page=2"),
        _finding("forms.csrf-token", url="https://lab.test/s?page=2&q=1"),
    ]
    assert len(dedup.deduplicate(findings)) == 1


def test_a_different_query_value_stays_a_different_finding():
    findings = [
        _finding("forms.csrf-token", url="https://lab.test/s?q=1"),
        _finding("forms.csrf-token", url="https://lab.test/s?q=2"),
    ]
    assert len(dedup.deduplicate(findings)) == 2


def test_distinct_pages_and_checks_are_not_collapsed():
    findings = [
        _finding("content.directory-listing", url="https://lab.test/a"),
        _finding("content.directory-listing", url="https://lab.test/b"),
        _finding("forms.csrf-token", url="https://lab.test/a"),
    ]
    assert len(dedup.deduplicate(findings)) == 3


def test_evidence_from_equivalent_pages_is_merged_not_dropped():
    findings = [
        _finding(records=(_record("https://lab.test/app"),)),
        _finding(url="https://lab.test/app/", records=(_record("https://lab.test/app/"),)),
        _finding(
            url="https://lab.test/app?",
            records=(_record("https://lab.test/app"),),  # identical to the first
        ),
    ]
    (merged,) = dedup.deduplicate(findings)
    assert [record.url for record in merged.records] == [
        "https://lab.test/app",
        "https://lab.test/app/",
    ]


def test_origin_wide_findings_group_per_origin_not_per_page():
    findings = [
        _finding(url="https://lab.test/a"),
        _finding(url="https://lab.test/b/c"),
    ]
    (merged,) = dedup.deduplicate(findings)
    assert merged.url == "https://lab.test/a"
    findings_on_another_origin = findings + [_finding(url="https://other.test/a")]
    assert len(dedup.deduplicate(findings_on_another_origin)) == 2


def test_merging_keeps_the_strongest_claim():
    findings = [
        _finding(
            "headers.content-security-policy",
            severity=Severity.INFO,
            verification="INCONCLUSIVE",
        ),
        _finding(
            "content.sensitive-comment",
            title="HTML comment contains a credential-shaped string",
            severity=Severity.MEDIUM,
            verification="CONFIRMED",
        ),
        _finding(
            "content.sensitive-comment",
            title="HTML comment contains a credential-shaped string",
            severity=Severity.MEDIUM,
            verification="POTENTIAL",
        ),
    ]
    merged = dedup.deduplicate(findings)
    comment = next(
        finding
        for finding in merged
        if finding.title == "HTML comment contains a credential-shaped string"
    )
    assert comment.verification == "CONFIRMED"


def test_group_key_uses_the_canonical_identity():
    assert dedup.group_key(_finding(url="https://lab.test/a/")) == dedup.group_key(
        _finding(url="https://lab.test/a")
    )
    assert dedup.group_key(_finding(url="https://LAB.test:443/a")) == dedup.group_key(
        _finding(url="https://lab.test/a")
    )
