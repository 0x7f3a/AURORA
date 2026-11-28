"""CVSS arithmetic and the scoring rule table."""

from __future__ import annotations

import pytest

from aurora.assessment.models import Finding, Severity
from aurora.verification import cvss, scoring


def _finding(check_id: str, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        check_id=check_id,
        title="title",
        severity=severity,
        url="https://lab.test/",
        description="description",
        evidence="evidence",
        remediation="remediation",
    )


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_base_scores_match_the_specification(vector, expected):
    assert cvss.base_score(vector) == expected


@pytest.mark.parametrize(
    "vector",
    [
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Z/C:H/I:N/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:P",
    ],
)
def test_malformed_vectors_are_rejected(vector):
    with pytest.raises(cvss.CvssError):
        cvss.base_score(vector)


def test_every_vector_in_the_rule_table_is_valid():
    for check_id, (vector, impact) in scoring.VECTORS.items():
        assert cvss.base_score(vector) >= 0, check_id
        assert impact, check_id


def test_a_known_check_gets_its_own_vector_and_impact():
    (finding,) = scoring.apply([_finding("lfi.path-traversal")])
    assert finding.cvss_score == 7.5
    assert finding.cvss_vector.startswith("CVSS:3.1/")
    assert "web root" in finding.impact


def test_an_unknown_check_falls_back_to_its_severity_band():
    (finding,) = scoring.apply([_finding("custom.check", Severity.LOW)])
    assert cvss.severity_band(finding.cvss_score) == "low"
    assert finding.impact


def test_exposure_checks_share_one_vector_family():
    vector, value, impact = scoring.score("exposure.git-config", Severity.HIGH)
    assert value == 7.5
    assert "readable" in impact


def test_scoring_is_idempotent():
    once = scoring.apply([_finding("xss.reflected")])
    twice = scoring.apply(once)
    assert once == twice
