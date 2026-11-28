"""CVSS arithmetic and the scoring rule table."""

from __future__ import annotations

from dataclasses import replace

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
    assert "served" in impact
    assert "not enumerated" in impact


def test_scoring_is_idempotent():
    once = scoring.apply([_finding("xss.reflected")])
    twice = scoring.apply(once)
    assert once == twice


def test_an_impact_the_check_proved_itself_is_not_replaced_by_the_table():
    finding = replace(
        _finding("exposure.env"),
        impact="The file is served; no value was verified as live.",
    )
    (scored,) = scoring.apply([finding])
    assert scored.impact == finding.impact


def test_informational_findings_never_quote_a_score():
    vector, value, impact = scoring.score("disclosure.server", Severity.INFO)
    assert value == 0.0
    assert cvss.severity_band(value) == "none"
    assert impact


def test_missing_csp_stays_a_hardening_observation_without_an_injection():
    csp = _finding("headers.content-security-policy", Severity.LOW)
    (calibrated,) = scoring.apply(scoring.calibrate([csp]))
    assert calibrated.severity is Severity.LOW
    assert calibrated.cvss_score == 3.1
    assert "no injection was demonstrated" in calibrated.impact


def test_missing_csp_rises_when_the_same_run_reflected_markup():
    csp = _finding("headers.content-security-policy", Severity.LOW)
    reflected = _finding("xss.reflected", Severity.MEDIUM)
    calibrated = {finding.check_id: finding for finding in scoring.calibrate([csp, reflected])}
    elevated = calibrated["headers.content-security-policy"]
    assert elevated.severity is Severity.MEDIUM
    assert elevated.cvss_score == 4.2
    assert cvss.severity_band(elevated.cvss_score) == "medium"
    assert "reflected" in elevated.impact
    assert elevated.verification == "POTENTIAL"


def test_calibration_does_not_reach_another_origin():
    csp = _finding("headers.content-security-policy", Severity.LOW)
    reflected = replace(_finding("xss.reflected", Severity.MEDIUM), url="https://other.test/")
    calibrated = {
        finding.check_id: finding for finding in scoring.calibrate([csp, reflected])
    }
    assert calibrated["headers.content-security-policy"].severity is Severity.LOW
