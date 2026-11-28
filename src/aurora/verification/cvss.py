"""CVSS v3.1 base score, computed from a vector string.

AURORA is rule-based by design, so a finding never gets a score from a model or
from a hunch: :mod:`aurora.verification.scoring` holds one vector per check, and
this module turns that vector into the number the report quotes.

Only the base metrics are implemented. Temporal and environmental scores need
input the tool does not have (patch availability, deployed countermeasures,
asset criticality), and inventing them would make the number look more precise
than it is. The base equations, including the specification's "round up to one
decimal" rule, are the ones from CVSS v3.1 §7.1.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

__all__ = ["CvssError", "CvssScore", "PREFIX", "base_score", "parse_vector", "severity_band"]

PREFIX = "CVSS:3.1"

_REQUIRED: tuple[str, ...] = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}
_UI = {"N": 0.85, "R": 0.62}
_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.00}
_SCOPE = {"U", "C"}


class CvssError(ValueError):
    """The vector is not a valid CVSS v3.1 base vector."""


def parse_vector(vector: str) -> dict[str, str]:
    """Split *vector* into its metrics, rejecting anything malformed."""

    parts = vector.strip().split("/")
    if not parts or parts[0].strip().upper() != PREFIX:
        raise CvssError(f"not a {PREFIX} vector: {vector!r}")

    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, separator, value = part.partition(":")
        key = key.strip()
        value = value.strip()
        if not separator or not key or not value:
            raise CvssError(f"malformed metric {part!r} in {vector!r}")
        if key in metrics:
            raise CvssError(f"duplicate metric {key!r} in {vector!r}")
        metrics[key] = value

    missing = [key for key in _REQUIRED if key not in metrics]
    if missing:
        raise CvssError(f"{vector!r} is missing {', '.join(missing)}")
    unknown = [key for key in metrics if key not in _REQUIRED]
    if unknown:
        raise CvssError(
            f"{vector!r} has metrics this tool does not score: {', '.join(unknown)}"
        )

    scope = metrics["S"]
    if scope not in _SCOPE:
        raise CvssError(f"invalid scope {scope!r} in {vector!r}")
    for key, allowed in (
        ("AV", _AV),
        ("AC", _AC),
        ("PR", _PR[scope]),
        ("UI", _UI),
        ("C", _IMPACT),
        ("I", _IMPACT),
        ("A", _IMPACT),
    ):
        if metrics[key] not in allowed:
            raise CvssError(f"invalid {key}={metrics[key]!r} in {vector!r}")
    return metrics


def _roundup(value: float) -> float:
    """Round up to one decimal, as CVSS v3.1 requires."""

    return math.ceil(round(value, 6) * 10) / 10


def base_score(vector: str) -> float:
    """Return the base score of *vector* (0.0–10.0)."""

    metrics = parse_vector(vector)
    scope = metrics["S"]

    confidentiality = _IMPACT[metrics["C"]]
    integrity = _IMPACT[metrics["I"]]
    availability = _IMPACT[metrics["A"]]
    iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability)

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    exploitability = (
        8.22
        * _AV[metrics["AV"]]
        * _AC[metrics["AC"]]
        * _PR[scope][metrics["PR"]]
        * _UI[metrics["UI"]]
    )

    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + exploitability, 10))
    return _roundup(min(1.08 * (impact + exploitability), 10))


def severity_band(score: float) -> str:
    """Map a score onto the CVSS qualitative rating."""

    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


@dataclass(frozen=True, slots=True)
class CvssScore:
    """A vector together with the number it evaluates to."""

    vector: str
    score: float

    @property
    def band(self) -> str:
        return severity_band(self.score)

    def describe(self) -> str:
        return f"{self.score:.1f} {self.band} ({self.vector})"
