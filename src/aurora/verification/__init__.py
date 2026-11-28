"""Verification: turning an observation into a scored, reproducible finding.

The checks in :mod:`aurora.assessment` answer "what did the response show?".
This package answers the two questions a report has to answer next:

* **how bad is it** — a CVSS v3.1 base vector per check, kept in a plain table
  (:mod:`aurora.verification.scoring`) rather than guessed per finding;
* **how sure are we** — the verification state a check attaches to its own
  result, which the report never upgrades on its own.

Nothing here talks to the network or to a model. A vector in, a number out.
"""
