"""The result type shared by every transport.

It lives in its own module so that discovery and the checks can import it
without importing :mod:`aurora.net.client`, which needs HTTPX. On a bare
interpreter the standard-library transport produces the same value and the rest
of the pipeline cannot tell the difference.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

__all__ = ["FetchResult"]


@dataclass(frozen=True, slots=True)
class FetchResult:
    """A completed, in-scope response."""

    requested_url: str
    final_url: str
    status_code: int
    headers: Mapping[str, str]
    raw_headers: tuple[tuple[str, str], ...]
    body: bytes
    redirect_chain: tuple[str, ...]
    address: str
    elapsed_seconds: float
