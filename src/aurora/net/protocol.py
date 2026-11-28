"""The narrow transport interface the discovery and check modules depend on.

Both modules only ever need "give me one bounded, in-scope response". Depending
on that shape rather than on :class:`aurora.net.client.AuroraClient` keeps the
checks testable without sockets and makes it impossible for them to bypass the
scope, budget and rate limits by reaching for the client's internals.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from aurora.net.result import FetchResult

__all__ = ["HttpFetcher"]


@runtime_checkable
class HttpFetcher(Protocol):
    """Something that can fetch one URL through the enforced transport."""

    async def fetch(self, url: str, *, method: str = "GET") -> FetchResult:  # pragma: no cover
        ...

    async def aclose(self) -> None:  # pragma: no cover
        ...

    async def __aenter__(self) -> "HttpFetcher":  # pragma: no cover
        ...

    async def __aexit__(self, exc_type, exc, traceback) -> None:  # pragma: no cover, ANN001
        ...
