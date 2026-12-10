"""The narrow transport interface the discovery and check modules depend on.

Both modules only ever need "give me one bounded, in-scope response". Depending
on that shape rather than on :class:`aurora.net.client.AuroraClient` keeps the
checks testable without sockets and makes it impossible for them to bypass the
scope, budget and rate limits by reaching for the client's internals.

:class:`IdentityFetcher` is the same contract with one addition: a request can
be made as a named session, or with no session at all. Only the authorization
differential and the form replay use it, and only when the operator supplied a
cookie jar and asked for those checks.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from aurora.net.result import FetchResult

__all__ = ["HttpFetcher", "IdentityFetcher"]


@runtime_checkable
class HttpFetcher(Protocol):
    """Something that can fetch one URL through the enforced transport.

    ``body`` is only accepted with ``method="POST"``; the transport rejects a
    body on any other method.
    """

    async def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str = "",
    ) -> FetchResult:  # pragma: no cover
        ...

    async def aclose(self) -> None:  # pragma: no cover
        ...

    async def __aenter__(self) -> "HttpFetcher":  # pragma: no cover
        ...

    async def __aexit__(self, exc_type, exc, traceback) -> None:  # pragma: no cover, ANN001
        ...


@runtime_checkable
class IdentityFetcher(Protocol):
    """A fetcher that can make a request as one session, or with no session."""

    async def fetch_as(
        self,
        identity: str | None,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str = "",
    ) -> FetchResult:  # pragma: no cover
        ...
