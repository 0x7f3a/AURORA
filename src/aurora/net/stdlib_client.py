"""HTTP/1.1 transport with no third-party dependency.

This is the transport used when HTTPX is not installed, so that
``python3 run.py scan https://target/`` works from a bare interpreter. It
performs exactly the same steps as :class:`aurora.net.client.AuroraClient`:

1. canonicalise the URL (:mod:`aurora.scope.urls`);
2. evaluate scope **before** touching the network;
3. resolve once and validate every address against the address policy
   (:mod:`aurora.net.addressing`);
4. connect to the validated literal, keeping the logical ``Host`` and the
   logical hostname for TLS SNI and certificate verification;
5. reserve budget, take a concurrency slot, wait for a rate token;
6. read the body with a hard size cap;
7. on a redirect, resolve ``Location`` against the logical URL and repeat from
   step 2 for that hop — redirects are never followed implicitly.

The blocking ``http.client`` call runs in a worker thread. The outer timeout
cancels the await; the socket is left with its own timeout so the thread ends
soon after, and nothing is reused.

Where the two transports differ is written down rather than hidden: HTTPX adds
its own HTTP/1.1 framing checks and connection pooling (pooling is disabled
there), while this one opens one connection per hop with ``Connection: close``.
Neither difference changes which addresses, paths or redirects are permitted.
"""

from __future__ import annotations

import asyncio
import http.client
import ssl
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Mapping

from aurora.config.models import NetworkLimits, RunLimits
from aurora.errors import ConfigError, UrlError, UsageError
from aurora.net.addressing import resolve_and_validate
from aurora.net.budget import RateLimiter, RequestBudget
from aurora.net.cookies import CookieIdentity
from aurora.net.errors import (
    HeaderLimitExceeded,
    RequestTimedOut,
    RequestTooLarge,
    ResponseTooLarge,
    ScopeViolation,
    TooManyRedirects,
    TransportError,
)
from aurora.net.resolver import Resolver, SystemResolver
from aurora.net.result import FetchResult
from aurora.scope.policy import ScopePolicy
from aurora.scope.urls import NormalizedURL, normalize_url

__all__ = ["StdlibClient"]

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})
#: A POST that is redirected with one of these becomes a GET, as browsers do.
_POST_TO_GET = frozenset({301, 302, 303})
_CHUNK = 65536


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a validated IP literal while verifying the original hostname.

    ``HTTPSConnection`` wraps the socket using ``self.host`` for both SNI and
    certificate verification. Pinning rewrites the host to an address, so the
    logical hostname is carried separately and handed to ``wrap_socket`` here.
    """

    def __init__(
        self,
        address: str,
        port: int,
        *,
        server_hostname: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(address, port, timeout=timeout, context=context)
        self._aurora_server_hostname = server_hostname

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(  # type: ignore[union-attr]
            self.sock, server_hostname=self._aurora_server_hostname
        )


@dataclass(frozen=True, slots=True)
class _Hop:
    status_code: int
    headers: Mapping[str, str]
    raw_headers: tuple[tuple[str, str], ...]
    body: bytes
    location: str | None


def _build_ssl_context(verify: bool | str | ssl.SSLContext) -> ssl.SSLContext:
    if isinstance(verify, ssl.SSLContext):
        return verify
    if verify is False:  # pragma: no cover - not reachable from the CLI
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if verify is True:
        return ssl.create_default_context()
    try:
        return ssl.create_default_context(cafile=verify)
    except OSError as exc:
        raise ConfigError(
            f"cannot load CA bundle {verify}: {exc}",
            hint="check the configured CA file path",
        ) from exc


class StdlibClient:
    """Scope-enforcing, resource-bounded transport built on ``http.client``."""

    def __init__(
        self,
        *,
        policy: ScopePolicy,
        network_limits: NetworkLimits,
        run_limits: RunLimits,
        user_agent: str,
        resolver: Resolver | None = None,
        verify: bool | str | ssl.SSLContext = True,
        identities: Mapping[str, CookieIdentity] | None = None,
        default_identity: str | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._policy = policy
        self._limits = network_limits
        self._user_agent = user_agent
        self._identities = dict(identities or {})
        if default_identity is not None and default_identity not in self._identities:
            raise ConfigError(
                f"default identity {default_identity!r} has no cookie jar"
            )
        self._default_identity = default_identity
        self._resolver: Resolver = resolver if resolver is not None else SystemResolver()
        self._ssl_context = _build_ssl_context(verify)
        self._clock = clock
        self._budget = RequestBudget(
            max_requests=run_limits.max_requests,
            max_wall_seconds=run_limits.max_wall_seconds,
            clock=clock,
        )
        self._limiter = RateLimiter(
            rate_per_second=network_limits.requests_per_second,
            clock=clock,
            sleep=sleep,
        )
        self._semaphore = asyncio.Semaphore(network_limits.max_concurrency)
        self._closed = False

    @property
    def requests_made(self) -> int:
        return self._budget.requests_made

    @property
    def elapsed_seconds(self) -> float:
        return self._budget.elapsed_seconds

    async def __aenter__(self) -> "StdlibClient":
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> None:  # noqa: ANN001 - protocol
        await self.aclose()

    async def aclose(self) -> None:
        self._closed = True

    async def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str = "",
    ) -> FetchResult:
        return await self._fetch(
            url,
            method=method,
            body=body,
            content_type=content_type,
            identity=self._default_identity,
        )

    async def fetch_as(
        self,
        identity: str | None,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str = "",
    ) -> FetchResult:
        return await self._fetch(
            url,
            method=method,
            body=body,
            content_type=content_type,
            identity=identity,
        )

    async def _fetch(
        self,
        url: str,
        *,
        method: str,
        body: bytes | None,
        content_type: str,
        identity: str | None,
    ) -> FetchResult:
        if self._closed:
            raise UsageError("client is closed")
        verb = method.upper()
        if verb not in _ALLOWED_METHODS:
            raise UsageError(
                f"method {method!r} is not supported; use GET, HEAD or POST"
            )
        if body is not None and verb != "POST":
            raise UsageError("a request body is only sent with POST")
        if verb == "POST" and not content_type:
            raise UsageError("POST needs a content type")
        if body is not None and len(body) > self._limits.max_request_bytes:
            raise RequestTooLarge(
                f"request body exceeded {self._limits.max_request_bytes} bytes"
            )

        requested = normalize_url(url)
        try:
            async with asyncio.timeout(self._limits.total_timeout_seconds):
                return await self._follow_redirects(
                    requested, verb, body, content_type, identity
                )
        except TimeoutError as exc:
            raise RequestTimedOut(
                f"request to {requested.to_url()} exceeded "
                f"{self._limits.total_timeout_seconds:g}s total timeout"
            ) from exc

    async def _follow_redirects(
        self,
        requested: NormalizedURL,
        method: str,
        body: bytes | None,
        content_type: str,
        identity: str | None,
    ) -> FetchResult:
        started = self._clock()
        current = requested
        chain: list[str] = []
        address = ""

        for hop_index in range(self._limits.max_redirects + 1):
            decision = self._policy.evaluate(current)
            if not decision.allowed:
                raise ScopeViolation(f"{current.to_url()} is out of scope: {decision.reason}")

            address = await resolve_and_validate(
                host=current.host,
                port=current.port,
                resolver=self._resolver,
                allow_private=decision.allow_private,
            )
            chain.append(current.to_url())
            hop = await self._send(
                current, address, method, body, content_type, identity
            )

            if hop.location is not None and hop.status_code in _REDIRECT_STATUS_CODES:
                if hop_index >= self._limits.max_redirects:
                    raise TooManyRedirects(
                        f"exceeded {self._limits.max_redirects} redirects while following "
                        f"{requested.to_url()}"
                    )
                try:
                    current = normalize_url(hop.location, base=current.to_url())
                except UrlError as exc:
                    raise ScopeViolation(
                        f"refusing redirect from {current.to_url()} to "
                        f"{hop.location!r}: {exc}"
                    ) from exc
                if method == "POST" and hop.status_code in _POST_TO_GET:
                    method, body, content_type = "GET", None, ""
                continue

            return FetchResult(
                requested_url=requested.to_url(),
                final_url=current.to_url(),
                status_code=hop.status_code,
                headers=hop.headers,
                raw_headers=hop.raw_headers,
                body=hop.body,
                redirect_chain=tuple(chain),
                address=address,
                elapsed_seconds=max(0.0, self._clock() - started),
            )

        raise TooManyRedirects(  # pragma: no cover - loop always returns or raises
            f"exceeded {self._limits.max_redirects} redirects"
        )

    async def _send(
        self,
        url: NormalizedURL,
        address: str,
        method: str,
        body: bytes | None,
        content_type: str,
        identity: str | None,
    ) -> _Hop:
        self._budget.reserve()
        async with self._semaphore:
            await self._limiter.acquire()
            return await asyncio.to_thread(
                self._blocking_request,
                url,
                address,
                method,
                body,
                content_type,
                identity,
            )

    def _blocking_request(
        self,
        url: NormalizedURL,
        address: str,
        method: str,
        body: bytes | None,
        content_type: str,
        identity: str | None,
    ) -> _Hop:
        timeout = self._limits.read_timeout_seconds
        connection: http.client.HTTPConnection
        if url.scheme == "https":
            connection = _PinnedHTTPSConnection(
                address,
                url.port,
                server_hostname=url.host,
                timeout=timeout,
                context=self._ssl_context,
            )
        else:
            connection = http.client.HTTPConnection(address, url.port, timeout=timeout)

        target = url.path + (f"?{url.query}" if url.query else "")
        try:
            connection.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", url.host_header)
            connection.putheader("User-Agent", self._user_agent)
            connection.putheader("Accept", "*/*")
            connection.putheader("Connection", "close")
            cookie = (
                self._identities[identity].header_for(url)
                if identity is not None
                else ""
            )
            if cookie:
                connection.putheader("Cookie", cookie)
            if body is not None:
                connection.putheader("Content-Type", content_type)
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)

            response = connection.getresponse()
            raw_headers = tuple((name, value) for name, value in response.getheaders())
            header_bytes = sum(
                len(name.encode("latin-1", "replace"))
                + len(value.encode("latin-1", "replace"))
                + 4
                for name, value in raw_headers
            )
            if header_bytes > self._limits.max_header_bytes:
                raise HeaderLimitExceeded(
                    f"response headers from {url.to_url()} exceeded "
                    f"{self._limits.max_header_bytes} bytes"
                )

            headers = dict(raw_headers)
            location = response.getheader("Location")
            if location is not None and response.status in _REDIRECT_STATUS_CODES:
                return _Hop(
                    status_code=response.status,
                    headers=headers,
                    raw_headers=raw_headers,
                    body=b"",
                    location=location,
                )

            limit = self._limits.max_response_bytes
            body = bytearray()
            while True:
                chunk = response.read(_CHUNK)
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > limit:
                    raise ResponseTooLarge(
                        f"response body from {url.to_url()} exceeded {limit} bytes"
                    )

            return _Hop(
                status_code=response.status,
                headers=headers,
                raw_headers=raw_headers,
                body=bytes(body),
                location=None,
            )
        except TimeoutError as exc:
            raise RequestTimedOut(f"{method} {url.to_url()} timed out") from exc
        except ssl.SSLError as exc:
            raise TransportError(
                f"{method} {url.to_url()} TLS failure: {type(exc).__name__}: {exc}"
            ) from exc
        except (http.client.HTTPException, OSError) as exc:
            raise TransportError(
                f"{method} {url.to_url()} failed: {type(exc).__name__}: {exc}"
            ) from exc
        finally:
            try:
                connection.close()
            except Exception:  # pragma: no cover - best effort
                pass
