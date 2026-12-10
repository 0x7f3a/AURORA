"""Pick a transport at runtime.

HTTPX is the reference implementation: its HTTP/1.1 framing and TLS handling are
better tested than anything AURORA could hand-roll. It is nevertheless optional,
because requiring an install to run a scanner is a real obstacle; when it is
absent the standard-library transport enforces the same scope, address, budget
and rate decisions and produces the same :class:`FetchResult`.

The choice is made once, here, so no other module needs to know which one is in
use.
"""

from __future__ import annotations

import ssl
from typing import Any, Mapping

from aurora.config.models import NetworkLimits, RunLimits
from aurora.net.cookies import CookieIdentity
from aurora.net.protocol import HttpFetcher
from aurora.net.resolver import Resolver
from aurora.scope.policy import ScopePolicy

__all__ = ["TRANSPORT_HTTPX", "TRANSPORT_STDLIB", "create_client", "transport_name"]

TRANSPORT_HTTPX = "httpx"
TRANSPORT_STDLIB = "stdlib"


def _httpx_available() -> bool:
    try:
        import httpx  # noqa: F401
    except ImportError:
        return False
    return True


def transport_name() -> str:
    """Which transport :func:`create_client` would build right now."""

    return TRANSPORT_HTTPX if _httpx_available() else TRANSPORT_STDLIB


def create_client(
    *,
    policy: ScopePolicy,
    network_limits: NetworkLimits,
    run_limits: RunLimits,
    user_agent: str,
    resolver: Resolver | None = None,
    verify: bool | str | ssl.SSLContext = True,
    identities: Mapping[str, CookieIdentity] | None = None,
    default_identity: str | None = None,
    **kwargs: Any,
) -> HttpFetcher:
    """Build the best available transport for these limits."""

    if _httpx_available():
        from aurora.net.client import AuroraClient

        return AuroraClient(
            policy=policy,
            network_limits=network_limits,
            run_limits=run_limits,
            user_agent=user_agent,
            resolver=resolver,
            verify=verify,
            identities=identities,
            default_identity=default_identity,
            **kwargs,
        )

    from aurora.net.stdlib_client import StdlibClient

    return StdlibClient(
        policy=policy,
        network_limits=network_limits,
        run_limits=run_limits,
        user_agent=user_agent,
        resolver=resolver,
        verify=verify,
        identities=identities,
        default_identity=default_identity,
        **kwargs,
    )
