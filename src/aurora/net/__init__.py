"""Bounded, scope-enforcing HTTP transport.

Two implementations share one policy: :class:`aurora.net.client.AuroraClient`
(HTTPX) and :class:`aurora.net.stdlib_client.StdlibClient` (standard library
only, used when HTTPX is not installed). ``AuroraClient`` is imported
defensively so that importing this package — which happens for every scan —
never requires HTTPX.
"""

from __future__ import annotations

from aurora.net.addresses import (
    AddressClass,
    AddressDecision,
    classify_address,
    evaluate_address,
)
from aurora.net.budget import RateLimiter, RequestBudget
from aurora.net.cookies import CookieIdentity, load_identity
from aurora.net.errors import (
    AddressNotAllowed,
    BudgetExhausted,
    HeaderLimitExceeded,
    NetworkError,
    RequestTimedOut,
    RequestTooLarge,
    ResolutionError,
    ResponseTooLarge,
    ScopeViolation,
    TooManyRedirects,
    TransportError,
)
from aurora.net.pinning import PinnedTarget, build_pinned_target
from aurora.net.protocol import HttpFetcher, IdentityFetcher
from aurora.net.resolver import Resolver, SystemResolver
from aurora.net.result import FetchResult
from aurora.net.stdlib_client import StdlibClient

try:  # pragma: no cover - depends on whether httpx is installed
    from aurora.net.client import AuroraClient
except ImportError:  # httpx is optional at runtime; the stdlib client covers it
    AuroraClient = None  # type: ignore[assignment,misc]

__all__ = [
    "AddressClass",
    "AddressDecision",
    "AddressNotAllowed",
    "AuroraClient",
    "BudgetExhausted",
    "CookieIdentity",
    "FetchResult",
    "HeaderLimitExceeded",
    "HttpFetcher",
    "IdentityFetcher",
    "NetworkError",
    "PinnedTarget",
    "RateLimiter",
    "RequestBudget",
    "RequestTimedOut",
    "RequestTooLarge",
    "ResolutionError",
    "Resolver",
    "ResponseTooLarge",
    "ScopeViolation",
    "StdlibClient",
    "SystemResolver",
    "TooManyRedirects",
    "TransportError",
    "build_pinned_target",
    "classify_address",
    "evaluate_address",
    "load_identity",
]
