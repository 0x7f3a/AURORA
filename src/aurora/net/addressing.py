"""Resolution plus address policy, shared by both transports.

Both the HTTPX transport and the standard-library fallback must make the same
decision here: resolve once, then connect only to an address the scope actually
authorises. Duplicating that logic would give the two paths different security
properties, so it lives in one place and both call it.
"""

from __future__ import annotations

import ipaddress

from aurora.net.addresses import evaluate_address
from aurora.net.errors import AddressNotAllowed
from aurora.net.resolver import Resolver

__all__ = ["resolve_and_validate"]


async def resolve_and_validate(
    *,
    host: str,
    port: int,
    resolver: Resolver,
    allow_private: bool,
) -> str:
    """Return the first address for *host* that the address policy permits."""

    try:
        literal = str(ipaddress.ip_address(host))
    except ValueError:
        literal = ""
    addresses = (literal,) if literal else await resolver.resolve(host, port)
    if not addresses:
        raise AddressNotAllowed(f"{host} resolved to no addresses")

    reasons: list[str] = []
    for candidate in addresses:
        verdict = evaluate_address(candidate, allow_private=allow_private)
        if verdict.allowed:
            return candidate
        reasons.append(verdict.reason)

    raise AddressNotAllowed(
        f"{host} did not resolve to an authorised address: " + "; ".join(reasons)
    )
