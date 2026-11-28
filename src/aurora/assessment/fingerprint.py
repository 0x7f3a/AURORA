"""Hosting-platform fingerprints, from response headers only.

A ``Server`` banner is not always the application leaking its stack. Shared
hosting platforms stamp every response they serve with their own value, so
``Server: GitHub.com`` on a GitHub Pages site says nothing an attacker cannot
already read from the URL. Treating that as a disclosure weakness would report a
characteristic of the platform as if it were a defect in the site.

This module records the platform as context instead. It makes no request: the
headers are the ones discovery already fetched, and the only output is a name
plus the header that identified it.

The table is deliberately small and explicit. A fingerprint is a claim about
the response, so a rule only matches on a header value that the platform is
known to send — never on a guess derived from the page's content.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

__all__ = ["Fingerprint", "PLATFORMS", "identify", "platform_banner"]


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """One recognised platform and the header that gave it away."""

    platform: str
    header: str
    value: str
    note: str


@dataclass(frozen=True, slots=True)
class _Platform:
    """A platform and the header rules that identify it.

    ``rules`` maps a lower-case header name to the substrings that identify the
    platform in its value. An empty needle tuple means the header's presence is
    enough, which is the case for response-id headers.
    """

    name: str
    note: str
    rules: tuple[tuple[str, tuple[str, ...]], ...]


#: Order matters: the first platform whose rule matches wins, so a platform
#: that stamps its own ``Server`` value is checked before the generic cache or
#: proxy it happens to sit behind.
PLATFORMS: tuple[_Platform, ...] = (
    _Platform(
        "GitHub Pages",
        "GitHub Pages stamps this banner on every site it serves, and the same "
        "value appears on unrelated GitHub Pages sites.",
        (
            ("server", ("github.com",)),
            ("x-github-request-id", ()),
        ),
    ),
    _Platform(
        "Cloudflare",
        "Cloudflare adds this header at its edge for every site behind it.",
        (
            ("server", ("cloudflare",)),
            ("cf-ray", ()),
        ),
    ),
    _Platform(
        "Vercel",
        "Vercel adds this header at its edge for every deployment it serves.",
        (
            ("server", ("vercel",)),
            ("x-vercel-id", ()),
        ),
    ),
    _Platform(
        "Netlify",
        "Netlify adds this header for every site it hosts.",
        (
            ("server", ("netlify",)),
            ("x-nf-request-id", ()),
        ),
    ),
    _Platform(
        "Firebase Hosting",
        "Firebase Hosting adds this header for every site it serves.",
        (("server", ("firebase",)),),
    ),
    _Platform(
        "GitHub",
        "GitHub's own front end identified itself in this header.",
        (("x-served-by", ("github",)),),
    ),
    _Platform(
        "Fastly",
        "Fastly identifies its cache nodes in these headers for every customer.",
        (
            ("x-fastly-request-id", ()),
            ("x-served-by", ("cache-",)),
        ),
    ),
    _Platform(
        "Amazon CloudFront",
        "CloudFront adds this header at its edge for every distribution.",
        (
            ("via", ("cloudfront",)),
            ("x-amz-cf-id", ()),
        ),
    ),
    _Platform(
        "Amazon S3",
        "S3 serves static websites directly and identifies itself the same way "
        "for every bucket.",
        (("server", ("amazons3",)),),
    ),
    _Platform(
        "Heroku",
        "Heroku's router adds this header for every application it serves.",
        (("via", ("vegur",)),),
    ),
    _Platform(
        "Varnish",
        "A Varnish cache sits in front of the application and adds this header "
        "for every site it fronts.",
        (("via", ("varnish",)),),
    ),
)


def identify(headers: Mapping[str, str]) -> Fingerprint | None:
    """Return the first recognised platform in *headers*, or ``None``."""

    lowered = {name.lower(): value for name, value in headers.items()}
    for platform in PLATFORMS:
        for header, needles in platform.rules:
            value = lowered.get(header)
            if value is None:
                continue
            if not needles:
                return Fingerprint(platform.name, header, value, platform.note)
            folded = value.lower()
            if any(needle in folded for needle in needles):
                return Fingerprint(platform.name, header, value, platform.note)
    return None


def platform_banner(header: str, value: str) -> str | None:
    """Name the platform when ``header: value`` is its own generic banner.

    Used by the disclosure check so the platform's ``Server`` line is not
    reported as the application disclosing its stack. The comparison is against
    the same rules :func:`identify` uses, so the two checks cannot disagree.
    """

    folded_header = header.strip().lower()
    folded = value.strip().lower()
    for platform in PLATFORMS:
        for rule_header, needles in platform.rules:
            if rule_header != folded_header or not needles:
                continue
            if any(needle in folded for needle in needles):
                return platform.name
    return None
