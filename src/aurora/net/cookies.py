"""Session identities, loaded from a Netscape cookie jar.

AURORA does not log in and never asks for a password. An operator who already
has a session exports it as a cookie file — the ``cookies.txt`` format that
curl and the common browser extensions write — and names that file on the
command line. The file is read once, here, and this module decides which of its
cookies belong to a request. Two identities are used for one thing: to ask the
same URL as two different accounts and compare what came back.

The format is parsed directly instead of through :mod:`http.cookiejar`,
because that loader applies a browser cookie policy while reading and silently
drops entries it dislikes (an IP-literal host, for one). A session file that
is quietly half-loaded would make an assessment look anonymous when it is not.

Nothing in this module writes a cookie value to a log, a console line or a
report. :meth:`CookieIdentity.describe` reports the identity name, how many
cookies were loaded and the hosts they are scoped to, which is what an operator
needs in order to see that the right file was picked up.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from aurora.errors import ConfigError
from aurora.scope.urls import NormalizedURL

__all__ = ["CookieIdentity", "load_identity"]

_HTTPONLY_PREFIX = "#HttpOnly_"
_TRUE = frozenset({"true", "1", "yes"})


@dataclass(frozen=True, slots=True)
class _Cookie:
    name: str
    value: str
    domain: str
    subdomains: bool
    path: str
    secure: bool
    expires: float | None


def _path_matches(cookie_path: str, request_path: str) -> bool:
    """RFC 6265 §5.1.4 path-match, including the directory boundary."""

    cookie_path = cookie_path or "/"
    request_path = request_path or "/"
    if request_path == cookie_path:
        return True
    if not request_path.startswith(cookie_path):
        return False
    return cookie_path.endswith("/") or request_path[len(cookie_path)] == "/"


def _parse(text: str, source: Path) -> tuple[_Cookie, ...]:
    """Parse Netscape lines, rejecting the file rather than skipping a line."""

    cookies: list[_Cookie] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip("\r")
        if line.startswith(_HTTPONLY_PREFIX):
            line = line[len(_HTTPONLY_PREFIX) :]
        elif line.lstrip().startswith(("#", "$")) or not line.strip():
            continue

        fields = line.split("\t")
        if len(fields) != 7:
            raise ConfigError(
                f"the cookie jar {source} is not Netscape format: "
                f"line {number} has {len(fields)} tab-separated fields, not 7",
                hint="export the session as a Netscape cookies.txt file",
            )

        domain, subdomains, path, secure, expires, name, value = fields
        if not domain or not name:
            raise ConfigError(
                f"the cookie jar {source} has an empty domain or name on "
                f"line {number}",
                hint="export the session as a Netscape cookies.txt file",
            )

        try:
            expiry = None if expires in {"", "0"} else float(expires)
        except ValueError as exc:
            raise ConfigError(
                f"the cookie jar {source} has a non-numeric expiry on "
                f"line {number}"
            ) from exc

        cookies.append(
            _Cookie(
                name=name,
                value=value,
                domain=domain,
                subdomains=subdomains.strip().lower() in _TRUE
                or domain.startswith("."),
                path=path,
                secure=secure.strip().lower() in _TRUE,
                expires=expiry,
            )
        )
    return tuple(cookies)


@dataclass(frozen=True, slots=True)
class CookieIdentity:
    """The cookies exported for one account, and the URL they apply to."""

    name: str
    cookies: tuple[_Cookie, ...]

    def header_for(self, url: NormalizedURL) -> str:
        """The ``Cookie`` header for *url*, or ``""`` when none applies."""

        now = time.time()
        host = url.host.lower().rstrip(".")
        secure = url.scheme == "https"
        parts: list[str] = []
        for cookie in self.cookies:
            if cookie.expires is not None and cookie.expires <= now:
                continue
            if cookie.secure and not secure:
                continue
            domain = cookie.domain.lower().lstrip(".")
            if cookie.subdomains:
                # A domain cookie is also sent to its subdomains; a host-only
                # cookie only to the exact host.
                if host != domain and not host.endswith("." + domain):
                    continue
            elif host != domain:
                continue
            if not _path_matches(cookie.path, url.path):
                continue
            parts.append(f"{cookie.name}={cookie.value}")
        return "; ".join(parts)

    @property
    def hosts(self) -> tuple[str, ...]:
        return tuple(sorted({cookie.domain.lstrip(".").lower() for cookie in self.cookies}))

    def describe(self) -> str:
        """A console/report-safe summary; never includes a value."""

        hosts = ", ".join(self.hosts) or "no host"
        return f"{self.name}: {len(self.cookies)} cookie(s) for {hosts}"


def load_identity(name: str, path: Path) -> CookieIdentity:
    """Read the Netscape-format jar at *path* as the identity *name*."""

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ConfigError(
            f"cannot read the cookie jar {path}: {exc}",
            hint="export the session as a Netscape cookies.txt file",
        ) from exc

    cookies = _parse(text, path)
    if not cookies:
        raise ConfigError(
            f"the cookie jar {path} contains no usable cookie",
            hint="check that the file is a Netscape cookies.txt export and not empty",
        )
    return CookieIdentity(name=name, cookies=cookies)
