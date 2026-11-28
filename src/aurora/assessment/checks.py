"""Security checks for discovered pages.

Two kinds of check live here:

* **passive** — derived from responses already fetched by discovery. They make
  no extra requests and cannot change server state.
* **active** — one bounded, non-destructive request per test: a marker payload to
  see whether output is reflected unencoded, a single quote to provoke a
  database error message, and a fixed list of conventionally sensitive paths.
  Nothing is brute-forced, nothing is written, and only ``GET`` is used.

Every check returns a :class:`Finding` with an explicit severity, confidence and
verification state so the report can distinguish "the header is absent" from
"this looks like an injection point but we did not exploit it".

Scope, budget and rate limits are not enforced here: the checks go through
:class:`aurora.net.protocol.HttpFetcher`, which is the enforcing transport.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import parse_qsl, urlencode

from aurora.assessment.models import Evidence, Finding, Severity
from aurora.discovery.crawler import Page
from aurora.errors import AuroraError
from aurora.net.errors import ScopeViolation
from aurora.net.protocol import HttpFetcher
from aurora.net.result import FetchResult
from aurora.observability.redaction import redact_text, redact_url
from aurora.scope.urls import NormalizedURL, normalize_url

__all__ = [
    "SENSITIVE_PATHS",
    "check_comments",
    "check_cookies",
    "check_disclosure",
    "check_forms",
    "check_security_headers",
    "check_transport",
    "parameter_kind",
    "probe_open_redirect",
    "probe_path_traversal",
    "probe_reflection",
    "probe_robots",
    "probe_sensitive_paths",
    "probe_sql_error",
    "with_parameter",
]

_VERSION = re.compile(r"\d+\.\d+")
_COMMENT_KEYWORDS = re.compile(
    r"\b(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|token|"
    r"todo|fixme|hack|internal|debug|deprecated|credential)s?\b",
    re.IGNORECASE,
)
_SESSION_COOKIE = re.compile(
    r"(sess|sid|auth|token|jwt|login|remember|user)", re.IGNORECASE
)

#: (header, severity, title, why it matters, how to fix it)
_HEADER_CHECKS: tuple[tuple[str, Severity, str, str, str], ...] = (
    (
        "content-security-policy",
        Severity.LOW,
        "Content-Security-Policy is not set",
        "Without a CSP the browser applies no restriction to the scripts, styles "
        "and frames a page may load, so any markup that reaches the page executes "
        "with the application's privileges.",
        "Send a Content-Security-Policy that forbids inline script, restricts "
        "script-src and object-src to trusted origins, and sets frame-ancestors.",
    ),
    (
        "strict-transport-security",
        Severity.LOW,
        "Strict-Transport-Security is not set",
        "Without HSTS a browser will still attempt plain HTTP to this host, which "
        "allows an attacker on the network to downgrade or intercept the session.",
        "Send Strict-Transport-Security on every HTTPS response, for example "
        "'max-age=31536000; includeSubDomains'.",
    ),
    (
        "x-content-type-options",
        Severity.LOW,
        "X-Content-Type-Options is not set",
        "Without 'nosniff' some browsers second-guess the declared Content-Type, "
        "which can turn an uploaded or reflected file into executable markup.",
        "Send 'X-Content-Type-Options: nosniff'.",
    ),
    (
        "referrer-policy",
        Severity.INFO,
        "Referrer-Policy is not set",
        "The default referrer behaviour leaks full URLs — including tokens in "
        "query strings — to third-party sites the page links to.",
        "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    ),
    (
        "permissions-policy",
        Severity.INFO,
        "Permissions-Policy is not set",
        "Browser features such as camera, microphone and geolocation are not "
        "restricted, so embedded content inherits access to them.",
        "Send a Permissions-Policy that disables features the application does "
        "not use.",
    ),
)

#: (path, needles, title, severity, description, remediation)
SENSITIVE_PATHS: tuple[tuple[str, tuple[str, ...], str, Severity, str, str], ...] = (
    (
        "/.git/config",
        ("[core]",),
        "Git repository metadata is served",
        Severity.HIGH,
        "The .git directory is reachable over HTTP. Its configuration, refs and "
        "objects usually allow the full source history — including secrets that "
        "were removed from the working tree — to be reconstructed.",
        "Serve 404 for dotfiles and .git at the web server, and deploy from an "
        "exported artefact rather than a checked-out repository.",
    ),
    (
        "/.env",
        ("APP_KEY=", "DB_PASSWORD=", "SECRET_KEY=", "DATABASE_URL="),
        "Environment file is served",
        Severity.HIGH,
        "A .env file was returned. These files typically contain database "
        "credentials, application keys and third-party API tokens.",
        "Block dotfiles at the web server, keep .env outside the document root, "
        "and rotate every value it contained.",
    ),
    (
        "/WEB-INF/web.xml",
        ("<web-app",),
        "Java web application descriptor is exposed",
        Severity.HIGH,
        "WEB-INF/web.xml was returned, exposing servlet mappings and often "
        "database or authentication configuration.",
        "Restrict WEB-INF in the servlet container and confirm it returns 404.",
    ),
    (
        "/server-status",
        ("Apache Server Status",),
        "Apache server-status is publicly reachable",
        Severity.HIGH,
        "mod_status exposes current requests, client addresses and the URLs being "
        "served, which leaks sessions and internal paths.",
        "Restrict /server-status to localhost or remove mod_status.",
    ),
    (
        "/server-info",
        ("Apache Server Information",),
        "Apache server-info is publicly reachable",
        Severity.HIGH,
        "mod_info publishes the full server configuration, including module "
        "versions that map directly onto known exploits.",
        "Restrict /server-info to localhost or remove mod_info.",
    ),
    (
        "/phpinfo.php",
        ("PHP Version",),
        "phpinfo() output is publicly reachable",
        Severity.HIGH,
        "A phpinfo page discloses the PHP build, loaded extensions, ini paths, "
        "environment variables and often credentials.",
        "Delete the phpinfo script from production.",
    ),
    (
        "/backup.sql",
        ("CREATE TABLE", "INSERT INTO"),
        "SQL backup file is downloadable",
        Severity.HIGH,
        "A database dump was returned. Dumps contain the full schema and data, "
        "usually including password hashes and personal data.",
        "Remove backups from the document root and store them outside it.",
    ),
    (
        "/backup.zip",
        ("PK\x03\x04",),
        "Archive backup is downloadable",
        Severity.HIGH,
        "A ZIP archive was returned from a predictable backup name. Such archives "
        "usually contain source code, configuration and data.",
        "Remove backups from the document root and store them outside it.",
    ),
    (
        "/config.php.bak",
        ("<?php",),
        "Editor backup of a configuration file is served",
        Severity.HIGH,
        "A .bak copy of a PHP configuration file was returned. Source backups are "
        "not executed, so they disclose credentials verbatim.",
        "Remove backup files from the document root and forbid *.bak/*.old/*~ at "
        "the web server.",
    ),
    (
        "/web.config",
        ("<configuration",),
        "ASP.NET web.config is served",
        Severity.MEDIUM,
        "web.config was returned, exposing connection strings and application "
        "settings.",
        "Block web.config at the web server.",
    ),
    (
        "/.htaccess",
        ("<IfModule", "RewriteEngine"),
        ".htaccess is served",
        Severity.MEDIUM,
        "The Apache access-control file was returned, disclosing rewrite rules, "
        "protected paths and authentication configuration.",
        "Deny access to .ht* files at the web server.",
    ),
    (
        "/docker-compose.yml",
        ("services:",),
        "docker-compose.yml is served",
        Severity.MEDIUM,
        "The compose file was returned, disclosing service topology, image "
        "versions and environment variables.",
        "Keep deployment manifests outside the document root.",
    ),
    (
        "/Dockerfile",
        ("FROM ",),
        "Dockerfile is served",
        Severity.LOW,
        "The Dockerfile was returned, disclosing base image versions and build "
        "steps that help an attacker target known vulnerabilities.",
        "Keep build files outside the document root.",
    ),
    (
        "/.DS_Store",
        ("Bud1",),
        "macOS .DS_Store is served",
        Severity.LOW,
        "A Finder metadata file was returned. It lists the directory's file names, "
        "which helps enumerate content that is otherwise unlinked.",
        "Block .DS_Store at the web server and stop committing it.",
    ),
)

_SQL_ERRORS: tuple[str, ...] = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "sqlstate[",
    "pg_query()",
    "pg_exec()",
    "postgresql query failed",
    "sqlite3.operationalerror",
    "sqlite error",
    "ora-01756",
    "ora-00933",
    "ora-00921",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "syntax error at or near",
    "unexpected end of sql command",
)

_MARKER = "7f3a"

#: Parameter names that conventionally carry a file name or a path. The names
#: decide which extra probe is worth a request: a traversal payload aimed at
#: ``q`` is a wasted request, and a redirect probe aimed at ``id`` proves nothing.
_PATH_PARAMETER = re.compile(
    r"(file|filename|filepath|path|page|template|document|doc|download|include|"
    r"view|folder|directory|resource|asset|locale|language|load|read|content)",
    re.IGNORECASE,
)
_REDIRECT_PARAMETER = re.compile(
    r"(redirect|return|returnto|goto|next|destination|dest|continue|callback|"
    r"back|target|url|uri|link)",
    re.IGNORECASE,
)

#: A traversal sequence that reads a file present on every POSIX host. Nothing
#: user-specific is touched and nothing is written.
_TRAVERSAL_PAYLOAD = "../../../../../../etc/passwd"
_TRAVERSAL_MARKERS: tuple[str, ...] = (
    "root:x:0:0:",
    "root:*:0:0:",
    "[boot loader]",
    "[extensions]",
)

#: A protocol-relative URL on a domain reserved by RFC 2606, so the probe can
#: never reach a real host even if a redirect were followed.
_OPEN_REDIRECT_PAYLOAD = "//aurora-7f3a.invalid/"


def _record(label: str, result: FetchResult, observed: str = "") -> Evidence:
    """One request, captured as replayable metadata for the report."""

    return Evidence.from_result(label, result, observed=observed)

def _finding(
    check_id: str,
    title: str,
    severity: Severity,
    url: str,
    description: str,
    evidence: str,
    remediation: str,
    *,
    confidence: str = "high",
    verification: str = "CONFIRMED",
    records: tuple[Evidence, ...] = (),
) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        severity=severity,
        url=url,
        description=description,
        evidence=evidence,
        remediation=remediation,
        confidence=confidence,
        verification=verification,
        records=records,
    )


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    """Headers arrive with the casing the server used, so compare lower-cased."""

    return {name.lower(): value for name, value in headers.items()}


def _snippet(text: str, needle: str, *, width: int = 160) -> str:
    index = text.find(needle)
    if index < 0:
        return text[:width]
    start = max(0, index - width // 2)
    return text[start : start + width]


# ---------------------------------------------------------------- passive


def check_security_headers(page: Page) -> list[Finding]:
    """Report missing browser-hardening headers on one page."""

    headers = _lower(page.headers)
    present = set(headers)
    findings: list[Finding] = []
    for header, severity, title, why, fix in _HEADER_CHECKS:
        if header == "strict-transport-security" and not page.url.startswith("https://"):
            continue
        if header in present:
            continue
        if header == "x-frame-options" and "content-security-policy" in present:
            continue
        findings.append(
            _finding(
                f"headers.{header}",
                title,
                severity,
                page.url,
                why,
                f"GET {page.url} → {page.status_code}; response headers do not "
                f"include {header}.",
                fix,
            )
        )
    # Clickjacking is only covered when neither legacy header nor CSP sets it.
    csp = headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in present and "frame-ancestors" not in csp:
        findings.append(
            _finding(
                "headers.clickjacking",
                "Framing is not restricted (no X-Frame-Options, no CSP frame-ancestors)",
                Severity.LOW,
                page.url,
                "The page can be embedded in a frame on any origin, which allows "
                "clickjacking: invisible frames placed over attacker content make "
                "the user click controls they cannot see.",
                f"GET {page.url} → no X-Frame-Options header and no frame-ancestors "
                "directive in Content-Security-Policy.",
                "Send 'X-Frame-Options: DENY' (or SAMEORIGIN) and add "
                "frame-ancestors to the CSP.",
            )
        )
    return findings


def _cookie_parts(raw: str) -> tuple[str, set[str]]:
    pieces = [piece.strip() for piece in raw.split(";") if piece.strip()]
    name = pieces[0].split("=", 1)[0].strip() if pieces else ""
    flags = {piece.split("=", 1)[0].strip().lower() for piece in pieces[1:]}
    return name, flags


def check_cookies(page: Page) -> list[Finding]:
    """Report cookies missing Secure, HttpOnly or SameSite."""

    findings: list[Finding] = []
    https = page.url.startswith("https://")
    for name, value in page.raw_headers:
        if name.lower() != "set-cookie":
            continue
        cookie_name, flags = _cookie_parts(value)
        if not cookie_name:
            continue
        session_like = bool(_SESSION_COOKIE.search(cookie_name))
        severity = Severity.MEDIUM if session_like else Severity.LOW

        if https and "secure" not in flags:
            findings.append(
                _finding(
                    "cookies.secure",
                    f"Cookie '{cookie_name}' is sent without the Secure flag",
                    severity,
                    page.url,
                    "The Secure flag keeps the cookie off plaintext HTTP. Without "
                    "it one HTTP request to the same host — a downgrade, or a "
                    "typo in a link — discloses the cookie to anyone watching.",
                    f"Set-Cookie: {cookie_name}=<value hidden>; flags: "
                    + (", ".join(sorted(flags)) or "none"),
                    f"Add 'Secure' to the {cookie_name} cookie.",
                )
            )
        if "httponly" not in flags:
            findings.append(
                _finding(
                    "cookies.httponly",
                    f"Cookie '{cookie_name}' is readable from JavaScript (no HttpOnly)",
                    severity,
                    page.url,
                    "Without HttpOnly any script on the origin can read the cookie, "
                    "so a single cross-site scripting flaw escalates from page "
                    "tampering to session theft.",
                    f"Set-Cookie: {cookie_name}=<value hidden>; flags: "
                    + (", ".join(sorted(flags)) or "none"),
                    f"Add 'HttpOnly' to the {cookie_name} cookie.",
                )
            )
        if "samesite" not in flags:
            findings.append(
                _finding(
                    "cookies.samesite",
                    f"Cookie '{cookie_name}' has no SameSite attribute",
                    Severity.LOW,
                    page.url,
                    "Without SameSite the cookie is attached to cross-site requests, "
                    "which is the precondition for most cross-site request forgery.",
                    f"Set-Cookie: {cookie_name}=<value hidden>; flags: "
                    + (", ".join(sorted(flags)) or "none"),
                    f"Add 'SameSite=Lax' (or Strict) to the {cookie_name} cookie.",
                )
            )
    return findings


def check_disclosure(page: Page) -> list[Finding]:
    """Report server software and version disclosure."""

    findings: list[Finding] = []
    headers = _lower(page.headers)
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = headers.get(header)
        if not value:
            continue
        versioned = bool(_VERSION.search(value))
        findings.append(
            _finding(
                f"disclosure.{header.replace('-', '_')}",
                f"{header.title()} header discloses the server software"
                + (" and version" if versioned else ""),
                Severity.INFO,
                page.url,
                "Banner disclosure tells an attacker which product and version to "
                "look up, removing the reconnaissance step from an attack."
                + (" " if versioned else ""),
                f"{header}: {value}",
                f"Remove or generalise the {header} header at the web server.",
            )
        )
    return findings


def check_comments(page: Page) -> list[Finding]:
    """Report HTML comments that look like leaked implementation notes."""

    findings: list[Finding] = []
    for comment in page.document.comments:
        match = _COMMENT_KEYWORDS.search(comment)
        if not match:
            continue
        findings.append(
            _finding(
                "content.sensitive-comment",
                f"HTML comment mentions '{match.group(0).lower()}'",
                Severity.INFO,
                page.url,
                "Comments are shipped to every visitor. Notes about credentials, "
                "internal hosts or unfinished access control tell an attacker where "
                "to look next.",
                " ".join(comment.split())[:220],
                "Strip comments from production HTML, or keep them out of templates "
                "that render for anonymous users.",
                confidence="medium",
                verification="POTENTIAL",
            )
        )
    return findings


def check_directory_listing(page: Page) -> list[Finding]:
    if not page.document.directory_listing:
        return []
    return [
        _finding(
            "content.directory-listing",
            "Directory listing is enabled",
            Severity.MEDIUM,
            page.url,
            "The server returns a browsable index of this directory, which exposes "
            "files that are not linked from anywhere else.",
            f"GET {page.url} → {page.status_code}, title {page.document.title!r}.",
            "Disable automatic directory indexes ('Options -Indexes' in Apache, "
            "'autoindex off' in nginx).",
        )
    ]


def check_transport(page: Page) -> list[Finding]:
    if page.url.startswith("https://"):
        return []
    return [
        _finding(
            "transport.plaintext",
            "The application is served over plain HTTP",
            Severity.MEDIUM,
            page.url,
            "Traffic to this page is unencrypted: credentials, session cookies and "
            "page content are readable and modifiable by anyone on the path.",
            f"GET {page.url} → scheme is http.",
            "Serve the application over HTTPS only, redirect HTTP to HTTPS, and "
            "mark cookies Secure.",
        )
    ]


def check_forms(page: Page) -> list[Finding]:
    """Report credential handling problems visible in the markup."""

    findings: list[Finding] = []
    for form in page.document.forms:
        target = form.action or page.final_url
        try:
            resolved = normalize_url(target, base=page.final_url)
        except AuroraError:
            resolved = None

        if form.has_password:
            if not page.final_url.startswith("https://"):
                findings.append(
                    _finding(
                        "forms.password-over-http",
                        "A password is submitted over plain HTTP",
                        Severity.HIGH,
                        page.url,
                        "The login form posts credentials without transport "
                        "encryption, so the password is readable by anyone who can "
                        "observe the connection.",
                        f"<form action={target!r} method={form.method!r}> contains "
                        "an input of type=password and the page was served over HTTP.",
                        "Serve the login form over HTTPS and redirect HTTP requests "
                        "to it.",
                    )
                )
            if form.method == "get":
                findings.append(
                    _finding(
                        "forms.password-in-query",
                        "A password field is submitted with GET",
                        Severity.MEDIUM,
                        page.url,
                        "A GET form places the password in the URL, where it is kept "
                        "in browser history, proxy logs and Referer headers.",
                        f"<form action={target!r} method='get'> contains an input of "
                        "type=password.",
                        "Submit credentials with POST over HTTPS.",
                    )
                )
            if form.csrf_field is None:
                findings.append(
                    _finding(
                        "forms.csrf-token",
                        "A password form has no visible anti-CSRF token",
                        Severity.MEDIUM,
                        page.url,
                        "No hidden token field accompanies the credential form. If the "
                        "server does not validate an origin or token check, another "
                        "site can submit this form on a logged-in user's behalf.",
                        f"<form action={target!r} method={form.method!r}> fields: "
                        + (", ".join(field.name for field in form.fields) or "none"),
                        "Include a per-session anti-CSRF token in the form and "
                        "validate it on submit; a SameSite cookie also helps.",
                        confidence="low",
                        verification="POTENTIAL",
                    )
                )
            if "autocomplete" not in page.body.lower():
                findings.append(
                    _finding(
                        "forms.password-autocomplete",
                        "The password field allows browser autocomplete",
                        Severity.INFO,
                        page.url,
                        "Browsers store autocompleted passwords, which are then "
                        "recoverable from a shared or compromised machine.",
                        f"<form action={target!r}> password input has no "
                        "autocomplete='off' or 'current-password' hint.",
                        "Set autocomplete='current-password' on existing-password "
                        "fields and 'new-password' on registration fields.",
                        confidence="low",
                        verification="POTENTIAL",
                    )
                )

        if resolved is not None and (
            resolved.scheme,
            resolved.host,
            resolved.port,
        ) != (
            normalize_url(page.final_url).scheme,
            normalize_url(page.final_url).host,
            normalize_url(page.final_url).port,
        ):
            findings.append(
                _finding(
                    "forms.cross-origin-action",
                    "A form submits to a different origin",
                    Severity.LOW,
                    page.url,
                    "The form action points at another host. If that host is not "
                    "controlled by the same operator, submitted data leaves the "
                    "application's trust boundary.",
                    f"<form action={form.action!r}> from {page.final_url}.",
                    "Confirm the destination is intended and owned; otherwise point "
                    "the action at this origin.",
                    confidence="medium",
                    verification="POTENTIAL",
                )
            )
    return findings


# ---------------------------------------------------------------- active


def with_parameter(
    url: NormalizedURL,
    index: int,
    value: str,
    *,
    safe: str = "",
) -> NormalizedURL:
    """Return *url* with the parameter at *index* replaced by *value*.

    ``safe`` is passed to :func:`urllib.parse.urlencode`. Traversal and redirect
    payloads need literal ``/`` separators: percent-encoding them would change
    the value the server receives, and AURORA's canonicalisation refuses an
    encoded path separator on purpose.
    """

    pairs = parse_qsl(url.query, keep_blank_values=True)
    if index >= len(pairs):
        return url
    replaced = [
        (name, value if position == index else current)
        for position, (name, current) in enumerate(pairs)
    ]
    return NormalizedURL(
        scheme=url.scheme,
        host=url.host,
        port=url.port,
        path=url.path,
        query=urlencode(replaced, safe=safe),
    )


def _payload() -> str:
    return f'aurora{_MARKER}"><x{_MARKER}>'


def _payload_signature() -> str:
    return f'"><x{_MARKER}>'


async def probe_reflection(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    index: int,
    name: str,
) -> Finding | None:
    """Send a marker with quotes and tags; report unencoded reflection."""

    probe_url = with_parameter(url, index, _payload())
    response = await fetcher.fetch(probe_url.to_url())
    body = response.body.decode("latin-1", "replace")
    signature = _payload_signature()
    if signature not in body:
        return None
    snippet = _snippet(body, signature)
    return _finding(
        "xss.reflected",
        f"Parameter '{name}' is reflected without encoding",
        Severity.MEDIUM,
        probe_url.to_url(),
        "The value sent in this parameter comes back in the response with angle "
        "brackets and quotes intact. That is the precondition for reflected "
        "cross-site scripting: a crafted link can run script in the victim's "
        "session. Script execution itself was not executed or confirmed.",
        f"Response contains {signature!r} verbatim: " + snippet,
        "Encode output contextually (HTML entity encoding for HTML, JS escaping "
        "for script blocks) and validate or reject markup on input.",
        confidence="medium",
        verification="POTENTIAL",
        records=(_record("probe", response, f"{signature!r} in body: {snippet}"),),
    )


async def probe_sql_error(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    index: int,
    name: str,
    baseline_body: str,
) -> Finding | None:
    """Append a quote and look for a database error that was not there before."""

    pairs = parse_qsl(url.query, keep_blank_values=True)
    original = pairs[index][1]
    probe_url = with_parameter(url, index, original + "'")
    response = await fetcher.fetch(probe_url.to_url())
    body = response.body.decode("latin-1", "replace").lower()
    baseline = baseline_body.lower()
    for signature in _SQL_ERRORS:
        if signature in body and signature not in baseline:
            snippet = _snippet(body, signature)
            return _finding(
                "sqli.error-based",
                f"Parameter '{name}' produces a database error",
                Severity.HIGH,
                probe_url.to_url(),
                "Appending a single quote to this parameter changed the response "
                "into a database error. That indicates the value reaches a query "
                "without parameterisation, the condition behind SQL injection. The "
                "injection was not exploited further.",
                f"Response contains {signature!r}: " + snippet,
                "Use parameterised queries (prepared statements) for every value "
                "that reaches the database, and stop returning raw database errors "
                "to clients.",
                confidence="medium",
                verification="POTENTIAL",
                records=(
                    _record("probe", response, f"quote appended; body contains {signature!r}"),
                ),
            )
    return None


def _probe_url(target: NormalizedURL, path: str) -> NormalizedURL:
    return NormalizedURL(
        scheme=target.scheme, host=target.host, port=target.port, path=path
    )


async def probe_sensitive_paths(
    fetcher: HttpFetcher,
    target: NormalizedURL,
) -> tuple[list[Finding], list[str]]:
    """Fetch a fixed list of conventionally sensitive paths."""

    findings: list[Finding] = []
    errors: list[str] = []
    for path, needles, title, severity, description, remediation in SENSITIVE_PATHS:
        probe_url = _probe_url(target, path)
        try:
            response = await fetcher.fetch(probe_url.to_url())
        except AuroraError as exc:
            errors.append(f"{probe_url.to_url()}: {exc}")
            continue
        if response.status_code != 200:
            continue
        body = response.body.decode("latin-1", "replace")
        matched = next((needle for needle in needles if needle in body), None)
        if matched is None:
            continue
        findings.append(
            _finding(
                f"exposure.{re.sub(r'[^a-z0-9]+', '-', path.lower()).strip('-')}",
                title,
                severity,
                probe_url.to_url(),
                description,
                f"GET {probe_url.to_url()} → 200, body contains "
                f"{matched!r}: " + _snippet(body, matched),
                remediation,
                records=(_record("probe", response, f"body contains {matched!r}"),),
            )
        )
    return findings, errors


async def probe_robots(
    fetcher: HttpFetcher,
    target: NormalizedURL,
) -> tuple[Finding | None, list[str]]:
    """Report what robots.txt discloses (and do not crawl the entries)."""

    probe_url = _probe_url(target, "/robots.txt")
    try:
        response = await fetcher.fetch(probe_url.to_url())
    except AuroraError as exc:
        return None, [f"{probe_url.to_url()}: {exc}"]
    if response.status_code != 200:
        return None, []
    text = response.body.decode("latin-1", "replace")
    entries = [
        line.strip()
        for line in text.splitlines()
        if line.strip().lower().startswith(("disallow:", "allow:"))
    ]
    if not entries:
        return None, []
    return (
        _finding(
            "disclosure.robots",
            "robots.txt lists paths the site would rather not advertise",
            Severity.INFO,
            probe_url.to_url(),
            "robots.txt is public. Entries that point at admin panels, backups or "
            "internal tools hand an attacker a shortlist of interesting paths.",
            "Entries: " + "; ".join(entries[:10]),
            "Keep sensitive paths out of robots.txt; rely on authentication and "
            "return 404 rather than advertising them.",
        ),
        [],
    )


def parameter_kind(name: str, value: str = "") -> str:
    """Classify a parameter so only the probes that fit it are sent.

    ``redirect`` and ``path`` are claimed by name first, because a parameter
    called ``next`` or ``file`` is far more likely to be used as one than a
    parameter called ``q``. A generic parameter whose value already looks like a
    path is treated as one, since ``?template=./views/home`` names a file too.
    """

    lowered = name.strip().lower()
    if _REDIRECT_PARAMETER.search(lowered):
        return "redirect"
    if _PATH_PARAMETER.search(lowered):
        return "path"
    if value.startswith(("/", "./", "../", "~/")) or "\\" in value:
        return "path"
    if "/" in value and len(value) < 200:
        return "path"
    return "generic"


async def probe_path_traversal(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    index: int,
    name: str,
    baseline_body: str = "",
) -> Finding | None:
    """Send a traversal sequence and look for a file that should not be served.

    The payload reads ``/etc/passwd``, which exists on every POSIX host and
    contains no user data. Either the file came back or it did not; nothing is
    written and no directory is listed. A marker already present in the
    baseline response is not treated as a result.
    """

    probe_url = with_parameter(url, index, _TRAVERSAL_PAYLOAD, safe="/")
    response = await fetcher.fetch(probe_url.to_url())
    body = response.body.decode("latin-1", "replace")
    marker = next(
        (
            item
            for item in _TRAVERSAL_MARKERS
            if item in body and item not in baseline_body
        ),
        None,
    )
    if marker is None:
        return None
    snippet = _snippet(body, marker)
    return _finding(
        "lfi.path-traversal",
        f"Parameter '{name}' returns files from outside the web root",
        Severity.HIGH,
        probe_url.to_url(),
        "A traversal sequence in this parameter returned the contents of "
        "/etc/passwd. The value reaches a filesystem path without being confined "
        "to the intended directory, so any file the application can read is "
        "reachable — configuration, keys, source. Only that one well-known file "
        "was read.",
        f"Response contains {marker!r}: " + snippet,
        "Resolve the requested name against a fixed base directory, reject any "
        "value containing traversal, a separator or an absolute path, and serve "
        "files by identifier rather than by user-supplied path.",
        records=(_record("probe", response, f"{marker!r}: {snippet}"),),
    )


async def probe_open_redirect(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    index: int,
    name: str,
) -> Finding | None:
    """Point a redirect parameter at another origin and see whether it is used.

    The transport refuses to follow a redirect that leaves the authorised
    scope, so the evidence is the refusal itself: the application issued a
    ``Location`` for a host it does not own. No request reaches that host, and
    the payload uses a reserved ``.invalid`` name so it never could.
    """

    probe_url = with_parameter(url, index, _OPEN_REDIRECT_PAYLOAD, safe="/")
    try:
        await fetcher.fetch(probe_url.to_url())
    except ScopeViolation as exc:
        message = redact_text(str(exc))
        if "aurora-7f3a.invalid" not in message:
            # The refusal was about something other than the value we injected,
            # so it says nothing about this parameter.
            return None
        return _finding(
            "open-redirect.parameter",
            f"Parameter '{name}' controls a redirect to another origin",
            Severity.MEDIUM,
            probe_url.to_url(),
            "The value of this parameter was used as the target of a redirect. A "
            "link on the trusted domain therefore sends a visitor to whatever "
            "host the attacker chooses, which is used for credential phishing "
            "and to weaken OAuth redirect-URI checks. The redirect was not "
            "followed: the transport refused the out-of-scope hop, so no request "
            "reached the other host.",
            f"GET {probe_url.to_url()} → redirect to {_OPEN_REDIRECT_PAYLOAD}; "
            f"transport refused: {message}",
            "Only allow relative paths or an explicit allow-list of destinations, "
            "and never take a redirect target straight from a parameter.",
            confidence="high",
            records=(
                Evidence(
                    label="probe",
                    method="GET",
                    url=redact_url(probe_url.to_url()),
                    status_code=0,
                    content_type="",
                    bytes_received=0,
                    elapsed_seconds=0.0,
                    observed=message,
                ),
            ),
        )
    return None
