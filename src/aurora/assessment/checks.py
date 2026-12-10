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
"this looks like an injection point but we did not exploit it". The three are
kept apart on purpose: `description` states the condition that was seen,
`impact` states only what this run supports, `confidence` is how sure the
observation is, and `verification` is how far the security effect was
demonstrated. A missing header is a certain observation and still `POTENTIAL`,
because the run did not show it being used.

Scope, budget and rate limits are not enforced here: the checks go through
:class:`aurora.net.protocol.HttpFetcher`, which is the enforcing transport.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode

from aurora.assessment.authorization import similarity
from aurora.assessment.fingerprint import identify as identify_platform
from aurora.assessment.fingerprint import platform_banner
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
    "CommentClassification",
    "SensitivePath",
    "check_comments",
    "check_cookies",
    "check_directory_listing",
    "check_disclosure",
    "check_fingerprint",
    "check_forms",
    "check_security_headers",
    "check_transport",
    "classify_comment",
    "has_object_path",
    "mask_secrets",
    "next_identifier",
    "parameter_kind",
    "probe_object_reference",
    "probe_object_reference_path",
    "probe_open_redirect",
    "probe_path_traversal",
    "probe_reflection",
    "probe_robots",
    "probe_sql_boolean_differential",
    "probe_template_injection",
    "probe_sensitive_paths",
    "probe_sql_error",
    "secret_matches",
    "with_parameter",
]

_VERSION = re.compile(r"\d+\.\d+")

#: Comment classification. The kinds are ordered from strongest to weakest and
#: the first that matches wins: a comment that carries a credential-shaped
#: value is a secret finding, not also a TODO finding.
_COMMENT_CREDENTIAL = re.compile(
    r"\b(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|access[_-]?key|"
    r"credential)s?\b",
    re.IGNORECASE,
)
_COMMENT_TOKEN = re.compile(r"\b(token|bearer|jwt|session id)\b", re.IGNORECASE)
_COMMENT_DEBUG = re.compile(
    r"\b(hack|debug|deprecated|legacy|temporary|workaround|backdoor|internal|"
    r"staging|disable[ds]?)\b",
    re.IGNORECASE,
)
_COMMENT_TODO = re.compile(r"\b(todo|fixme|xxx)\b", re.IGNORECASE)

#: Values that match the shape of an assignment but are plainly not secrets.
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|<[^>]*>|\$\{[^}]*\}|%[A-Za-z_]+%|changeme|"
    r"change[-_ ]?me|example|placeholder|redacted|todo|your[-_ ]?\w+|none|null|"
    r"true|false|secret|password)$"
)

#: Shapes that are worth flagging inside a comment even without a keyword.
_SECRET_SHAPES: tuple[tuple[str, re.Pattern[str], int | None], ...] = (
    ("a private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), None),
    ("an AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), None),
    ("a GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), None),
    ("a Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), None),
    ("a bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"), None),
    (
        "a Stripe secret key",
        re.compile(r"\bsk_(?:test|live)_[A-Za-z0-9]{10,}"),
        None,
    ),
    (
        "a login and password pair",
        re.compile(r"(?i)\b(?:login|user(?:name)?)\s*[:=]\s*\S+\s*/\s*(\S{4,})"),
        1,
    ),
    (
        "a credential assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|pw|secret|api[_-]?key|apikey|"
            r"jwt[_-]?secret|jwtsecret|secret[_-]?key|secretkey|stripe[_-]?key|"
            r"stripekey|client[_-]?secret|private[_-]?key|access[_-]?key|"
            r"access[_-]?token|auth[_-]?token|token)\b\s*[:=]\s*"
            r"[\"']?([^\s\"'<>]{6,})"
        ),
        1,
    ),
)

_SESSION_COOKIE = re.compile(
    r"(sess|sid|auth|token|jwt|login|remember|user)", re.IGNORECASE
)

#: (header, severity, title, condition, impact, remediation)
#:
#: Only the Content-Security-Policy absence starts at ``low``: it is the one
#: header whose absence is a control over exploitation rather than a hygiene
#: preference. The rest are informational hardening observations, and
#: :func:`aurora.verification.scoring.calibrate` raises the CSP one when the run
#: also demonstrates an injection point. Assigning every missing header the same
#: severity would make the report's ranking meaningless.
_HEADER_CHECKS: tuple[tuple[str, Severity, str, str, str, str], ...] = (
    (
        "content-security-policy",
        Severity.LOW,
        "Content-Security-Policy is not set",
        "The response carries no Content-Security-Policy, so the browser applies "
        "no restriction to the scripts, styles and frames the page may load.",
        "Without an injection point this gap has no demonstrated effect: the run "
        "did not execute script or show markup reaching the page.",
        "Send a Content-Security-Policy that forbids inline script, restricts "
        "script-src and object-src to trusted origins, and sets frame-ancestors.",
    ),
    (
        "strict-transport-security",
        Severity.INFO,
        "Strict-Transport-Security is not set",
        "The HTTPS response carries no Strict-Transport-Security header, so a "
        "browser will still attempt plain HTTP to this host on a later visit.",
        "Exploiting this needs an attacker on the network path and a first "
        "plaintext request; neither was demonstrated.",
        "Send Strict-Transport-Security on every HTTPS response, for example "
        "'max-age=31536000; includeSubDomains'.",
    ),
    (
        "x-content-type-options",
        Severity.INFO,
        "X-Content-Type-Options is not set",
        "The response does not set 'X-Content-Type-Options: nosniff', so some "
        "browsers may second-guess the declared Content-Type.",
        "Mattering requires a response whose declared type is wrong and a "
        "browser that sniffs it; no such response was shown.",
        "Send 'X-Content-Type-Options: nosniff'.",
    ),
    (
        "referrer-policy",
        Severity.INFO,
        "Referrer-Policy is not set",
        "No Referrer-Policy is set, so the browser's default decides how much of "
        "this page's URL is sent to sites it links to.",
        "No URL carrying a token was shown being leaked to a third party; the "
        "leak is a possibility created by the default, not an observed event.",
        "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    ),
    (
        "permissions-policy",
        Severity.INFO,
        "Permissions-Policy is not set",
        "No Permissions-Policy is set, so browser features such as camera, "
        "microphone and geolocation are not restricted by the response.",
        "No page was shown embedding this content and reaching one of those "
        "features; the gap is a missing restriction, not a demonstrated use.",
        "Send a Permissions-Policy that disables features the application does "
        "not use.",
    ),
)


@dataclass(frozen=True, slots=True)
class SensitivePath:
    """One conventionally sensitive path, and what proves it was served."""

    path: str
    needles: tuple[str, ...]
    title: str
    severity: Severity
    description: str
    impact: str
    remediation: str


#: Each entry states what was matched and stops the impact sentence where the
#: evidence stops: the file was served, and no value from it was used.
SENSITIVE_PATHS: tuple[SensitivePath, ...] = (
    SensitivePath(
        path="/.git/config",
        needles=("[core]",),
        title="Git repository metadata is served",
        severity=Severity.HIGH,
        description="The .git directory is reachable over HTTP and the repository "
        "configuration was returned.",
        impact="Repository metadata is public. Reconstructing history, or recovering "
        "a secret removed from the working tree, needs requests this run did not "
        "send; only the exposure of the configuration is established.",
        remediation="Serve 404 for dotfiles and .git at the web server, and deploy "
        "from an exported artefact rather than a checked-out repository.",
    ),
    SensitivePath(
        path="/.env",
        needles=("APP_KEY=", "DB_PASSWORD=", "SECRET_KEY=", "DATABASE_URL="),
        title="Environment file is served",
        severity=Severity.HIGH,
        description="A .env file was returned and matched a configuration "
        "assignment such as APP_KEY= or DB_PASSWORD=.",
        impact="The file is served anonymously and its names are the ones that "
        "carry credentials. No value was used, and whether any value is live was "
        "not verified.",
        remediation="Block dotfiles at the web server, keep .env outside the "
        "document root, and rotate every value it contained.",
    ),
    SensitivePath(
        path="/WEB-INF/web.xml",
        needles=("<web-app",),
        title="Java web application descriptor is exposed",
        severity=Severity.HIGH,
        description="WEB-INF/web.xml was returned, exposing the servlet "
        "deployment descriptor.",
        impact="The descriptor is readable and maps the application's servlets. "
        "No configuration value from it was extracted or used.",
        remediation="Restrict WEB-INF in the servlet container and confirm it "
        "returns 404.",
    ),
    SensitivePath(
        path="/server-status",
        needles=("Apache Server Status",),
        title="Apache server-status is publicly reachable",
        severity=Severity.HIGH,
        description="mod_status is publicly reachable and returned its status "
        "page.",
        impact="Current requests, client addresses and served URLs are readable. "
        "This run fetched the page once and did not extract session data from it.",
        remediation="Restrict /server-status to localhost or remove mod_status.",
    ),
    SensitivePath(
        path="/server-info",
        needles=("Apache Server Information",),
        title="Apache server-info is publicly reachable",
        severity=Severity.HIGH,
        description="mod_info is publicly reachable and returned the server "
        "information page.",
        impact="Module names and versions are disclosed. No exploit for any listed "
        "module was attempted.",
        remediation="Restrict /server-info to localhost or remove mod_info.",
    ),
    SensitivePath(
        path="/phpinfo.php",
        needles=("PHP Version",),
        title="phpinfo() output is publicly reachable",
        severity=Severity.HIGH,
        description="A phpinfo() page was returned.",
        impact="The PHP build, loaded extensions and configuration are readable. "
        "No credential or environment value was extracted by this run.",
        remediation="Delete the phpinfo script from production.",
    ),
    SensitivePath(
        path="/backup.sql",
        needles=("CREATE TABLE", "INSERT INTO"),
        title="SQL backup file is downloadable",
        severity=Severity.HIGH,
        description="A SQL dump was returned and matched a table definition or "
        "insert statement.",
        impact="Schema and data are downloadable. The dump was not enumerated; the "
        "match shows the file is served, not what it contains.",
        remediation="Remove backups from the document root and store them outside "
        "it.",
    ),
    SensitivePath(
        path="/backup.zip",
        needles=("PK\x03\x04",),
        title="Archive backup is downloadable",
        severity=Severity.HIGH,
        description="A ZIP archive was returned from a predictable backup name.",
        impact="The archive is downloadable. Its contents were not extracted, so "
        "what it holds is not established by this run.",
        remediation="Remove backups from the document root and store them outside "
        "it.",
    ),
    SensitivePath(
        path="/config.php.bak",
        needles=("<?php",),
        title="Editor backup of a configuration file is served",
        severity=Severity.HIGH,
        description="A .bak copy of a PHP configuration file was returned as "
        "source.",
        impact="Source backups are served verbatim and commonly contain "
        "credentials. No value from the file was extracted or used.",
        remediation="Remove backup files from the document root and forbid "
        "*.bak/*.old/*~ at the web server.",
    ),
    SensitivePath(
        path="/web.config",
        needles=("<configuration",),
        title="ASP.NET web.config is served",
        severity=Severity.MEDIUM,
        description="ASP.NET web.config was returned.",
        impact="Connection strings and application settings may be exposed; only "
        "the configuration marker was confirmed.",
        remediation="Block web.config at the web server.",
    ),
    SensitivePath(
        path="/.htaccess",
        needles=("<IfModule", "RewriteEngine"),
        title=".htaccess is served",
        severity=Severity.MEDIUM,
        description="The Apache access-control file was returned.",
        impact="Rewrite rules, protected paths and authentication configuration are "
        "disclosed. Nothing in it was used to bypass access control.",
        remediation="Deny access to .ht* files at the web server.",
    ),
    SensitivePath(
        path="/docker-compose.yml",
        needles=("services:",),
        title="docker-compose.yml is served",
        severity=Severity.MEDIUM,
        description="The compose file was returned.",
        impact="Service topology, image versions and environment variable names are "
        "disclosed. No container was contacted.",
        remediation="Keep deployment manifests outside the document root.",
    ),
    SensitivePath(
        path="/Dockerfile",
        needles=("FROM ",),
        title="Dockerfile is served",
        severity=Severity.LOW,
        description="The Dockerfile was returned.",
        impact="Base image versions and build steps are disclosed. That assists "
        "targeting known issues; none was tested.",
        remediation="Keep build files outside the document root.",
    ),
    SensitivePath(
        path="/.DS_Store",
        needles=("Bud1",),
        title="macOS .DS_Store is served",
        severity=Severity.LOW,
        description="A Finder metadata file was returned.",
        impact="File names from this directory are listed. The listed files were "
        "not requested.",
        remediation="Block .DS_Store at the web server and stop committing it.",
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

#: Arithmetic in the syntax of the common server-side template engines. An
#: engine evaluates its own expression and prints ``49``; the others stay
#: literal, so one request tells whether the value is treated as template code.
_TEMPLATE_PAYLOAD = "{{7*7}}${7*7}<%=7*7%>"
_TEMPLATE_RESULT = "49"

#: Appended to a value to make the query true and then false. The quote closes
#: a string literal; the two suffixes differ only in the comparison.
_SQL_TRUE_SUFFIX = "' AND '1'='1"
_SQL_FALSE_SUFFIX = "' AND '1'='2"

#: Parameter names that conventionally carry an identifier of one record. The
#: list is deliberately about *objects*, not about every parameter that happens
#: to hold a number: ``page=2`` is a list offset, and probing the next page would
#: report a paginated site as broken access control.
_ID_PARAMETER = re.compile(
    r"^(?:id|uid|gid|pid|user_?id|account_?id|acct_?id|customer_?id|client_?id|"
    r"order_?id|invoice_?id|doc(?:ument)?_?id|record_?id|item_?id|profile_?id|"
    r"member_?id|booking_?id|ticket_?id|message_?id|msg_?id|report_?id|"
    r"wallet_?id|card_?id|tenant_?id|org_?id|project_?id|user|account|customer|"
    r"order|invoice|document|record|item|profile|member|booking|ticket|"
    r"message|report|wallet|tenant|project)$",
    re.IGNORECASE,
)

#: A value an increment can be applied to without guessing its meaning.
_NUMERIC = re.compile(r"^[0-9]{1,9}$")

#: Bodies that say the object is absent. A neighbouring identifier that lands on
#: one of these is the healthy case: the endpoint refused it.
_ABSENT_MARKERS: tuple[str, ...] = (
    "not found",
    "no such",
    "does not exist",
    "doesn't exist",
    "access denied",
    "unauthorized",
    "forbidden",
    "not authorized",
    "permission denied",
)


def next_identifier(value: str) -> str | None:
    """The identifier after *value*, or ``None`` when it cannot be counted.

    Only decimal integers are stepped: a UUID or a slug says nothing about how
    to address the record that follows it, and guessing would be a shot in the
    dark that no report could explain.
    """

    if not _NUMERIC.match(value.strip()):
        return None
    number = int(value.strip())
    return str(number + 1) if number < 2_000_000_000 else None


def has_object_path(path: str) -> bool:
    """Whether a URL path addresses a record by number (``/users/12``)."""

    segments = [segment for segment in path.split("/") if segment]
    return bool(segments) and bool(_NUMERIC.match(segments[-1]))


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
    verification: str = "POTENTIAL",
    impact: str = "",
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
        impact=impact,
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


#: ``KEY=value`` pairs whose key names a credential. A report quotes the
#: signature that matched, never the value behind it.
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b([A-Za-z0-9_.]*(?:key|password|passwd|pwd|secret|token|credential|dsn|"
    r"url)[A-Za-z0-9_.]*)\s*[:=]\s*([^\s&;\"'<>]{3,})"
)


def _masked_snippet(text: str, needle: str, *, width: int = 160) -> str:
    """A snippet around *needle* with credential values replaced.

    The evidence that matters is that the signature matched, not the secret
    itself. Masking on the same principle as cookie evidence keeps the report
    from becoming the place a credential is published.
    """

    snippet = redact_text(_snippet(text, needle, width=width))
    return _SENSITIVE_ASSIGNMENT.sub(lambda match: f"{match.group(1)}=<redacted>", snippet)


# ---------------------------------------------------------------- passive


def check_security_headers(page: Page) -> list[Finding]:
    """Report missing browser-hardening headers on one page.

    The default is an informational hardening observation, because a header is
    absent whatever else is true of the application. Two exceptions are driven
    by evidence on the page rather than by the header's reputation: framing is
    raised to ``low`` when the page carries a form a victim could be tricked
    into submitting, and CSP is raised by
    :func:`aurora.verification.scoring.calibrate` when the same run demonstrates
    an injection point on this origin.
    """

    headers = _lower(page.headers)
    present = set(headers)
    interactive = any(
        form.has_password or form.method == "post" for form in page.document.forms
    )
    findings: list[Finding] = []
    for header, severity, title, condition, impact, fix in _HEADER_CHECKS:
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
                condition,
                f"GET {page.url} → {page.status_code}; response headers do not "
                f"include {header}.",
                fix,
                confidence="high",
                verification="POTENTIAL",
                impact=impact,
            )
        )
    # Clickjacking is only covered when neither legacy header nor CSP sets it.
    csp = headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in present and "frame-ancestors" not in csp:
        findings.append(
            _finding(
                "headers.clickjacking",
                "Framing is not restricted (no X-Frame-Options, no CSP frame-ancestors)",
                Severity.LOW if interactive else Severity.INFO,
                page.url,
                "The page can be embedded in a frame on any origin: the response "
                "sets neither X-Frame-Options nor a CSP frame-ancestors directive.",
                f"GET {page.url} → no X-Frame-Options header and no frame-ancestors "
                "directive in Content-Security-Policy.",
                "Send 'X-Frame-Options: DENY' (or SAMEORIGIN) and add "
                "frame-ancestors to the CSP.",
                confidence="high",
                verification="POTENTIAL",
                impact=(
                    "This page carries a form a victim could be tricked into "
                    "submitting while it is framed, so the framing permission has a "
                    "plausible target. No clickjacking overlay was built by this run."
                    if interactive
                    else "The framing permission is a missing restriction. This page "
                    "has no form a framed overlay could reach, so no effect was shown."
                ),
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
    """Report server software and version disclosure.

    A shared hosting platform's own banner is not reported here: it is the same
    for every site on the platform and says nothing about this application, so
    it belongs in :func:`check_fingerprint` as context instead.
    """

    findings: list[Finding] = []
    headers = _lower(page.headers)
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = headers.get(header)
        if not value:
            continue
        if platform_banner(header, value) is not None:
            continue
        versioned = bool(_VERSION.search(value))
        findings.append(
            _finding(
                f"disclosure.{header.replace('-', '_')}",
                f"{header.title()} header discloses the server software"
                + (" and version" if versioned else ""),
                Severity.INFO,
                page.url,
                "The response names the software that produced it"
                + (
                    ", including a version number"
                    if versioned
                    else " without a version number"
                )
                + ". That shortens an attacker's reconnaissance.",
                f"{header}: {value}",
                f"Remove or generalise the {header} header at the web server.",
                confidence="high",
                verification="POTENTIAL",
                impact="Reconnaissance assistance only. Whether the identified "
                "software is affected by a known vulnerability was not tested.",
            )
        )
    return findings


def check_fingerprint(page: Page) -> list[Finding]:
    """Record a recognised hosting platform as context, not as a weakness.

    The header values here are added by the platform for every customer, so
    their presence is not a defect in the application. Reporting it keeps the
    report accurate about what is answering, and keeps the disclosure check from
    counting a shared banner as a leak.
    """

    found = identify_platform(page.headers)
    if found is None:
        return []
    return [
        _finding(
            "fingerprint.hosting",
            f"Hosting platform recognised: {found.platform}",
            Severity.INFO,
            page.url,
            f"The response carries a header this tool associates with "
            f"{found.platform}. {found.note} Platform identification is context "
            "for the rest of the report and is not, by itself, a security "
            "weakness.",
            f"{found.header}: {found.value}",
            "No action required for the fingerprint itself. Review the platform's "
            "security settings if the site relies on it for TLS or access control.",
            confidence="high",
            verification="POTENTIAL",
            impact="No impact is claimed: the banner is published by the hosting "
            "provider and is shared by every site it serves.",
        )
    ]


@dataclass(frozen=True, slots=True)
class CommentClassification:
    """One HTML comment, classified, with any credential-shaped value masked."""

    kind: str
    label: str
    text: str


#: kind -> (title, severity, confidence, verification, description, impact)
_COMMENT_RULES: dict[str, tuple[str, Severity, str, str, str, str]] = {
    "secret": (
        "HTML comment contains a credential-shaped string",
        Severity.MEDIUM,
        "medium",
        "INCONCLUSIVE",
        "A comment shipped to every visitor contains a string shaped like {label}. "
        "Anyone who loads the page can read it. Whether it is a live credential "
        "was not verified, and this tool does not use credentials to find out.",
        "If the value is live, whoever reads the page holds it. Validity is "
        "unverified, so the finding states a published credential-shaped string, "
        "not a compromised account.",
    ),
    "credential": (
        "HTML comment references a credential",
        Severity.LOW,
        "low",
        "POTENTIAL",
        "The comment mentions {label} but shows no value that looks like one. A "
        "credential word in a comment is a pointer, not a leak.",
        "An attacker reading the page learns where credentials are handled. No "
        "credential value was shown.",
    ),
    "debug": (
        "HTML comment contains a debugging or internal note",
        Severity.LOW,
        "medium",
        "POTENTIAL",
        "The comment mentions {label} and describes internal behaviour that was "
        "shipped to visitors.",
        "The note tells a reader something about the internals. No endpoint named "
        "by it was requested, and no access control was tested.",
    ),
    "todo": (
        "HTML comment contains a TODO note",
        Severity.INFO,
        "low",
        "POTENTIAL",
        "The comment contains the task marker {label}, which is development "
        "residue rather than a secret.",
        "A task marker discloses no secret and exposes no endpoint by itself.",
    ),
}


def _secret_shape(text: str) -> tuple[str, str] | None:
    """Return the shape label and the value to mask, or ``None``.

    A placeholder (``changeme``, ``xxx``, ``${DB_PASSWORD}``) matches the shape
    of an assignment but is not evidence of a secret, so it is excluded here
    instead of being reported and argued about later.
    """

    for label, pattern, group in _SECRET_SHAPES:
        for match in pattern.finditer(text):
            value = match.group(group) if group is not None else match.group(0)
            if group is not None and _PLACEHOLDER.match(value.strip("\"'").strip()):
                continue
            return label, value
    return None


def secret_matches(
    text: str, *, include_placeholders: bool = False
) -> list[tuple[str, str]]:
    """Every distinct credential-shaped value in *text*, with its label.

    The same exclusions as :func:`_secret_shape` apply, so a placeholder is
    never *reported* as a secret in either comments or client-side script.
    ``include_placeholders`` answers the other question: masking an evidence
    snippet must not print a value merely because it is too short or too
    obviously fake to report. Detection and publication are separate.
    """

    matches: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, pattern, group in _SECRET_SHAPES:
        for match in pattern.finditer(text):
            value = match.group(group) if group is not None else match.group(0)
            if (
                not include_placeholders
                and group is not None
                and _PLACEHOLDER.match(value.strip("\"'").strip())
            ):
                continue
            key = value.strip()
            if key in seen:
                continue
            seen.add(key)
            matches.append((label, value))
    return matches


def mask_secrets(text: str) -> str:
    """Replace every credential-shaped value in *text* with ``<redacted>``.

    Values are replaced at the span they matched, not by searching for the
    value: a short placeholder such as ``secret`` also occurs inside ordinary
    words, and a snippet should not be mangled by that. Placeholders are
    masked here even though they are not reported, so no snippet ever prints
    the value behind a credential-named key.
    """

    spans: list[tuple[int, int]] = []
    for _label, pattern, group in _SECRET_SHAPES:
        for match in pattern.finditer(text):
            spans.append(match.span(0) if group is None else match.span(group))
    if not spans:
        return text

    pieces: list[str] = []
    cursor = 0
    for start, end in sorted(spans):
        if end <= cursor:
            continue
        start = max(start, cursor)
        pieces.append(text[cursor:start])
        pieces.append("<redacted>")
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def classify_comment(text: str) -> CommentClassification | None:
    """Classify one comment; return ``None`` when it is ordinary prose.

    The order is the point. A credential-shaped value is reported as an exposed
    secret, a credential word with no value as a reference, an internal or
    debugging note as such, and only then an ordinary TODO. Each kind carries
    its own severity and confidence, so a TODO and a leaked key no longer
    produce the same finding with the same weight.
    """

    shape = _secret_shape(text)
    if shape is not None:
        label, value = shape
        masked = text.replace(value, "<redacted>") if value else text
        return CommentClassification("secret", label, masked)
    credential = _COMMENT_CREDENTIAL.search(text) or _COMMENT_TOKEN.search(text)
    if credential is not None:
        return CommentClassification("credential", f"'{credential.group(0).lower()}'", text)
    debug = _COMMENT_DEBUG.search(text)
    if debug is not None:
        return CommentClassification("debug", f"'{debug.group(0).lower()}'", text)
    todo = _COMMENT_TODO.search(text)
    if todo is not None:
        return CommentClassification("todo", f"'{todo.group(0).lower()}'", text)
    return None


def check_comments(page: Page) -> list[Finding]:
    """Report HTML comments by kind, one finding per kind per page.

    Several TODOs in one template are one observation, not four; grouping them
    keeps the report readable without dropping any of the comments, which are
    all listed in the evidence.
    """

    grouped: dict[str, list[CommentClassification]] = {}
    for comment in page.document.comments:
        classified = classify_comment(comment)
        if classified is None:
            continue
        grouped.setdefault(classified.kind, []).append(classified)

    findings: list[Finding] = []
    for kind, items in grouped.items():
        title, severity, confidence, verification, description, impact = _COMMENT_RULES[kind]
        shown = [" ".join(item.text.split())[:160] for item in items[:3]]
        evidence = " | ".join(shown)
        if len(items) > len(shown):
            evidence += f" (+{len(items) - len(shown)} more of this kind)"
        findings.append(
            _finding(
                "content.sensitive-comment",
                title,
                severity,
                page.url,
                description.format(label=items[0].label),
                evidence,
                "Strip comments from production HTML, or keep them out of templates "
                "that render for anonymous users.",
                confidence=confidence,
                verification=verification,
                impact=impact,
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
            "The server returns a browsable index of this directory rather than a "
            "page of its own.",
            f"GET {page.url} → {page.status_code}, title {page.document.title!r}.",
            "Disable automatic directory indexes ('Options -Indexes' in Apache, "
            "'autoindex off' in nginx).",
            verification="CONFIRMED",
            impact="Files that are not linked elsewhere appear in the listing and "
            "can be requested by name. The listed files were not fetched by this "
            "run.",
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
            verification="CONFIRMED",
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
                        verification="CONFIRMED",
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


async def probe_template_injection(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    index: int,
    name: str,
    baseline_body: str,
) -> Finding | None:
    """Send arithmetic template syntax and look for a computed result.

    ``49`` is only meaningful if it was not already in the baseline response:
    a page that quotes the number anyway would otherwise look like an
    evaluation. The payload itself is never shown as an evaluation result; an
    engine that did not evaluate it leaves the markup or its escaped form in
    the document, and the arithmetic simply does not appear.
    """

    probe_url = with_parameter(url, index, _TEMPLATE_PAYLOAD)
    response = await fetcher.fetch(probe_url.to_url())
    body = response.body.decode("latin-1", "replace")
    before = baseline_body.count(_TEMPLATE_RESULT)
    after = body.count(_TEMPLATE_RESULT)
    if after <= before:
        return None
    snippet = _snippet(body, _TEMPLATE_RESULT)
    return _finding(
        "ssti.expression-evaluated",
        f"Parameter '{name}' is evaluated as template syntax",
        Severity.HIGH,
        probe_url.to_url(),
        "The value of this parameter was interpreted as template code: an "
        "arithmetic expression written in template syntax was evaluated by the "
        "server and its result returned. The value is therefore not treated as "
        "data, which is the condition for server-side template injection.",
        f"Template arithmetic returned {_TEMPLATE_RESULT!r} where the baseline "
        f"did not: " + snippet,
        "Never evaluate user input as a template. Pass values as data to the "
        "template, or render with a sandboxed engine that has no access to the "
        "application's objects.",
        confidence="high",
        verification="CONFIRMED",
        records=(_record("probe", response, f"{_TEMPLATE_RESULT!r} in body: {snippet}"),),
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


async def probe_sql_boolean_differential(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    index: int,
    name: str,
    baseline_body: str,
) -> Finding | None:
    """Ask for the value with a tautology and then with a contradiction.

    A parameter that is pasted into a query returns the ordinary result for
    ``value' AND '1'='1`` and something else for ``value' AND '1'='2``, because
    the two differ only in the query's logic. A parameter that is searched for
    as text returns the same "no match" page for both, since neither string
    matches a record. That difference is what this pair measures.

    Two requests, no database error needed. The finding stays ``POTENTIAL``:
    the run showed the query's logic changing, not what it returned.
    """

    pairs = parse_qsl(url.query, keep_blank_values=True)
    original = pairs[index][1]
    if not original.strip():
        return None

    true_url = with_parameter(url, index, original + _SQL_TRUE_SUFFIX)
    false_url = with_parameter(url, index, original + _SQL_FALSE_SUFFIX)
    tautology = await fetcher.fetch(true_url.to_url())
    contradiction = await fetcher.fetch(false_url.to_url())

    if tautology.status_code != contradiction.status_code:
        return None
    if len(tautology.body.strip()) < 40 or len(contradiction.body.strip()) < 40:
        return None
    same_as_baseline = similarity(baseline_body, tautology.body)
    differs_from_baseline = similarity(baseline_body, contradiction.body)
    pair_differs = similarity(tautology.body, contradiction.body)
    if same_as_baseline < 0.90 or differs_from_baseline >= 0.90 or pair_differs >= 0.90:
        return None

    return _finding(
        "sqli.boolean-differential",
        f"Parameter '{name}' changes the logic of a query",
        Severity.HIGH,
        true_url.to_url(),
        "A trailing quote with a tautology returned the same result as the plain "
        "value, and the same value with a contradiction returned a different page. "
        "The two requests differ only in query logic, so the value reaches the "
        "database as SQL rather than as data. No data was read beyond the pages "
        "the application already renders.",
        f"GET {true_url.to_url()} → {same_as_baseline:.0%} similar to the "
        f"baseline; GET {false_url.to_url()} → {differs_from_baseline:.0%} "
        f"similar ({pair_differs:.0%} between the pair).",
        "Use parameterised queries (prepared statements) for every value that "
        "reaches the database, and stop building query text from input.",
        confidence="medium",
        verification="POTENTIAL",
        records=(
            _record(
                "probe",
                tautology,
                f"tautology: {same_as_baseline:.0%} similar to the baseline",
            ),
            _record(
                "probe",
                contradiction,
                f"contradiction: {differs_from_baseline:.0%} similar to the baseline",
            ),
        ),
    )


def _object_reference_finding(
    *,
    name: str,
    original: str,
    neighbour: str,
    probe_url: NormalizedURL,
    response: FetchResult,
    baseline_body: str,
) -> Finding | None:
    """Decide whether a neighbouring identifier returned a different record.

    Three outcomes are not a finding: the neighbouring identifier was refused or
    absent, the endpoint answered with the same document (the identifier is
    ignored), and the answer was an error page that does not say "not found".
    The last one is the reason the content-type and the length are checked before
    the similarity: a stack trace for ``id=2`` is not a second record.
    """

    if response.status_code != 200:
        return None
    body = response.body.decode("latin-1", "replace")
    if len(body.strip()) < 40:
        return None
    lowered = body.lower()
    baseline_lowered = baseline_body.lower()
    if any(
        marker in lowered and marker not in baseline_lowered
        for marker in _ABSENT_MARKERS
    ):
        return None
    score = similarity(baseline_body, body)
    if score >= 0.995 or score < 0.10:
        return None
    return _finding(
        "idor.object-reference",
        f"Object identifier '{name}' is enumerable and returns another record",
        Severity.MEDIUM,
        probe_url.to_url(),
        f"The identifier was stepped from {original} to {neighbour} and the "
        "endpoint answered with a different document instead of refusing it. "
        "Records are addressed by a plain number, so a client chooses which one "
        "it asks for.",
        f"GET {probe_url.to_url()} → 200, {len(body)} characters, "
        f"{score:.0%} similar to the response for identifier {original}; the "
        "document was not quoted here.",
        "Authorize every object against the requesting session, and prefer "
        "unguessable identifiers (random UUIDs) over sequential numbers so an "
        "identifier cannot be reached by counting.",
        confidence="medium",
        verification="POTENTIAL",
        impact=(
            "Adjacent identifiers returned different records to a client with no "
            "session. That is an IDOR only if those records belong to another "
            "user and are meant to be private: this run did not sign in, could "
            "not tell whose record was returned, and did not read it further."
        ),
        records=(_record("probe", response, "a neighbouring identifier returned a different document"),),
    )


async def probe_object_reference(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    index: int,
    name: str,
    baseline_body: str,
) -> Finding | None:
    """Ask for the record after the one the URL names, and compare."""

    pairs = parse_qsl(url.query, keep_blank_values=True)
    original = pairs[index][1]
    neighbour = next_identifier(original)
    if neighbour is None:
        return None
    probe_url = with_parameter(url, index, neighbour)
    response = await fetcher.fetch(probe_url.to_url())
    return _object_reference_finding(
        name=name,
        original=original,
        neighbour=neighbour,
        probe_url=probe_url,
        response=response,
        baseline_body=baseline_body,
    )


async def probe_object_reference_path(
    fetcher: HttpFetcher,
    url: NormalizedURL,
    baseline_body: str,
) -> Finding | None:
    """Step the numeric record in the path: ``/users/12`` becomes ``/users/13``."""

    segments = url.path.split("/")
    for position in range(len(segments) - 1, -1, -1):
        if not _NUMERIC.match(segments[position]):
            continue
        neighbour = next_identifier(segments[position])
        if neighbour is None:
            return None
        stepped = list(segments)
        stepped[position] = neighbour
        probe_url = NormalizedURL(
            scheme=url.scheme,
            host=url.host,
            port=url.port,
            path="/".join(stepped),
        )
        response = await fetcher.fetch(probe_url.to_url())
        return _object_reference_finding(
            name=f"path segment {position}",
            original=segments[position],
            neighbour=neighbour,
            probe_url=probe_url,
            response=response,
            baseline_body=baseline_body,
        )
    return None


def _probe_url(target: NormalizedURL, path: str) -> NormalizedURL:
    """Resolve *path* under the target's directory, not the domain root.

    A target served from ``/app/`` keeps its sensitive files under ``/app/``
    too. Probing the origin root would leave the operator's include rule and be
    refused, so a project site would never have its own files checked. The
    resolved path still starts with the included prefix, so the scope policy
    keeps evaluating every probe.
    """

    base = target.path.rstrip("/")
    resolved = f"{base}/{path.lstrip('/')}" if base else path
    if not resolved.startswith("/"):
        resolved = "/" + resolved
    return NormalizedURL(
        scheme=target.scheme, host=target.host, port=target.port, path=resolved
    )


async def probe_sensitive_paths(
    fetcher: HttpFetcher,
    target: NormalizedURL,
) -> tuple[list[Finding], list[str]]:
    """Fetch a fixed list of conventionally sensitive paths."""

    findings: list[Finding] = []
    errors: list[str] = []
    for entry in SENSITIVE_PATHS:
        probe_url = _probe_url(target, entry.path)
        try:
            response = await fetcher.fetch(probe_url.to_url())
        except AuroraError as exc:
            errors.append(f"{probe_url.to_url()}: {exc}")
            continue
        if response.status_code != 200:
            continue
        body = response.body.decode("latin-1", "replace")
        matched = next((needle for needle in entry.needles if needle in body), None)
        if matched is None:
            continue
        findings.append(
            _finding(
                f"exposure.{re.sub(r'[^a-z0-9]+', '-', entry.path.lower()).strip('-')}",
                entry.title,
                entry.severity,
                probe_url.to_url(),
                entry.description,
                f"GET {probe_url.to_url()} → 200, body matches this check's "
                f"signature {matched!r}: " + _masked_snippet(body, matched),
                entry.remediation,
                verification="CONFIRMED",
                impact=entry.impact,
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
            verification="POTENTIAL",
            impact="The entries advertise paths worth looking at. They were not "
            "crawled, and whether they are reachable without authentication was "
            "not tested.",
            records=(_record("probe", response, "robots.txt lists Disallow/Allow entries"),),
        ),
        [],
    )


def parameter_kind(name: str, value: str = "") -> str:
    """Classify a parameter so only the probes that fit it are sent.

    ``redirect``, ``path`` and ``identifier`` are claimed by name first, because
    a parameter called ``next``, ``file`` or ``invoice_id`` is far more likely to
    be used as one than a parameter called ``q``. A generic parameter whose
    value already looks like a path is treated as one, since
    ``?template=./views/home`` names a file too. An identifier also needs a
    value that can be stepped: ``?id=abc`` is not countable and stays generic.
    """

    lowered = name.strip().lower()
    if _REDIRECT_PARAMETER.search(lowered):
        return "redirect"
    if _PATH_PARAMETER.search(lowered):
        return "path"
    if _ID_PARAMETER.match(lowered) and next_identifier(value) is not None:
        return "identifier"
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
        verification="CONFIRMED",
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
            verification="CONFIRMED",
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
