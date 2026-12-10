# AURORA Security Policy

## 1. Authorisation is a prerequisite

AURORA is an active testing tool. Using it against a system without written
permission is unlawful in most jurisdictions and is not a supported use.

Before a run, the operator must be able to state:

- who authorised the assessment,
- which hosts, ports and paths are in scope,
- the testing window,
- which classes of testing are permitted (safe checks, supplied-session
  analysis, the identity differential, an opt-in form replay, at this stage).

Scope configuration and target allowlists are enforced by the tool (Phase 4);
they do not replace the operator's own authorisation.

## 2. What AURORA will not do

By design and by policy, AURORA 0.1 does not implement:

- denial-of-service or load testing,
- deletion or bulk state corruption (a form replay is opt-in, writes one
  marked value, and is listed in the report's Activity section),
- persistence or installed implants,
- credential theft, password spraying or brute force,
- evasion, obfuscation or stealth,
- automated exploitation or destructive payload execution,
- logging in, or submitting a username or password (a session is supplied as
  a cookie jar),
- an out-of-band callback listener, so SSRF, blind XXE and blind injection
  are not tested,
- unbounded crawling or unbounded request generation.

Requests are rate-limited, size-capped, time-bounded, and cancellable by
default. Budgets are enforced before a connection is opened and count every
redirect hop. A check that cannot run inside those limits is skipped and
reported as skipped, not run unbounded.

## 3. Scope model

Private and loopback addresses are **not** blocked unconditionally: an
authorised local lab is a legitimate target. Instead the policy distinguishes:

- explicitly allowed hosts, ports and path prefixes (the scope),
- explicitly excluded entries, which always win,
- loopback/RFC1918/ULA/shared addresses, reachable only when the matching rule
  sets `allow_private`,
- link-local (including cloud metadata), multicast, unspecified and reserved
  addresses, which are **never** contacted,
- everything else — not authorised, therefore not contacted.

URLs are canonicalised before any decision: credentials, backslashes, control
characters, ambiguous percent-encoding and non-canonical numeric hosts are
refused rather than interpreted, and percent-escapes for unreserved characters
are decoded (RFC 3986 §6.2.2.2) so `/%61dmin` cannot slip past an `/admin`
exclusion. Every redirect hop is validated independently
against the same policy, so a server cannot redirect the assessment out of
scope, to a credential-bearing URL, or to another scheme.

DNS-rebinding protection is **implemented and measured on Linux**: one lookup,
address validation, then connection to the validated literal with the original
hostname preserved for `Host` and TLS SNI. The evidence and its remaining gaps
(Windows, IPv6, HTTP/2) are recorded in `NETWORK-BOUNDARY.md`.

## 4. Data handling

| Item | Current behaviour |
|---|---|
| Credentials in logs | Redacted by a logging filter on every handler (`Authorization`, cookies, URL userinfo, common token query keys) |
| Credentials in reports | Finding evidence quotes URLs and statuses, never headers or cookie values; the report is rendered from redacted records |
| Session cookie jars | Read from the operator's path at start-up; never copied into the workspace, logged or reported |
| Form replay values | One unique `aurora-<timestamp>-N` marker per text field; hidden fields keep the page's own value; never a password |
| Workspace permissions | POSIX directories `0700`, config `0600`; Windows ACLs are **not** managed by AURORA |
| Database encryption | None. The SQLite file is plaintext at rest |
| Secrets in the database | None are stored deliberately; the schema has no credential column |
| Evidence storage | Not implemented yet; evidence hashing (`sha256`) is part of the schema |

Redaction is pattern-based and therefore incomplete. Do not paste live
credentials into a workspace you intend to share.

## 5. Threat model (current scope)

Untrusted inputs AURORA must handle safely as it grows:

1. **Target responses** — malformed headers, huge bodies, endless streams,
   redirect loops, invalid TLS. Treated as hostile bytes: bodies are streamed
   with a hard cap, headers are capped, redirect chains are bounded and
   re-authorised per hop, and nothing is `eval`'d or deserialised into objects.
2. **Target HTML** — parsed for links and text only. No script execution, no
   automatic rendering.
3. **Local files** — configuration is validated by schema; JSON parsing is
   bounded by the file being local and operator-controlled.
4. **Terminal output** — server-controlled strings are printed as data, never
   interpreted as terminal escape sequences. (Control-character filtering is
   planned with the reporting layer; it is not implemented yet, so do not pipe
   untrusted output into a terminal you cannot reset.)

## 6. Reporting a vulnerability in AURORA

Please report security issues privately through a GitHub security advisory on
the project repository rather than a public issue. Include the version
(`aurora version`), platform, configuration (with credentials removed) and a
minimal reproduction. Do not include live target data from an assessment you are
not authorised to share.

## 7. Dependency policy

Dependencies are pinned by range in `pyproject.toml` and installed from the
lockfile state documented in the installation guides. HTTP transport and TLS are
delegated to HTTPX rather than reimplemented. A dependency that cannot be
installed in an environment is reported as a limitation; it is never replaced by
an improvised local implementation.
