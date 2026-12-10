# AURORA

**Web Application Penetration Testing Framework** — version `0.1.0-dev`

AURORA is a modular, evidence-driven assessment framework for web applications
you own or are explicitly authorised to test. It separates *observations* from
*verified findings*, records the evidence behind every claim, and reports what
was actually executed, skipped, or not implemented.

> AURORA is under active development. Delivered so far: the Python foundation
> (workspace, configuration, platform detection, SQLite schema, redacting
> logging, CLI), the bounded network layer (scope engine, address policy,
> pinned HTTP transport with manual redirects, budgets, timeouts, cancellation),
> a scanner (`aurora scan`: discovery + checks + active validation + report),
> optional session identities from a cookie jar, an authorization differential
> across two identities, an opt-in anti-CSRF form replay, a template-arithmetic
> differential proof, and a standard-library transport used when HTTPX is
> absent. Exploit verification, an out-of-band callback listener and the native
> component are **not implemented yet**.

## Status

| Area | State |
|---|---|
| Package layout, CLI entry point, banner | IMPLEMENTED AND TESTED (Linux, and Windows CI) |
| Platform detection (Linux/Windows/macOS rules, native library names) | IMPLEMENTED AND TESTED (Linux, and Windows CI) |
| Workspace paths, `$AURORA_HOME`, `%APPDATA%` | IMPLEMENTED AND TESTED (Linux, and Windows CI) |
| Configuration model and validation | IMPLEMENTED AND TESTED |
| Logging with credential redaction | IMPLEMENTED AND TESTED |
| SQLite schema (assessments, scope, assets, observations, findings, evidence, module runs, errors) | IMPLEMENTED AND TESTED |
| Assessment repository | IMPLEMENTED AND TESTED (create/get/list/count) |
| URL normalisation and scope policy | IMPLEMENTED AND TESTED |
| Address policy (private networks opt-in, link-local always denied) | IMPLEMENTED AND TESTED |
| Pinned HTTP transport, manual redirects, Host/SNI preservation | IMPLEMENTED AND TESTED on Linux against local fixtures, and on Windows CI |
| Budgets: requests, wall clock, rate, concurrency, size, timeouts, cancellation | IMPLEMENTED AND TESTED |
| URL targets and `aurora scope check` / `aurora scope add` | IMPLEMENTED AND TESTED (Linux, and Windows CI) |
| Standard-library transport fallback (no HTTPX needed) | IMPLEMENTED AND TESTED on Linux |
| Discovery: bounded same-origin crawl, stdlib HTML parser | IMPLEMENTED AND TESTED on Linux |
| Baseline checks: headers, cookies, disclosure, forms, reflection, SQL errors, exposed paths | IMPLEMENTED AND TESTED on Linux |
| Client-side scripts: credential-shaped strings and DOM sinks in inline and same-origin script | IMPLEMENTED AND TESTED on Linux (read, never executed) |
| Report writer: Markdown and plain text | IMPLEMENTED AND TESTED on Linux |
| `aurora scan` (discovery → checks → report) | IMPLEMENTED AND TESTED (Linux, and Windows CI) |
| Session identities: a Netscape cookie jar, never a login | IMPLEMENTED AND TESTED (Linux) |
| Authorization differential: one URL asked as two identities | IMPLEMENTED AND TESTED (Linux) |
| Template arithmetic as a server-side template-injection proof | IMPLEMENTED AND TESTED (Linux) |
| Object-reference probe: the next identifier in a parameter or path (IDOR) | IMPLEMENTED AND TESTED (Linux) |
| Boolean SQL differential: a tautology next to a contradiction | IMPLEMENTED AND TESTED (Linux) |
| Form replay: submission with and without the anti-CSRF token (opt-in POST) | IMPLEMENTED AND TESTED (Linux) |
| Exploit verification, out-of-band callback listener | NOT IMPLEMENTED |
| Native C component | NOT IMPLEMENTED (Phase 5; responsibility defined in `docs/ARCHITECTURE.md`) |

The precise evidence behind this table is in
[`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

## Requirements

- Python 3.11 or newer
- Windows 10/11 x86_64, or Linux x86_64 (Ubuntu, Debian, Kali)
- No third-party package is required to run the CLI, including `scan`: HTTPX is
  used when installed and a standard-library transport takes over when it is not
- No native toolchain is required yet; CMake and a C compiler become necessary
  only for the Phase 5 native component.

## Run it without installing anything

```bash
python3 run.py init --home ./lab
python3 run.py version --home ./lab
python3 run.py scope add https://lab.test/app --home ./lab
python3 run.py scope check https://lab.test/app/admin --home ./lab
```

`run.py` in the repository root puts `src/` on the import path and runs the
CLI directly. Python 3.11+ is the only requirement: no virtual environment, no
`pip install`, and no third-party package for any command — `scan` included.
(`pytest` is needed only to run the test suite.) On Windows the interpreter is
usually named `python`, so use `python run.py version`.

The rest of this section describes installing the package, which additionally
gives you the `aurora` command.

## Quick start

```bash
python -m venv .venv
# Linux
source .venv/bin/activate
# Windows PowerShell
# .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"

aurora init
aurora version
```

`aurora init` creates a workspace (`config.json`, `aurora.db`, `reports/`) in the
platform default location:

- Linux: `$XDG_CONFIG_HOME/aurora` or `~/.config/aurora`
- Windows: `%APPDATA%\aurora`

Use `--home PATH` or the `AURORA_HOME` environment variable to isolate a
workspace, for example one per lab:

```bash
aurora init --home ./lab-workspace
aurora version --home ./lab-workspace
```

## CLI

```text
aurora                       show the banner and help
aurora init [--force]        create the workspace (config + SQLite schema)
aurora version               show build, platform, workspace and schema state
aurora scope check URL       explain whether a URL is inside the configured scope
aurora scope add URL         add a URL target (scheme, host, port, path) to the scope
aurora scan [URL]            crawl a target, run the checks, write a report
```

Global options: `--home PATH`, `--config PATH`, `--no-color`, `--ascii`,
`--log-level {DEBUG,INFO,WARNING,ERROR}`. They may appear before or after the
subcommand.

Planned commands (`discover`, `assess`, `findings`, `report`) are deliberately
**not registered** until they work: invoking one is a usage error, not a stub.

Scope lives in `config.json` and is evaluated on a normalised URL. A target is
written as the URL of the application, so you enter an address rather than a
bare host:

```bash
aurora scope add https://lab.test/app             # include this origin and /app
aurora scope add '!https://lab.test/app/logout'   # '!' prefix marks an exclusion
aurora scope add http://127.0.0.1:8080/ --allow-private
```

## Scan a target

```bash
python3 run.py scan https://lab.test/
```

With no URL argument `scan` prompts for the target. It refuses to touch anything
outside the scope in `config.json`: if the target is not covered, it says so and
offers to add the origin (and, for a local lab, to permit loopback addresses).
Then it crawls that origin, runs the passive checks, validates the findings that
can be tested with a GET request, and writes
`<home>/reports/scan-<host>-<timestamp>.md` and the same report as `.txt` — or
`.json` with `--format json`.

Sample output:

```text
scope       include http://127.0.0.1:8080/
transport   stdlib
mode        passive + active validation

pages       6
requests    39
findings    21 (high 6, medium 5, low 4, info 6)
verified    16 confirmed, 5 potential, 0 inconclusive
  HIGH     5.9  forms.password-over-http       http://127.0.0.1:8080/
  HIGH     7.5  exposure.env                   http://127.0.0.1:8080/.env
  HIGH     7.5  lfi.path-traversal             http://127.0.0.1:8080/download?file=../../etc/passwd
  HIGH     7.5  sqli.error-based               http://127.0.0.1:8080/item?id=1%27
  MEDIUM   4.3  open-redirect.parameter        http://127.0.0.1:8080/go?next=//aurora-7f3a.invalid/
  MEDIUM   6.1  xss.reflected                  http://127.0.0.1:8080/search?q=...
report      ./lab/reports/scan-127.0.0.1-20261128-104501.md
```

Options: `--report PATH` (a `.md`/`.txt`/`.json` file or a directory), `--format
{md,txt,json,both}`, `--max-pages N`, `--max-active-requests N`, `--passive-only`,
`--session PATH`, `--compare-session PATH`, `--submit-forms`,
`--max-form-submissions N`, `--allow-private`, `--yes` (add an out-of-scope
target without asking).

What the checks cover:

| Group | Checks |
|---|---|
| Transport | plaintext HTTP |
| Headers | CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, framing |
| Cookies | Secure, HttpOnly, SameSite |
| Disclosure | `Server` / `X-Powered-By` banners, sensitive HTML comments (classified by kind), directory listing, `robots.txt`, informational hosting-platform fingerprints |
| Forms | password over HTTP, password in a query string, missing anti-CSRF token, autocomplete, cross-origin action |
| Input | reflected parameter (marker with quotes and tags), database error from a single quote, path traversal for parameters named or shaped like a file path, open redirect for parameters named like a redirect target |
| Exposure | `.git/config`, `.env`, `WEB-INF/web.xml`, `server-status`, `server-info`, `phpinfo.php`, `backup.sql`, `backup.zip`, `config.php.bak`, `web.config`, `.htaccess`, `docker-compose.yml`, `Dockerfile`, `.DS_Store` |

`GET` is the default and nothing is written or extracted. Validation goes as far
as the declared requests can prove: a traversal read of `/etc/passwd`, a redirect
to another origin and a template arithmetic result are `CONFIRMED` because the
effect was reproduced, while a reflected marker and a database error stay
`POTENTIAL` because script execution and data access were not driven.

`--session PATH` scans as a session exported in Netscape `cookies.txt` format;
`--compare-session PATH` asks each collected page as that second account and
reports when a page protected from anonymous visitors is identical for both.
AURORA never logs in and never prints a cookie value. `--submit-forms` is
separate and opt-in: it replays a discovered non-password form once with its
anti-CSRF token and once without, writes a unique marker in its text fields,
and reports `forms.csrf-not-enforced` only when both submissions were accepted.
`--max-form-submissions N` caps that replay (default 5).
Every finding carries a CVSS v3.1 base vector from a rule table, and findings
that describe a host as a whole (missing headers, cookie flags, banners) are
reported once per origin, not once per page.

Equivalent URLs (`/path` and `/path/`, reordered query parameters, an implicit
default port) collapse into one finding whose evidence lists every request that
produced it, so nothing is lost by grouping. Missing headers are hardening
observations (`POTENTIAL`): the CSP finding rises above `low` only when the same
run reflects markup on that origin. HTML comments are classified as a TODO
note, a debugging note, a credential reference or a credential-shaped string —
the last is `INCONCLUSIVE`, masked in the evidence, and never treated as a live
credential. Hosting platforms recognised from their own banner (GitHub Pages,
Cloudflare, Vercel, Netlify, Fastly, CloudFront, S3, Heroku, Varnish) are
reported as an informational fingerprint, not as banner disclosure.

Scripts a page ships are read, never executed. Inline script and same-origin
`<script src>` files are scanned for credential-shaped strings — masked and
`INCONCLUSIVE`, exactly like a comment — and for sinks: an `innerHTML`
assignment, a message handler with no origin check, a runtime value assigned to
`location`, a JWT decoded in the browser, an authorization decision read from
browser storage, and a query string merged into a plain object without a
prototype guard. Each sink is `POTENTIAL`: the code that ships the flaw is in
the report, and the run did not drive a browser to reproduce it. A comment in
the script is stripped before those structural checks, so a note that says
"without origin check" cannot suppress the finding it describes.

`scope add` parses the URL once and stores the explicit rule, so the config
stays readable and diffable:

```json
{
  "scope": {
    "targets": [
      "https://lab.test/app",
      "!https://lab.test/app/logout",
      {"url": "http://127.0.0.1:8080/", "allow_private": true},
      {"scheme": "https", "host": "api.example.test", "port": 8443}
    ]
  }
}
```

All four forms are equivalent everywhere a target is accepted: a URL string
(the scheme supplies the default port when none is written), a `!`-prefixed URL
string for an exclusion, an object with `url`, or the explicit
`scheme`/`host`/`port`/`path_prefix` object. A URL target keeps the path as a
prefix, so `https://lab.test/app` covers `/app` and below but not `/other`.
Query strings and fragments are refused rather than ignored, because scope has
no query dimension.

Exclusions always win, `port: 0` means any port, `*.example.test` matches
subdomains but not the apex, and `allow_private` is required before a rule may
reach loopback/RFC1918 addresses. `aurora scope check` performs no DNS lookup
and makes no request.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | unexpected failure |
| 2 | usage error (malformed command line) |
| 3 | configuration error |
| 4 | storage/database error |
| 5 | platform error (unsupported or unusable environment) |
| 6 | network error, scope refusal, or `scope check` denial |

## Testing

```bash
python -m pytest
```

The suite covers unit behaviour, a subprocess-level CLI run under an ASCII-only
console, cross-platform layout rules, and integration tests against local HTTP
and HTTPS fixtures. Those fixtures record the peer address, `Host` header, TLS
SNI and request counts server-side, which is how the connection-boundary claims
are checked. See [`docs/NETWORK-BOUNDARY.md`](docs/NETWORK-BOUNDARY.md) and
[`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for what is **not** verified.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Network boundary experiment](docs/NETWORK-BOUNDARY.md)
- [Installation — Linux](docs/INSTALLATION-LINUX.md)
- [Installation — Windows](docs/INSTALLATION-WINDOWS.md)
- [Security policy](docs/SECURITY.md)
- [Limitations](docs/LIMITATIONS.md)

## Authorisation

AURORA performs active security testing. Use it only against systems you own or
have written permission to assess. Scope enforcement, rate limiting and
resource caps are architectural requirements of this project, not optional
features; see [`docs/SECURITY.md`](docs/SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
