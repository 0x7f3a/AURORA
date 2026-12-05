# AURORA Limitations

This file states what has been verified, what has not, and what does not exist.
It is updated at every milestone; if a claim cannot be backed by a command that
was executed, it does not belong in the README.

Last updated: Phase 4 plus URL targets, active validation, finding quality
(deduplication, evidence-limited impact, fingerprints), client-side script
analysis and Windows CI (`0.1.0-dev`).

---

## 1. Platform verification status

| Claim | Status |
|---|---|
| Linux (Ubuntu 24.04.5 LTS, x86_64, Python 3.12.3): install, CLI, 449 tests, HTTP/HTTPS fixtures | **TESTED** |
| Windows (`windows-latest`, Python 3.11 and 3.12): install, full suite (449 tests), CLI smoke test | **TESTED in CI** (PR #8 at 437; 400 tests at PR #6, 336 at PR #3 before the validation suite existed) |
| Windows 10/11 physical desktop | **NOT EXECUTED** — CI covers `windows-latest` (Windows Server 2022); no desktop host has been used |
| Windows path logic (`%APPDATA%`, `aurora.dll`) | **TESTED** on Linux as pure logic and on `windows-latest` as real paths |
| DNS-rebinding experiment (`127.0.0.2` attacker server) | **TESTED on Linux**; the test **skips** on platforms that cannot bind a second loopback address |
| IPv6 connection behaviour | **NOT EXECUTED** (URL construction unit-tested only) |
| macOS support | **NOT SUPPORTED** |

Windows is executed by `windows.yml` on GitHub's `windows-latest` runner: both
Python versions install the package, run the full suite and run the CLI smoke
test. That is not the same as a physical Windows 10/11 desktop — console code
pages, `%APPDATA%` on a real profile and local policy are exercised only to the
extent the runner image reproduces them — so the desktop row above stays
unexecuted.

---

## 2. Implemented functionality

- Workspace resolution and creation (`AURORA_HOME`, `%APPDATA%`, XDG, `--home`).
- Configuration model with enforced bounds and atomic writes, including scope.
- Platform detection and native library naming.
- SQLite schema v1 (eight tables), pragmas, forward-only migrations.
- Assessment repository: create, get, list, count.
- Logging with UTC timestamps and credential redaction on every handler.
- CLI: `aurora`, `aurora version`, `aurora init`, `aurora scope check`, global
  flags, stable exit codes, ASCII/narrow banner degradation.
- URL normalisation and scope policy (exclusions first, wildcard subdomains,
  path-prefix boundaries, per-rule private-network permission).
- Address policy (link-local/multicast/unspecified/reserved always denied;
  loopback/RFC1918/ULA/shared only with `allow_private`; IPv4-mapped IPv6
  classified by its embedded address).
- Pinned HTTPX transport: manual redirect chains, `Host` and TLS SNI preserved,
  request/wall-clock budgets, rate limiting, concurrency limit, connect/read and
  total timeouts, streamed body cap, header cap, cancellation.
- Standard-library transport used when HTTPX is absent: same URL
  canonicalisation, scope decision, single resolution, address policy, budget,
  rate limit, body/header caps and manual redirects; one connection per hop
  with `Connection: close`, TLS SNI and certificate verification against the
  logical hostname. Tested on Linux over HTTP and TLS against the same fixtures
  as the HTTPX path.
- Discovery: bounded same-origin crawl (page cap, scope re-checked per candidate
  URL, redirects resolved by the transport) with standard-library HTML
  extraction of links, forms and comments.
- Baseline checks: missing CSP/HSTS/X-Content-Type-Options/Referrer-Policy/
  Permissions-Policy and framing, cookie Secure/HttpOnly/SameSite, banner
  disclosure, sensitive HTML comments, directory listing, plaintext HTTP,
  password forms (HTTP, GET, missing token, autocomplete, cross-origin action),
  reflected parameter, database error from a single quote, a fixed list of
  exposed paths, and `robots.txt` disclosure.
- Active validation: a marker payload per discovered parameter (unencoded
  reflection), a single quote (database error), a traversal sequence for
  parameters named or shaped like a file path (either `/etc/passwd` comes back
  or it does not) and an off-origin URL for parameters named like a redirect
  target. The path and redirect probes are chosen from the parameter's name and
  value, so the request budget is not spent on probes that cannot apply.
- Evidence and scoring: each finding carries the request metadata that produced
  it (method, URL, status, content type, size, timing), redacted with the same
  rules as the logs; CVSS v3.1 base vectors come from a rule table keyed by check
  id and are evaluated with the specification's base equations.
- Finding quality: canonical URL identities (`/path` and `/path/`, reordered
  query parameters, default ports) collapse into one finding, and the evidence
  of every occurrence is merged rather than dropped. `description` states the
  detected condition, `impact` states only what the run supports, `confidence`
  is the certainty of the observation and `verification` is how far the security
  effect was demonstrated. Missing headers are `POTENTIAL` hardening
  observations, with the CSP finding raised only when the same run demonstrates
  an injection on that origin and the framing finding raised only when the page
  carries a form a victim could be tricked into submitting. HTML comments are
  classified as TODO notes, debugging notes, credential references or
  credential-shaped strings, with the last masked and left `INCONCLUSIVE`.
  Hosting platforms recognised from their own headers (GitHub Pages,
  Cloudflare, Vercel, Netlify, Firebase, Fastly, CloudFront, S3, Heroku,
  Varnish) are an informational fingerprint, not banner disclosure.
- Client-side script analysis: inline and same-origin `<script>` files are
  scanned for credential-shaped strings (masked, `INCONCLUSIVE`) and for sinks
  (`innerHTML` assignment, a message handler without an origin check, a runtime
  value assigned to `location`, a JWT decoded in the browser, storage-based
  authorization, a query string merged without a prototype guard). Each sink is
  observed code and `POTENTIAL`; nothing is executed. Each sink is matched
  with a bounded region around it (400 characters, or the handler body for a
  message listener), and a sink that names a runtime source is reported only
  when the source is inside that region: markup built from a fixed string, a
  navigation to a fixed path and a library `x.merge(...)` call are not
  reported. A markup assignment whose value is built at runtime in a way
  this tool does not recognise (a template interpolation, a function
  argument, a call) is still reported as `content.dom-html-sink`, at
  `confidence: low` with an impact sentence that says the source was not
  established. The trade-off is deliberate: such a finding is more likely to
  be application-specific rendering code than an injection point, so it
  ranks below a sink whose runtime source is visible in the same region,
  but it is reported rather than dropped, because a blind spot is worse than
  a low-ranked review item.
- Reporting: Markdown, plain-text and JSON writers with severity, confidence,
  CVSS and verification per finding, grouped into confirmed and potential
  findings, plus coverage, errors, skipped URLs and limitations.
- CLI: `aurora`, `aurora version`, `aurora init`, `aurora scope check`,
  `aurora scope add`, `aurora scan` (prompts for a target, gates on scope,
  crawls, runs the checks, writes the report).
- 449 automated tests on Linux.

## 3. Not implemented

- **Validation beyond single requests.** Validation proves only the effect one
  GET request can reach: an unencoded reflection (still `POTENTIAL`, because no
  browser was driven), a database error, a traversal read of one well-known
  file, an off-origin redirect. No data is extracted, no exploit chain is
  completed, and no observations, findings or evidence rows are written to
  SQLite yet — the only artefact of a scan is the report file.
- **Discovery depth.** Links and iframe sources on the starting origin only, at
  the page cap; no sitemap and no directory wordlist, and `robots.txt` entries
  are reported rather than crawled. Script files are read but never executed, so
  a hash route (`#/admin`) is never requested: fragments do not reach the server.
- **Fingerprint coverage.** Only the platforms listed in
  `aurora.assessment.fingerprint` are recognised, and only from response headers;
  no meta tag, script path, cookie name or DNS record is inspected.
- **Credential validity.** A credential-shaped string is reported as
  `INCONCLUSIVE` with the value masked. AURORA does not test whether it is live,
  and reports that limit instead of implying the credential works.
- **Client-side impact.** A DOM sink, message handler, redirect assignment or
  storage-based authorization check in shipped script is `POTENTIAL`: no browser
  is driven, so DOM XSS, postMessage XSS, prototype pollution, open redirects
  and broken access control are reported as code that carries the flaw, not as
  effects this run reproduced.
- **Reporting.** Markdown, plain text and JSON; no HTML output and no report
  storage keyed to an assessment.
- **Native C component.** No `CMakeLists.txt`, no C source, no loader.
  `aurora version` correctly reports `libaurora.so (not built)`.
- **Assessment lifecycle.** No `assess` command; `scan` runs without creating an
  assessment row, so scope stays configured globally in `config.json` rather
  than persisted per assessment in `scope_targets`.
- **Request methods beyond `GET`/`HEAD`.** No bodies, forms, cookies or
  authentication flows.
- **Log rotation.** Single log file per workspace; Python's
  `RotatingFileHandler` is avoided for now because renaming an open file is
  fragile on Windows.

## 4. Protections: verified vs. unverified

| Protection | Reality |
|---|---|
| DNS pinning / rebinding | **Implemented and tested on Linux and Windows CI.** The request connects to the validated literal; server-side tests confirm peer address, `Host`, SNI and that a changed resolver answer cannot redirect the connection. See `docs/NETWORK-BOUNDARY.md`. IPv6 is not exercised over a socket. |
| Redirect scope bypass | Manual hop-by-hop processing; out-of-scope, credential-bearing and non-HTTP redirect targets are refused with no request sent (tested). |
| Response-size limit | Streamed and enforced at `max_response_bytes` (tested at 1 KiB against a 20 KB response). |
| Header-size limit | Enforced **after** HTTPX parses the header block; it bounds accepted responses, not library parser memory. |
| Rate / concurrency / budget limits | Enforced in-process (tested). Two AURORA processes pointed at the same target each get their own budget. |
| Cancellation | In-flight request is cancelled promptly (tested: < 0.4 s against a 0.8 s response). |
| Encrypted storage | **Not implemented.** The SQLite file is plaintext; workspace permissions are the only control. |
| Windows ACLs | **Not implemented.** `chmod`-style hardening is POSIX-only and skipped on Windows by design. |
| Secret redaction completeness | Pattern-based (auth headers, cookies, URL userinfo, common token query keys). A credential in an unusual field will not be caught. |
| Proxies | Not supported; `trust_env=False` means environment proxy variables are ignored rather than silently routing traffic outside the scope path. |
| HTTP/2 | Disabled. |

## 5. Testing gaps

**Which tests skipped where.** On Linux (`os.name != "nt"`, `127.0.0.2`
bindable) the suite reports `449 passed`, `0 skipped`. Exactly three tests can
skip on other platforms, for stated reasons:

| Test | Skips when | Reason |
|---|---|---|
| `tests/unit/test_paths.py::test_ensure_layout_restricts_permissions` | Windows | POSIX mode bits are not meaningful on Windows |
| `tests/unit/test_config.py::test_config_file_is_private` | Windows | Same |
| `tests/integration/test_pinning_experiment.py::test_a_rebinding_answer_cannot_redirect_the_connection` | `127.0.0.2` not bindable | The experiment needs a second loopback server on the same port |

The remaining gaps:

- No Windows execution; CI authored but never run.
- The ping/pinning rebinding test skips where `127.0.0.2` cannot be bound.
- No IPv6 socket test, no HTTP/2 test, no proxy test.
- No fuzzing. Native fuzzing is not applicable until Phase 5.
- The Rich/colour output path is not exercised in CI: `pytest` captures output,
  which is not a TTY, so only the plain writer path runs.
- Terminal detection is tested with synthetic streams; no legacy Windows console
  (code page 437/1252) was executed.
- Cross-platform tests validate the *rules*, not a second operating system.
- Only schema v1 exists, so no migration-from-older-version test is possible yet.
- Concurrent access to one workspace from two processes is not tested. SQLite
  uses a 5 s busy timeout and WAL where available.
- TLS is exercised only with a throwaway self-signed fixture CA; no public CA,
  client certificates or OCSP/CRL behaviour is covered.

## 6. Environmental restrictions in the development environment

- No CMake and no Clang were installed (`gcc 13.3.0` and `make 4.3` were
  present), so the native build system cannot be validated here.
- No GitHub credentials were available, so CI workflows were authored but never
  executed, and no push to the remote repository was performed.
- No Windows host was available.
- The `pin.test` certificate under `tests/fixtures/certs/` was generated with
  OpenSSL 3.0.13 and is valid until 2036-11-10.

## 7. Known technical debt

- `aurora version` opens the database read/write to read `PRAGMA user_version`;
  a read-only connection would be preferable.
- Log level from `config.json` is not applied automatically; only `--log-level`
  is honoured at runtime.
- Scope exists only in configuration; the `scope_targets` table is unused until
  the assessment lifecycle lands. The two representations must be reconciled
  with a migration before `assess` exists.
- Only the first authorised address is used; there is no retry against a second
  validated address, and no connection-level retry at all (`retries=0`).
- One connection per hop is a deliberate correctness trade-off; revisit only
  with measurements.
- Redirect handling does not implement method rewriting (irrelevant while only
  `GET`/`HEAD` exist) and ignores `Refresh` headers deliberately.
- An `AuroraClient` belongs to one event loop (it owns an `asyncio.Semaphore`
  and a rate-limiter lock); it is not safe to share across `asyncio.run` calls.
