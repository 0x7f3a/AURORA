"""AURORA command-line interface.

Only commands that are implemented are registered. ``version`` reports the
build, the host platform, the workspace layout and the database schema so that
support requests and reports can state what was actually running. ``init``
creates the workspace (config file, directories, SQLite schema) and is
idempotent: it never overwrites an existing configuration unless ``--force`` is
given.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path
from typing import Sequence

from aurora import BUILD, DISPLAY_VERSION, OPERATOR, PROGRAM_NAME
from aurora.cli.banner import BannerContext, render_banner
from aurora.cli.console import CliConsole
from aurora.config.loader import config_path, default_config, load_config, write_config
from aurora.errors import AuroraError, ConfigError, StorageError, UsageError
from aurora.exit_codes import ExitCode
from aurora.observability.logging import LOG_LEVELS, configure_logging
from aurora.paths import AppPaths
from aurora.platform.detect import PlatformInfo
from aurora.platform.terminal import TerminalInfo
from aurora.scope.models import ScopeRule, ScopeSettings
from aurora.assessment.models import (
    ORDERED_SEVERITIES,
    count_by_severity,
    count_by_verification,
)
from aurora.assessment.runner import ScanOptions, run_scan, with_request_count
from aurora.net.cookies import load_identity
from aurora.net.factory import create_client, transport_name
from aurora.reporting.report import ReportContext, write_reports
from aurora.scope.policy import ScopePolicy
from aurora.scope.urls import NormalizedURL, normalize_path_prefix, normalize_url
from aurora.storage.database import Database

__all__ = ["build_parser", "entrypoint", "main"]

_LOG = logging.getLogger(__name__)

_EPILOG = """\
examples:
  aurora                       show the banner and this help
  aurora init                  create the workspace in the default location
  aurora init --home ./lab     create an isolated workspace for a local lab
  aurora version               show build, platform and workspace state
  aurora scope check https://lab.test/admin
                               explain whether a URL is inside the configured scope
  aurora scope add https://lab.test/app
                               add a URL target to the configured scope
  aurora scan https://lab.test/app
                               crawl the target, validate the findings, write a report

AURORA is for systems you own or are explicitly authorised to assess.
"""


def _add_common_flags(parser: argparse.ArgumentParser, *, suppressed: bool = False) -> None:
    default = argparse.SUPPRESS if suppressed else None
    parser.add_argument(
        "--home",
        metavar="PATH",
        default=default,
        help="workspace directory (default: platform-specific; overrides AURORA_HOME)",
    )
    parser.add_argument(
        "--config",
        metavar="PATH",
        default=default,
        help="configuration file (default: <home>/config.json)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS if suppressed else False,
        help="disable coloured output",
    )
    parser.add_argument(
        "--ascii",
        action="store_true",
        default=argparse.SUPPRESS if suppressed else False,
        help="force the ASCII banner (legacy consoles)",
    )
    parser.add_argument(
        "--log-level",
        choices=LOG_LEVELS,
        default=default,
        help="stderr log level (default: WARNING)",
    )


def build_parser() -> argparse.ArgumentParser:
    """The top-level argument parser (used by tests and help rendering)."""

    return _build_parsers()[0]


def _build_parsers() -> tuple[argparse.ArgumentParser, argparse.ArgumentParser]:
    parser = argparse.ArgumentParser(
        prog="aurora",
        description=f"{PROGRAM_NAME} - web application penetration testing framework",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_common_flags(parser)

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    version_parser = subparsers.add_parser(
        "version",
        help="show build, platform and workspace state",
        description="Show build, host platform, workspace paths and database schema version.",
    )
    _add_common_flags(version_parser, suppressed=True)

    init_parser = subparsers.add_parser(
        "init",
        help="create the workspace (config and database)",
        description="Create the workspace directories, the configuration file and the SQLite schema.",
    )
    _add_common_flags(init_parser, suppressed=True)
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing configuration file with defaults",
    )

    scope_parser = subparsers.add_parser(
        "scope",
        help="inspect the configured scope without making requests",
        description=(
            "Inspect or extend the scope configured in config.json. Scope is stored "
            "as explicit scheme, host, port and path rules; 'add' parses a URL into "
            "one. Checking is evaluated on a normalised URL and makes no request."
        ),
    )
    _add_common_flags(scope_parser, suppressed=True)
    scope_actions = scope_parser.add_subparsers(dest="scope_command", metavar="<action>")

    check_parser = scope_actions.add_parser(
        "check",
        help="evaluate a URL against the configured scope",
        description=(
            "Explain whether a URL is inside the configured scope. Exits 0 when the "
            "URL is allowed and 6 when it is refused."
        ),
    )
    _add_common_flags(check_parser, suppressed=True)
    check_parser.add_argument("url", help="URL to evaluate (http or https)")

    add_parser = scope_actions.add_parser(
        "add",
        help="add a URL target to the configured scope",
        description=(
            "Add a URL target to config.json. The URL supplies the scheme, host, port "
            "and path prefix, so a target is written as the URL of the application "
            "rather than as a bare host. Prefix the URL with '!' or pass --exclude to "
            "record an exclusion instead."
        ),
    )
    _add_common_flags(add_parser, suppressed=True)
    add_parser.add_argument("url", help="target URL, e.g. https://lab.test/app")
    add_parser.add_argument(
        "--exclude",
        action="store_true",
        help="record the URL as an exclusion instead of an include",
    )
    add_parser.add_argument(
        "--allow-private",
        action="store_true",
        help="permit loopback and private addresses for this target only",
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="scan a target and write a report",
        description=(
            "Crawl the target, run the checks, validate what they find and write a "
            "report. The target must be inside the configured scope; when it is not, "
            "scan offers to add it. GET is the default: validation confirms an "
            "effect (a reflected marker, a database error, a traversal read, an "
            "off-origin redirect, template arithmetic) and never extracts data. "
            "--submit-forms is the only switch that writes state: it replays a "
            "discovered non-password form, once with its anti-CSRF token and once "
            "without, with a unique marker in its text fields."
        ),
    )
    _add_common_flags(scan_parser, suppressed=True)
    scan_parser.add_argument(
        "url",
        nargs="?",
        help="target URL (prompted for when omitted)",
    )
    scan_parser.add_argument(
        "--report",
        metavar="PATH",
        help="report file (.md/.txt) or directory (default: <home>/reports)",
    )
    scan_parser.add_argument(
        "--format",
        choices=("md", "txt", "json", "both"),
        default="both",
        help="report format: md, txt, json, or both (md+txt; default: both)",
    )
    scan_parser.add_argument(
        "--max-pages",
        type=int,
        default=20,
        metavar="N",
        help="crawl at most N pages (default: 20)",
    )
    scan_parser.add_argument(
        "--max-active-requests",
        type=int,
        default=60,
        metavar="N",
        help="cap the active probe requests (default: 60)",
    )
    scan_parser.add_argument(
        "--passive-only",
        action="store_true",
        help="skip the active validation probes",
    )
    scan_parser.add_argument(
        "--session",
        metavar="PATH",
        help=(
            "Netscape cookie jar to scan as (the file is read, never logged); "
            "AURORA does not log in"
        ),
    )
    scan_parser.add_argument(
        "--compare-session",
        metavar="PATH",
        help=(
            "second cookie jar; ask each collected page as both accounts and "
            "compare the documents"
        ),
    )
    scan_parser.add_argument(
        "--submit-forms",
        action="store_true",
        help=(
            "replay a discovered form with and without its anti-CSRF token "
            "(writes a marked value; off by default)"
        ),
    )
    scan_parser.add_argument(
        "--max-form-submissions",
        type=int,
        default=5,
        metavar="N",
        help="cap the form replay requests (default: 5)",
    )
    scan_parser.add_argument(
        "--allow-private",
        action="store_true",
        help="when adding an out-of-scope target, permit loopback/private addresses",
    )
    scan_parser.add_argument(
        "--yes",
        action="store_true",
        help="add an out-of-scope target without asking",
    )

    return parser, scope_parser


def _banner(context_platform: PlatformInfo, terminal: TerminalInfo) -> str:
    context = BannerContext(
        version=DISPLAY_VERSION,
        operator=OPERATOR,
        build=BUILD,
        platform_label=context_platform.banner_label,
    )
    return render_banner(
        context,
        width=terminal.width,
        ascii_only=not terminal.unicode_ok,
    )


def _describe_file(path: Path) -> str:
    return f"{path} ({'present' if path.exists() else 'missing'})"


def _schema_description(database_path: Path) -> str:
    if not database_path.exists():
        return "not created"
    database = Database(database_path)
    try:
        version = database.schema_version()
    except StorageError as exc:
        return f"unreadable ({exc})"
    finally:
        database.close()
    return f"v{version}" if version else "uninitialised"


def _cmd_version(args: argparse.Namespace, paths: AppPaths, console: CliConsole) -> int:
    platform_info = PlatformInfo.collect()
    configuration = config_path(paths, getattr(args, "config", None))

    try:
        native = platform_info.native_library_name
        native_text = f"{native} (not built)"
    except AuroraError:
        native = "unavailable"
        native_text = "unavailable (unsupported platform)"

    rows: list[tuple[str, str]] = [
        ("version", DISPLAY_VERSION),
        ("build", BUILD),
        ("operator", OPERATOR),
        (
            "platform",
            f"{platform_info.system} {platform_info.release} {platform_info.normalized_machine}".strip(),
        ),
        ("python", f"{platform_info.python_implementation} {platform_info.python_version}"),
        ("supported", "yes" if platform_info.is_supported else "no (Windows and Linux are supported)"),
        ("native", native_text),
        ("schema", _schema_description(paths.database)),
        ("home", str(paths.home)),
        ("config", _describe_file(configuration)),
        ("database", _describe_file(paths.database)),
    ]

    console.out(f"{PROGRAM_NAME} {DISPLAY_VERSION}")
    console.out("    " + ("-" * 53))
    for label, value in rows:
        console.out(f"{label:<12}{value}")
    return int(ExitCode.OK)


def _cmd_init(
    args: argparse.Namespace,
    paths: AppPaths,
    console: CliConsole,
    terminal: TerminalInfo,
) -> int:
    platform_info = PlatformInfo.collect()
    console.out(_banner(platform_info, terminal))
    console.out("")

    paths.ensure_layout()

    configuration = config_path(paths, getattr(args, "config", None))
    existed = configuration.exists()
    if existed and not getattr(args, "force", False):
        config_state = "kept (already exists, use --force to overwrite)"
    else:
        new_config = default_config()
        requested_level = getattr(args, "log_level", None)
        if requested_level:
            new_config = new_config.model_copy(update={"log_level": requested_level})
        write_config(new_config, configuration)
        config_state = "overwritten" if existed else "created"

    database = Database(paths.database)
    try:
        schema_version = database.initialize()
    finally:
        database.close()

    _LOG.info("workspace initialised at %s (schema v%s)", paths.home, schema_version)

    console.out("WORKSPACE")
    for label, value in (
        ("home", str(paths.home)),
        ("config", f"{configuration} ({config_state})"),
        ("database", f"{paths.database} (schema v{schema_version})"),
        ("logs", str(paths.log_file)),
        ("reports", str(paths.reports_dir)),
    ):
        console.out(f"  {label:<10}{value}")
    console.out("")
    console.out("next: aurora version")
    return int(ExitCode.OK)


def _cmd_scope_check(
    args: argparse.Namespace,
    paths: AppPaths,
    console: CliConsole,
) -> int:
    configuration = config_path(paths, getattr(args, "config", None))
    config = load_config(configuration)
    policy = ScopePolicy.from_settings(config.scope)

    url = normalize_url(args.url)
    decision = policy.evaluate(url)

    console.out(f"url         {args.url}")
    console.out(f"normalized  {url.to_url()}")
    console.out(f"decision    {'ALLOW' if decision.allowed else 'DENY'}")
    console.out(f"reason      {decision.reason}")
    if decision.allowed:
        console.out(
            "private     "
            + ("permitted for this target" if decision.allow_private else "not permitted")
        )
    console.out("note        address policy is evaluated per request, not here")
    return int(ExitCode.OK) if decision.allowed else int(ExitCode.NETWORK)


def _cmd_scope_add(
    args: argparse.Namespace,
    paths: AppPaths,
    console: CliConsole,
) -> int:
    configuration = config_path(paths, getattr(args, "config", None))
    config = load_config(configuration)

    kind = "exclude" if getattr(args, "exclude", False) else "include"
    allow_private = bool(getattr(args, "allow_private", False))
    if allow_private and kind == "exclude":
        raise ConfigError("--allow-private only applies to include targets")

    try:
        rule = ScopeRule.from_url(args.url, kind=kind, allow_private=allow_private)
    except ValueError as exc:  # includes UrlError
        raise ConfigError(f"invalid target URL: {exc}") from exc

    targets = list(config.scope.targets)
    if rule in targets:
        console.out(f"already     {rule.describe()}")
    else:
        targets.append(rule)
        write_config(
            config.model_copy(update={"scope": ScopeSettings(targets=tuple(targets))}),
            configuration,
        )
        console.out(f"added       {rule.describe()}")

    includes = sum(1 for target in targets if target.kind == "include")
    console.out(f"targets     {len(targets)} ({includes} include, {len(targets) - includes} exclude)")
    for target in targets:
        console.out(f"  {target.describe()}")
    console.out("")
    console.out(f"config      {configuration}")
    return int(ExitCode.OK)


def _interactive() -> bool:
    """Whether a human is present to answer a prompt."""

    try:
        return bool(sys.stdin.isatty())
    except (AttributeError, ValueError):  # pragma: no cover - closed stdin
        return False


def _ask(prompt: str) -> str:
    return input(prompt)


def _scan_prefix(target: NormalizedURL) -> str:
    """Path prefix to authorise for a scan target.

    A target names an application, so its directory is the unit that gets
    authorised: ``https://lab.test`` and ``https://lab.test/app`` both authorise
    ``/``, while ``https://lab.test/shop/`` authorises ``/shop/`` only.
    """

    path = target.path
    if path.endswith("/"):
        return normalize_path_prefix(path)
    parent = path.rsplit("/", 1)[0]
    return normalize_path_prefix(parent + "/" if parent else "/")


def _scan_target(args: argparse.Namespace, console: CliConsole) -> NormalizedURL:
    """Take the target from the command line, or prompt for it."""

    raw = getattr(args, "url", None)
    if not raw:
        if not _interactive():
            raise UsageError(
                "scan needs a target URL when there is no terminal to prompt on",
                hint="python3 run.py scan https://lab.test/",
            )
        console.out("")
        console.out("TARGET")
        console.out("  Only scan systems you own or are explicitly authorised to test.")
        raw = _ask("  URL (https:// is assumed when no scheme is given): ").strip()
        if not raw:
            raise UsageError("no target was entered")

    text = raw.strip()
    if "://" not in text:
        text = "https://" + text
    return normalize_url(text)


def _authorise_target(
    target: NormalizedURL,
    config,  # noqa: ANN001 - AuroraConfig, kept unannotated to avoid a cycle
    configuration: Path,
    args: argparse.Namespace,
    console: CliConsole,
    reason: str,
):
    """Ask to add an out-of-scope target, then return the reloaded config and rule."""

    prefix = _scan_prefix(target)
    if not getattr(args, "yes", False):
        if not _interactive():
            raise ConfigError(
                f"{target.to_url()} is not in scope: {reason}",
                hint=f"add it first: aurora scope add {target.to_url()}",
            )
        answer = _ask(
            f"{target.to_url()} is not in scope ({reason}). "
            f"add {target.scheme}://{target.host_header}{prefix} to scope? [y/N] "
        )
        if answer.strip().lower() not in {"y", "yes"}:
            raise ConfigError(
                "the target is not in scope",
                hint=f"add it first: aurora scope add {target.to_url()}",
            )

    allow_private = bool(getattr(args, "allow_private", False))
    if not allow_private and _interactive():
        answer = _ask("  allow loopback/private addresses for this target? [y/N] ")
        allow_private = answer.strip().lower() in {"y", "yes"}

    rule = ScopeRule(
        kind="include",
        scheme=target.scheme,
        host=target.host,
        port=target.port,
        path_prefix=prefix,
        allow_private=allow_private,
    )
    targets = tuple(config.scope.targets)
    if rule not in targets:
        write_config(
            config.model_copy(update={"scope": ScopeSettings(targets=targets + (rule,))}),
            configuration,
        )
        config = load_config(configuration)
        console.out(f"scope       added {rule.describe()}")
    return config, rule.describe()


def _report_destination(
    args: argparse.Namespace,
    paths: AppPaths,
) -> tuple[tuple[str, ...], Path, str | None]:
    """Resolve --report/--format into (formats, directory, file stem)."""

    requested_format = getattr(args, "format", "both") or "both"
    formats = ("md", "txt") if requested_format == "both" else (requested_format,)

    requested = getattr(args, "report", None)
    if not requested:
        return formats, paths.reports_dir, None

    path = Path(requested).expanduser()
    suffix = path.suffix.lower().lstrip(".")
    if suffix in {"md", "txt", "json"}:
        if requested_format != "both" and requested_format != suffix:
            raise UsageError("--format and the --report file suffix disagree")
        return (suffix,), path.parent, path.stem
    return formats, path, None


def _cmd_scan(args: argparse.Namespace, paths: AppPaths, console: CliConsole) -> int:
    configuration = config_path(paths, getattr(args, "config", None))
    config = load_config(configuration)

    max_pages = int(getattr(args, "max_pages", 20))
    max_active = int(getattr(args, "max_active_requests", 60))
    max_forms = int(getattr(args, "max_form_submissions", 5))
    if max_pages < 1:
        raise UsageError("--max-pages must be at least 1")
    if max_active < 0:
        raise UsageError("--max-active-requests must not be negative")
    if max_forms < 0:
        raise UsageError("--max-form-submissions must not be negative")

    session_path = getattr(args, "session", None)
    compare_path = getattr(args, "compare_session", None)
    if compare_path and not session_path:
        raise UsageError("--compare-session needs --session")
    identities = {}
    default_identity = None
    if session_path:
        identities["primary"] = load_identity(
            "primary", Path(session_path).expanduser()
        )
        default_identity = "primary"
    if compare_path:
        identities["compare"] = load_identity(
            "compare", Path(compare_path).expanduser()
        )

    target = _scan_target(args, console)
    policy = ScopePolicy.from_settings(config.scope)
    decision = policy.evaluate(target)
    if decision.allowed:
        rule_text = decision.rule.describe() if decision.rule is not None else "custom policy"
    else:
        config, rule_text = _authorise_target(
            target, config, configuration, args, console, decision.reason
        )
        policy = ScopePolicy.from_settings(config.scope)

    paths.ensure_layout()
    options = ScanOptions(
        max_pages=max_pages,
        max_active_requests=max_active,
        active=not bool(getattr(args, "passive_only", False)),
        compare_identity="compare" if compare_path else None,
        submit_forms=bool(getattr(args, "submit_forms", False)),
        max_form_submissions=max_forms,
    )

    console.out("")
    console.out(f"target      {target.to_url()}")
    console.out(f"scope       {rule_text}")
    console.out(f"transport   {transport_name()}")
    console.out(
        f"mode        {'passive only' if not options.active else 'passive + active validation'}"
    )
    for name in ("primary", "compare"):
        if name in identities:
            console.out(f"identity    {identities[name].describe()}")
    if options.submit_forms:
        console.out("forms       replay with and without the anti-CSRF token")
    console.out("")

    async def _run():  # noqa: ANN202 - local coroutine holding the client
        async with create_client(
            policy=policy,
            network_limits=config.network,
            run_limits=config.run,
            user_agent=config.user_agent,
            identities=identities or None,
            default_identity=default_identity,
        ) as client:
            result = await run_scan(
                client, policy, target, options=options, on_event=console.out
            )
            return with_request_count(result, client.requests_made)

    result = asyncio.run(_run())

    formats, directory, stem = _report_destination(args, paths)
    try:
        written = write_reports(
            result,
            directory,
            ReportContext(operator=config.operator),
            formats=formats,
            stem=stem,
        )
    except OSError as exc:
        raise StorageError(f"cannot write the report: {exc}") from exc

    if result.activity:
        console.out("")
        console.out("ACTIVITY")
        for item in result.activity:
            console.out(f"  {item}")

    counts = count_by_severity(result.findings)
    summary = ", ".join(
        f"{severity.value} {counts[severity]}"
        for severity in ORDERED_SEVERITIES
        if counts[severity]
    )
    console.out("")
    console.out(f"pages       {len(result.pages)}")
    console.out(f"requests    {result.requests_made}")
    console.out(
        f"findings    {len(result.findings)}" + (f" ({summary})" if summary else "")
    )
    verified = count_by_verification(result.findings)
    console.out(
        f"verified    {verified['CONFIRMED']} confirmed, "
        f"{verified['POTENTIAL']} potential, "
        f"{verified['INCONCLUSIVE']} inconclusive"
    )
    for finding in result.findings:
        console.out(
            f"  {finding.severity.value.upper():<8}{finding.cvss_score:>4.1f}  "
            f"{finding.check_id:<30} {finding.url}"
        )
    console.out("")
    for path in written:
        console.out(f"report      {path}")

    if not result.pages:
        console.err(
            "error: the target did not return a usable page; see the report's coverage section"
        )
        return int(ExitCode.NETWORK)
    return int(ExitCode.OK)


def _cmd_scope(
    args: argparse.Namespace,
    paths: AppPaths,
    console: CliConsole,
    scope_parser: argparse.ArgumentParser,
) -> int:
    action = getattr(args, "scope_command", None)
    if action == "check":
        return _cmd_scope_check(args, paths, console)
    if action == "add":
        return _cmd_scope_add(args, paths, console)
    scope_parser.print_help()
    return int(ExitCode.OK)


def _cmd_default(parser: argparse.ArgumentParser, console: CliConsole, terminal: TerminalInfo) -> int:
    console.out(_banner(PlatformInfo.collect(), terminal))
    console.out("")
    parser.print_help()
    return int(ExitCode.OK)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""

    parser, scope_parser = _build_parsers()
    args = parser.parse_args(argv)

    terminal = TerminalInfo.detect(
        ascii_only=bool(getattr(args, "ascii", False)),
        no_color=bool(getattr(args, "no_color", False)),
    )
    console = CliConsole(color=terminal.color_ok, ascii_only=not terminal.unicode_ok)

    try:
        paths = AppPaths.resolve(home_override=getattr(args, "home", None))
    except AuroraError as exc:
        console.err(f"error: {exc}")
        return int(exc.exit_code)

    try:
        configure_logging(
            level=getattr(args, "log_level", None) or "WARNING",
            log_file=paths.log_file if paths.home.exists() else None,
        )
    except (AuroraError, ValueError) as exc:
        console.err(f"warning: logging disabled: {exc}")

    try:
        if args.command == "version":
            return _cmd_version(args, paths, console)
        if args.command == "init":
            return _cmd_init(args, paths, console, terminal)
        if args.command == "scope":
            return _cmd_scope(args, paths, console, scope_parser)
        if args.command == "scan":
            return _cmd_scan(args, paths, console)
        return _cmd_default(parser, console, terminal)
    except AuroraError as exc:
        console.err(f"error: {exc}")
        return int(exc.exit_code)
    except KeyboardInterrupt:
        console.err("interrupted")
        return 130


def entrypoint() -> None:
    """Console-script entry point."""

    raise SystemExit(int(main()))


if __name__ == "__main__":  # pragma: no cover - convenience
    raise SystemExit(int(main()))
