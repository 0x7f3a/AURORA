"""End-to-end: ``aurora scan`` against a deliberately weak local application.

These tests exercise the whole path — scope gate, crawler, checks, report
writer — over a real socket, so the assertions are about what the report says
after real requests were sent, not about mocked return values.
"""

from __future__ import annotations

import json

import aurora.cli.main as cli_main
from aurora.cli.main import main
from aurora.config.loader import load_config, write_config
from fixtures.scan_app import ScanApp


def _workspace(tmp_path):
    workspace = tmp_path / "ws"
    assert main(["init", "--home", str(workspace)]) == 0
    # The default 4 requests/second would make the suite crawl; pacing is not
    # what these tests are about.
    config_file = workspace / "config.json"
    config = load_config(config_file)
    write_config(
        config.model_copy(
            update={
                "network": config.network.model_copy(update={"requests_per_second": 100.0})
            }
        ),
        config_file,
    )
    return workspace


def _reports(workspace):
    return {
        path.suffix: path
        for path in sorted((workspace / "reports").glob("scan-*"))
    }


def test_scan_reports_the_flaws_it_found_and_writes_both_formats(tmp_path, capsys):
    with ScanApp() as app:
        workspace = _workspace(tmp_path)
        capsys.readouterr()

        exit_code = main(
            [
                "scan",
                app.url("/"),
                "--home",
                str(workspace),
                "--yes",
                "--allow-private",
            ]
        )
        output = capsys.readouterr().out

        assert exit_code == 0
        assert app.base_url in output

        reports = _reports(workspace)
        assert set(reports) == {".md", ".txt"}
        markdown = reports[".md"].read_text(encoding="utf-8")
        text = reports[".txt"].read_text(encoding="utf-8")

        for check_id in (
            "transport.plaintext",
            "headers.content-security-policy",
            # Secure is only expected over HTTPS; this lab app runs on plain HTTP.
            "cookies.httponly",
            "disclosure.server",
            "content.sensitive-comment",
            "forms.password-over-http",
            "forms.csrf-token",
            "content.hardcoded-secret",
            "content.dom-html-sink",
            "content.postmessage-sink",
            "content.client-authorization",
            "content.open-redirect-sink",
            "xss.reflected",
            "sqli.error-based",
            "exposure.git-config",
            "exposure.env",
            "disclosure.robots",
            "lfi.path-traversal",
            "open-redirect.parameter",
        ):
            assert check_id in markdown, check_id

        assert "AURORA assessment report" in markdown
        assert "**CVSS:**" in markdown
        assert "**Observed**" in markdown
        assert "Confirmed findings" in markdown
        assert "INCONCLUSIVE" in markdown
        assert "FINDINGS" in text
        assert str(reports[".md"]) in output

        # A report must never carry a live session value or a published secret.
        assert "s3cr3t-value" not in markdown
        assert "s3cr3t-value" not in text
        assert "FAKE-API-KEY-1234567890" not in markdown
        assert "FAKE-API-KEY-1234567890" not in text


def test_scan_adds_the_target_to_scope_and_remembers_it(tmp_path, capsys):
    with ScanApp() as app:
        workspace = _workspace(tmp_path)
        capsys.readouterr()

        assert main(
            ["scan", app.url("/"), "--home", str(workspace), "--yes", "--allow-private"]
        ) == 0
        assert "added" in capsys.readouterr().out

        targets = load_config(workspace / "config.json").scope.targets
        assert len(targets) == 1
        assert targets[0].host == "127.0.0.1"
        assert targets[0].port == app.port
        assert targets[0].allow_private is True


def test_passive_only_scan_sends_no_probe_requests(tmp_path, capsys):
    with ScanApp() as app:
        workspace = _workspace(tmp_path)
        capsys.readouterr()

        assert main(
            [
                "scan",
                app.url("/"),
                "--home",
                str(workspace),
                "--yes",
                "--allow-private",
                "--passive-only",
                "--format",
                "md",
            ]
        ) == 0
        capsys.readouterr()

        reports = _reports(workspace)
        assert set(reports) == {".md"}
        markdown = reports[".md"].read_text(encoding="utf-8")
        assert "Mode:** passive only" in markdown
        assert "xss.reflected" not in markdown
        assert "exposure.git-config" not in markdown


def test_report_flag_writes_exactly_the_named_file(tmp_path, capsys):
    with ScanApp() as app:
        workspace = _workspace(tmp_path)
        capsys.readouterr()
        destination = tmp_path / "out" / "lab-report.txt"

        assert main(
            [
                "scan",
                app.url("/"),
                "--home",
                str(workspace),
                "--yes",
                "--allow-private",
                "--report",
                str(destination),
            ]
        ) == 0
        assert destination.is_file()
        assert destination.read_text(encoding="utf-8").startswith("AURORA ASSESSMENT REPORT")
        assert not (tmp_path / "out" / "lab-report.md").exists()


def test_out_of_scope_target_is_refused_without_a_prompt(tmp_path, capsys):
    workspace = _workspace(tmp_path)
    capsys.readouterr()

    exit_code = main(
        ["scan", "https://lab.test/", "--home", str(workspace), "--passive-only"]
    )
    captured = capsys.readouterr()
    assert exit_code == 3
    assert "not in scope" in captured.err
    assert "aurora scope add" in captured.err
    assert load_config(workspace / "config.json").scope.targets == ()


def test_scan_prompts_for_a_missing_target_and_adds_it(tmp_path, capsys, monkeypatch):
    with ScanApp() as app:
        workspace = _workspace(tmp_path)
        capsys.readouterr()

        monkeypatch.setattr(cli_main, "_interactive", lambda: True)
        answers = iter([app.url("/"), "y", "y"])
        monkeypatch.setattr(cli_main, "_ask", lambda _prompt: next(answers))

        assert main(["scan", "--home", str(workspace), "--passive-only"]) == 0
        output = capsys.readouterr().out
        assert app.base_url in output
        assert "REPORT" not in output
        assert _reports(workspace)


def test_scan_without_a_target_and_without_a_terminal_is_a_usage_error(tmp_path, capsys):
    workspace = _workspace(tmp_path)
    capsys.readouterr()
    assert main(["scan", "--home", str(workspace)]) == 2
    assert "target URL" in capsys.readouterr().err


def test_json_report_is_machine_readable_and_carries_scores(tmp_path, capsys):
    with ScanApp() as app:
        workspace = _workspace(tmp_path)
        capsys.readouterr()
        destination = tmp_path / "out" / "lab.json"

        assert main(
            [
                "scan",
                app.url("/"),
                "--home",
                str(workspace),
                "--yes",
                "--allow-private",
                "--report",
                str(destination),
            ]
        ) == 0
        capsys.readouterr()

        payload = json.loads(destination.read_text(encoding="utf-8"))
        assert payload["schema"] == "aurora.report/1"
        assert payload["target"].startswith("http://")
        assert payload["summary"]["total"] == len(payload["findings"])

        ids = {finding["check_id"] for finding in payload["findings"]}
        assert {"lfi.path-traversal", "open-redirect.parameter"} <= ids
        assert all(finding["cvss"]["vector"] for finding in payload["findings"])

        traversal = next(
            finding
            for finding in payload["findings"]
            if finding["check_id"] == "lfi.path-traversal"
        )
        assert traversal["verification"] == "CONFIRMED"
        assert traversal["cvss"]["score"] == 7.5
        assert traversal["evidence"]["requests"][0]["status_code"] == 200

        # Every finding must be replayable: an observation without the request
        # that produced it is an unsupported claim.
        assert all(finding["evidence"]["requests"] for finding in payload["findings"])

        # A missing header is a certain observation whose impact was not shown.
        headers = [
            finding
            for finding in payload["findings"]
            if finding["check_id"].startswith("headers.")
        ]
        assert headers
        assert all(finding["verification"] == "POTENTIAL" for finding in headers)
        csp = next(
            finding
            for finding in headers
            if finding["check_id"] == "headers.content-security-policy"
        )
        # The lab reflects markup on the same origin, so the CSP finding rises
        # from the hardening default to low/medium with the evidence.
        assert csp["severity"] in {"low", "medium"}
        assert csp["impact"]

        # Equivalent URLs must not appear twice: the crawl fetched the same
        # pages only once, and host-wide findings are one per origin.
        keys = [
            (finding["check_id"], finding["title"], finding["url"])
            for finding in payload["findings"]
        ]
        assert len(keys) == len(set(keys))
