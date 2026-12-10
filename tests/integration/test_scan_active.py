"""End-to-end: identity comparison, template arithmetic and form replay.

The assertions are about what the report says after real requests were sent to
a real local server, not about mocked return values.
"""

from __future__ import annotations

from aurora.cli.main import main
from aurora.config.loader import load_config, write_config
from fixtures.active_app import ActiveApp


def _workspace(tmp_path):
    workspace = tmp_path / "ws"
    assert main(["init", "--home", str(workspace)]) == 0
    config_file = workspace / "config.json"
    config = load_config(config_file)
    write_config(
        config.model_copy(
            update={
                "network": config.network.model_copy(
                    update={"requests_per_second": 100.0}
                )
            }
        ),
        config_file,
    )
    return workspace


def _jar(tmp_path, name: str, value: str):
    path = tmp_path / f"{name}.txt"
    path.write_text(
        "# Netscape HTTP Cookie File\n"
        f"127.0.0.1\tFALSE\t/\tFALSE\t0\tsessionid\t{value}\n",
        encoding="utf-8",
    )
    return path


def _report(workspace):
    reports = sorted((workspace / "reports").glob("scan-*.md"))
    assert reports, "no report was written"
    return reports[-1].read_text(encoding="utf-8")


def test_scan_compares_two_identities_and_replays_the_token_form(tmp_path, capsys):
    with ActiveApp() as app:
        workspace = _workspace(tmp_path)
        alice = _jar(tmp_path, "alice", "alice")
        bob = _jar(tmp_path, "bob", "bob")

        capsys.readouterr()
        exit_code = main(
            [
                "scan",
                app.url("/"),
                "--home",
                str(workspace),
                "--yes",
                "--allow-private",
                "--session",
                str(alice),
                "--compare-session",
                str(bob),
                "--submit-forms",
            ]
        )
        output = capsys.readouterr().out
        markdown = _report(workspace)

        assert exit_code == 0
        assert "identity    primary" in output
        assert "identity    compare" in output
        assert "access-control.differential" in markdown
        assert "forms.csrf-not-enforced" in markdown
        assert "ssti.expression-evaluated" in markdown
        # A counter in a query parameter and one in the path are both stepped.
        assert "idor.object-reference" in markdown
        # A tautology returns the baseline result, a contradiction does not.
        assert "sqli.boolean-differential" in markdown
        # The record contents are summarised, never quoted.
        assert "owner: bob" not in markdown
        # The form whose server validates the token is the healthy case and is
        # recorded as activity, not as a finding.
        assert "the token is validated" in markdown

        # A session value must never reach the console or the report.
        assert "alice" not in markdown
        assert "bob" not in markdown


def test_submissions_are_opt_in(tmp_path, capsys):
    with ActiveApp() as app:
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
            ]
        ) == 0
        markdown = _report(workspace)

        # Without --submit-forms, no form is submitted and no session is used.
        assert "forms.csrf-not-enforced" not in markdown
        assert "access-control.differential" not in markdown
        assert "feedback saved" not in markdown


def test_compare_session_without_a_primary_session_is_a_usage_error(tmp_path, capsys):
    workspace = _workspace(tmp_path)
    bob = _jar(tmp_path, "bob", "bob")
    capsys.readouterr()
    assert main(
        [
            "scan",
            "http://127.0.0.1:9/",
            "--home",
            str(workspace),
            "--yes",
            "--allow-private",
            "--compare-session",
            str(bob),
        ]
    ) == 2
