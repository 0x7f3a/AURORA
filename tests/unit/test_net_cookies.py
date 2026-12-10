"""Identity loading: which cookies apply to which URL, and never a value quoted."""

from __future__ import annotations

import pytest

from aurora.errors import ConfigError
from aurora.net.cookies import load_identity
from aurora.scope.urls import normalize_url


def _jar(tmp_path, *lines: str):
    path = tmp_path / "cookies.txt"
    path.write_text(
        "# Netscape HTTP Cookie File\n" + "".join(f"{line}\n" for line in lines),
        encoding="utf-8",
    )
    return path


def test_a_session_cookie_is_sent_to_its_host_and_path(tmp_path):
    identity = load_identity(
        "primary",
        _jar(
            tmp_path,
            "lab.test\tFALSE\t/\tFALSE\t0\tsession\tone",
            ".lab.test\tTRUE\t/app\tFALSE\t0\tadmin\ttwo",
            "other.test\tFALSE\t/\tFALSE\t0\tother\tthree",
        ),
    )

    assert identity.header_for(normalize_url("http://lab.test/")) == "session=one"
    header = identity.header_for(normalize_url("http://lab.test/app/item"))
    assert "session=one" in header
    assert "admin=two" in header
    assert identity.header_for(normalize_url("http://other.test/")) == "other=three"
    assert identity.header_for(normalize_url("http://third.test/")) == ""


def test_a_path_cookie_stops_at_the_directory_boundary(tmp_path):
    identity = load_identity(
        "primary",
        _jar(tmp_path, "lab.test\tFALSE\t/app\tFALSE\t0\tadmin\ttwo"),
    )
    assert identity.header_for(normalize_url("http://lab.test/apple")) == ""


def test_a_secure_cookie_is_only_sent_over_https(tmp_path):
    identity = load_identity(
        "primary",
        _jar(tmp_path, "lab.test\tFALSE\t/\tTRUE\t0\tsecure\tvalue"),
    )
    assert identity.header_for(normalize_url("http://lab.test/")) == ""
    assert identity.header_for(normalize_url("https://lab.test/")) == "secure=value"


def test_describe_reports_hosts_and_never_a_value(tmp_path):
    identity = load_identity(
        "compare",
        _jar(tmp_path, "lab.test\tFALSE\t/\tFALSE\t0\tsession\tsecret-value"),
    )
    summary = identity.describe()
    assert "compare" in summary
    assert "lab.test" in summary
    assert "secret-value" not in summary


def test_a_missing_jar_is_a_configuration_error(tmp_path):
    with pytest.raises(ConfigError):
        load_identity("primary", tmp_path / "absent.txt")


def test_an_empty_jar_is_a_configuration_error(tmp_path):
    with pytest.raises(ConfigError):
        load_identity("primary", _jar(tmp_path))
