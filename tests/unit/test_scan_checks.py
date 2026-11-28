"""Passive and active checks, without sockets."""

from __future__ import annotations

import asyncio

from aurora.assessment import checks
from aurora.discovery.crawler import Page
from aurora.discovery.html import parse_html
from aurora.net.client import FetchResult
from aurora.net.errors import ScopeViolation
from aurora.scope.urls import normalize_url


def make_page(
    url: str = "https://lab.test/",
    *,
    body: str = "",
    headers: dict[str, str] | None = None,
    set_cookies: tuple[str, ...] = (),
    status: int = 200,
) -> Page:
    header_map = dict(headers or {})
    raw = tuple(header_map.items()) + tuple(("Set-Cookie", value) for value in set_cookies)
    return Page(
        url=url,
        final_url=url,
        status_code=status,
        headers=header_map,
        raw_headers=raw,
        body=body,
        document=parse_html(body),
        elapsed_seconds=0.0,
    )


class FakeFetcher:
    """Records requests and answers from a URL → (status, body) map."""

    def __init__(self, responses: dict[str, tuple[int, bytes]] | None = None, *, default=None):
        self.responses = responses or {}
        self.default = default or (404, b"not found")
        self.requested: list[str] = []

    async def fetch(self, url: str, *, method: str = "GET") -> FetchResult:
        self.requested.append(url)
        status, body = self.responses.get(url, self.default)
        return FetchResult(
            requested_url=url,
            final_url=url,
            status_code=status,
            headers={"Content-Type": "text/html"},
            raw_headers=(("Content-Type", "text/html"),),
            body=body,
            redirect_chain=(url,),
            address="127.0.0.1",
            elapsed_seconds=0.0,
        )


def run(coroutine):  # noqa: ANN001, ANN201 - tiny helper
    return asyncio.run(coroutine)


def ids(findings) -> set[str]:  # noqa: ANN001, ANN201
    return {finding.check_id for finding in findings}


def test_missing_hardening_headers_are_reported_with_mixed_case_present_values():
    page = make_page(
        headers={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=31536000",
        }
    )
    findings = checks.check_security_headers(page)
    found = ids(findings)
    assert "headers.content-security-policy" not in found
    assert "headers.x-content-type-options" not in found
    assert "headers.strict-transport-security" not in found
    assert "headers.referrer-policy" in found
    assert "headers.clickjacking" not in found
    assert all(f.severity.value in {"low", "info"} for f in findings)


def test_hsts_is_not_expected_over_plain_http():
    page = make_page("http://lab.test/")
    assert "headers.strict-transport-security" not in ids(checks.check_security_headers(page))


def test_clickjacking_is_reported_when_neither_header_nor_directive_exists():
    page = make_page(headers={"Content-Security-Policy": "default-src 'self'"})
    assert "headers.clickjacking" in ids(checks.check_security_headers(page))


def test_cookie_flags_are_reported_without_leaking_the_value():
    page = make_page(set_cookies=("sessionid=s3cr3t-value; Path=/",))
    findings = checks.check_cookies(page)
    assert ids(findings) == {"cookies.secure", "cookies.httponly", "cookies.samesite"}
    assert all("s3cr3t-value" not in finding.evidence for finding in findings)
    by_id = {finding.check_id: finding.severity.value for finding in findings}
    assert by_id == {
        "cookies.secure": "medium",
        "cookies.httponly": "medium",
        "cookies.samesite": "low",
    }


def test_flags_present_are_not_reported():
    page = make_page(set_cookies=("sessionid=x; Secure; HttpOnly; SameSite=Lax",))
    assert checks.check_cookies(page) == []


def test_secure_flag_is_not_required_on_plain_http():
    page = make_page("http://lab.test/", set_cookies=("sessionid=x; HttpOnly; SameSite=Lax",))
    assert checks.check_cookies(page) == []


def test_server_banner_with_a_version_is_disclosed():
    page = make_page(headers={"Server": "ScanLab/1.2"})
    findings = checks.check_disclosure(page)
    assert [finding.check_id for finding in findings] == ["disclosure.server"]
    assert "and version" in findings[0].title


def test_sensitive_comments_are_reported_with_some_confidence_only():
    page = make_page(body="<!-- TODO: remove debug endpoint -->")
    findings = checks.check_comments(page)
    assert [finding.check_id for finding in findings] == ["content.sensitive-comment"]
    assert findings[0].verification == "POTENTIAL"


def test_directory_listing_and_plain_http():
    listing = make_page(body="<title>Index of /backup</title>")
    assert "content.directory-listing" in ids(checks.check_directory_listing(listing))
    assert "transport.plaintext" in ids(checks.check_transport(make_page("http://lab.test/")))
    assert checks.check_transport(make_page()) == []


def test_password_form_over_http_reports_transport_and_csrf_gaps():
    body = (
        '<form action="/login" method="post">'
        '<input type="password" name="password"></form>'
    )
    page = make_page("http://lab.test/", body=body)
    found = ids(checks.check_forms(page))
    assert "forms.password-over-http" in found
    assert "forms.csrf-token" in found
    assert "forms.password-in-query" not in found


def test_password_form_with_csrf_token_over_https_is_clean():
    body = (
        '<form action="/login" method="post">'
        '<input type="password" name="password" autocomplete="current-password">'
        '<input type="hidden" name="csrf_token" value="abc"></form>'
    )
    assert checks.check_forms(make_page(body=body)) == []


def test_cross_origin_form_action_is_reported():
    body = '<form action="https://other.test/collect" method="post">'
    body += '<input type="text" name="a"></form>'
    findings = checks.check_forms(make_page(body=body))
    assert "forms.cross-origin-action" in ids(findings)


def test_with_parameter_replaces_only_the_named_position():
    url = normalize_url("https://lab.test/s?q=1&page=2")
    assert checks.with_parameter(url, 1, "9").to_url() == "https://lab.test/s?q=1&page=9"
    assert checks.with_parameter(url, 0, "a b").to_url() == "https://lab.test/s?q=a+b&page=2"


def test_reflection_of_unencoded_markup_is_reported():
    url = normalize_url("https://lab.test/search?q=hello")
    payload = f'aurora{checks._MARKER}"><x{checks._MARKER}>'
    probe_url = checks.with_parameter(url, 0, payload).to_url()
    fetcher = FakeFetcher({probe_url: (200, b"<p>" + payload.encode() + b"</p>")})

    finding = run(checks.probe_reflection(fetcher, url, 0, "q"))
    assert finding is not None
    assert finding.check_id == "xss.reflected"
    assert finding.verification == "POTENTIAL"
    assert found_signature(finding.evidence, checks._MARKER)


def found_signature(evidence: str, marker: str) -> bool:
    return f'"><x{marker}>' in evidence


def test_encoded_reflection_is_not_reported():
    url = normalize_url("https://lab.test/search?q=hello")
    payload = f'aurora{checks._MARKER}"><x{checks._MARKER}>'
    probe_url = checks.with_parameter(url, 0, payload).to_url()
    fetcher = FakeFetcher({probe_url: (200, b"<p>aurora7f3a&quot;&gt;&lt;x7f3a&gt;</p>")})

    assert run(checks.probe_reflection(fetcher, url, 0, "q")) is None


def test_database_error_on_a_quote_is_reported_as_potential():
    url = normalize_url("https://lab.test/item?id=1")
    probe_url = checks.with_parameter(url, 0, "1'").to_url()
    fetcher = FakeFetcher(
        {probe_url: (500, b"You have an error in your SQL syntax near ''")}
    )

    finding = run(checks.probe_sql_error(fetcher, url, 0, "id", "<html>item</html>"))
    assert finding is not None
    assert finding.check_id == "sqli.error-based"
    assert finding.severity.value == "high"
    assert finding.verification == "POTENTIAL"


def test_database_error_present_in_the_baseline_is_not_reported():
    url = normalize_url("https://lab.test/item?id=1")
    probe_url = checks.with_parameter(url, 0, "1'").to_url()
    body = b"You have an error in your SQL syntax near ''"
    fetcher = FakeFetcher({probe_url: (500, body)})

    assert run(checks.probe_sql_error(fetcher, url, 0, "id", body.decode())) is None


def test_sensitive_paths_require_a_needle_not_just_a_200():
    target = normalize_url("https://lab.test/")
    fetcher = FakeFetcher(
        {
            "https://lab.test/.git/config": (200, b"[core]\n"),
            "https://lab.test/.env": (200, b"APP_KEY=x\n"),
        }
    )
    findings, errors = run(checks.probe_sensitive_paths(fetcher, target))
    assert ids(findings) == {"exposure.git-config", "exposure.env"}
    assert errors == []


def test_a_catch_all_200_page_does_not_produce_exposure_findings():
    target = normalize_url("https://lab.test/")
    fetcher = FakeFetcher(default=(200, b"<html>single page app</html>"))
    findings, _errors = run(checks.probe_sensitive_paths(fetcher, target))
    assert findings == []


def test_robots_disclosure_lists_the_entries():
    target = normalize_url("https://lab.test/")
    fetcher = FakeFetcher(
        {"https://lab.test/robots.txt": (200, b"User-agent: *\nDisallow: /admin\n")}
    )
    finding, errors = run(checks.probe_robots(fetcher, target))
    assert finding is not None
    assert finding.check_id == "disclosure.robots"
    assert "/admin" in finding.evidence
    assert errors == []


class RefusingFetcher(FakeFetcher):
    """Answers any request by refusing an out-of-scope redirect hop."""

    def __init__(self, message: str):
        super().__init__()
        self.message = message

    async def fetch(self, url: str, *, method: str = "GET") -> FetchResult:
        self.requested.append(url)
        raise ScopeViolation(self.message)


def test_parameter_kind_selects_the_probe_that_fits_the_name():
    assert checks.parameter_kind("file", "readme.txt") == "path"
    assert checks.parameter_kind("next", "/home") == "redirect"
    assert checks.parameter_kind("redirect_uri", "") == "redirect"
    assert checks.parameter_kind("q", "hello") == "generic"
    assert checks.parameter_kind("template", "./views/home") == "path"


def test_path_traversal_reports_a_known_file_as_confirmed():
    url = normalize_url("https://lab.test/download?file=readme.txt")
    payload = "../../../../../../etc/passwd"
    probe_url = checks.with_parameter(url, 0, payload, safe="/").to_url()
    fetcher = FakeFetcher({probe_url: (200, b"root:x:0:0:root:/root:/bin/bash\n")})

    finding = run(checks.probe_path_traversal(fetcher, url, 0, "file", "readme"))
    assert finding is not None
    assert finding.check_id == "lfi.path-traversal"
    assert finding.severity.value == "high"
    assert finding.verification == "CONFIRMED"
    assert finding.records[0].status_code == 200
    assert "root:x:0:0:" in finding.evidence


def test_traversal_marker_already_in_the_baseline_is_not_a_finding():
    url = normalize_url("https://lab.test/download?file=readme.txt")
    payload = "../../../../../../etc/passwd"
    probe_url = checks.with_parameter(url, 0, payload, safe="/").to_url()
    fetcher = FakeFetcher({probe_url: (200, b"root:x:0:0:root:/root:/bin/bash\n")})

    assert run(
        checks.probe_path_traversal(fetcher, url, 0, "file", "root:x:0:0:")
    ) is None


def test_open_redirect_is_confirmed_when_the_transport_refuses_the_hop():
    url = normalize_url("https://lab.test/go?next=/home")
    payload = "//aurora-7f3a.invalid/"
    probe_url = checks.with_parameter(url, 0, payload, safe="/").to_url()
    fetcher = RefusingFetcher("http://aurora-7f3a.invalid/ is out of scope: host not allowed")

    finding = run(checks.probe_open_redirect(fetcher, url, 0, "next"))
    assert finding is not None
    assert finding.check_id == "open-redirect.parameter"
    assert finding.verification == "CONFIRMED"
    assert "aurora-7f3a.invalid" in finding.evidence


def test_a_refusal_about_another_host_is_not_an_open_redirect():
    url = normalize_url("https://lab.test/go?next=/home")
    fetcher = RefusingFetcher("http://other.test/ is out of scope: host not allowed")

    assert run(checks.probe_open_redirect(fetcher, url, 0, "next")) is None


def test_an_in_scope_redirect_is_not_a_finding():
    url = normalize_url("https://lab.test/go?next=/home")
    payload = "//aurora-7f3a.invalid/"
    probe_url = checks.with_parameter(url, 0, payload, safe="/").to_url()
    fetcher = FakeFetcher({probe_url: (200, b"<html>home</html>")})

    assert run(checks.probe_open_redirect(fetcher, url, 0, "next")) is None
