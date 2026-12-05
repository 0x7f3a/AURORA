"""The differential, the template probe and the form replay, without sockets."""

from __future__ import annotations

import asyncio

from aurora.assessment.authorization import compare_identities, similarity
from aurora.assessment.checks import probe_template_injection
from aurora.assessment.forms import replay
from aurora.discovery.crawler import Page
from aurora.discovery.html import parse_html
from aurora.net.client import FetchResult
from aurora.scope.urls import normalize_url


def make_page(
    url: str = "https://lab.test/account",
    *,
    body: str = "<html><body>private</body></html>",
    status: int = 200,
) -> Page:
    return Page(
        url=url,
        final_url=url,
        status_code=status,
        headers={"Content-Type": "text/html"},
        raw_headers=(("Content-Type", "text/html"),),
        body=body,
        document=parse_html(body),
        elapsed_seconds=0.0,
        body_bytes=len(body.encode()),
    )


def result(url: str, status: int, body: bytes) -> FetchResult:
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


class IdentityFetcher:
    def __init__(self, answers):  # noqa: ANN001, ANN201
        self.answers = answers
        self.requested: list[tuple[str | None, str]] = []

    async def fetch_as(self, identity, url, *, method="GET", body=None, content_type=""):  # noqa: ANN001, ANN201
        self.requested.append((identity, url))
        return result(url, *self.answers(identity, url))


class FormFetcher:
    def __init__(self, answers):  # noqa: ANN001, ANN201
        self.answers = answers
        self.requests: list[tuple[str, str, bytes | None]] = []

    async def fetch(self, url, *, method="GET", body=None, content_type=""):  # noqa: ANN001, ANN201
        self.requests.append((method, url, body))
        return result(url, *self.answers(method, body))


def test_similarity_sees_through_whitespace():
    assert similarity("<p>same</p>", "  <p>same</p> ") == 1.0
    assert similarity("<p>a</p>", "<p>b</p>") < 0.90


class Probe:
    def __init__(self, answer: bytes) -> None:
        self.answer = answer

    async def fetch(self, url, *, method="GET", body=None, content_type=""):  # noqa: ANN001, ANN201
        return result(url, 200, self.answer)


def test_template_arithmetic_is_a_finding_only_when_the_result_is_new():
    probe = Probe(b"<html><body><p>Hello 49</p></body></html>")
    finding = run(
        probe_template_injection(
            probe, normalize_url("https://lab.test/greet?name=hi"), 0, "name", "Hello hi"
        )
    )
    assert finding is not None
    assert finding.check_id == "ssti.expression-evaluated"
    assert finding.verification == "CONFIRMED"

    already = run(
        probe_template_injection(
            Probe(b"<html><body><p>49 49</p></body></html>"),
            normalize_url("https://lab.test/greet?name=hi"),
            0,
            "name",
            "49 49",
        )
    )
    assert already is None


def test_a_second_identity_reading_the_same_page_is_reported():
    page = make_page()
    private = page.body.encode()
    fetcher = IdentityFetcher(
        lambda identity, url: (401, b"sign in") if identity is None else (200, private)
    )
    findings, errors = run(
        compare_identities(fetcher, (page,), identity="compare", limit=4)
    )

    assert errors == []
    assert [finding.check_id for finding in findings] == [
        "access-control.differential"
    ]
    assert findings[0].verification == "CONFIRMED"


def test_a_public_page_is_not_an_authorization_finding():
    page = make_page()
    fetcher = IdentityFetcher(lambda identity, url: (200, page.body.encode()))
    findings, errors = run(
        compare_identities(fetcher, (page,), identity="compare", limit=4)
    )
    assert findings == []
    assert errors == []


def test_the_form_replay_removes_the_token_and_reports_acceptance():
    page = make_page(
        "https://lab.test/",
        body=(
            "<html><body><form action='/feedback' method='post'>"
            "<input type='hidden' name='csrf_token' value='t'>"
            "<input type='text' name='message'>"
            "</form></body></html>"
        ),
    )
    fetcher = FormFetcher(lambda method, body: (200, b"saved"))
    findings, errors, activity = run(
        replay(
            fetcher,
            (page,),
            limit=4,
            marker_prefix="aurora-marker",
        )
    )

    assert errors == []
    assert activity == ()
    assert [finding.check_id for finding in findings] == [
        "forms.csrf-not-enforced"
    ]
    # Two submissions: one with the token, one without.
    assert len(fetcher.requests) == 2
    assert b"csrf_token=t" in (fetcher.requests[0][2] or b"")
    assert b"csrf_token" not in (fetcher.requests[1][2] or b"")
    assert b"aurora-marker" in (fetcher.requests[1][2] or b"")
