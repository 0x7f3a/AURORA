"""The differential, the template probe and the form replay, without sockets."""

from __future__ import annotations

import asyncio

from aurora.assessment.authorization import compare_identities, similarity
from aurora.assessment.checks import (
    parameter_kind,
    probe_object_reference,
    probe_object_reference_path,
    probe_sql_boolean_differential,
    probe_template_injection,
)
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


class Bodies:
    """Answers by URL, so a probe can be checked request by request."""

    def __init__(self, answers: dict[str, tuple[int, bytes]]) -> None:
        self.answers = answers
        self.requested: list[str] = []

    async def fetch(self, url, *, method="GET", body=None, content_type=""):  # noqa: ANN001, ANN201
        self.requested.append(url)
        status, payload = self.answers[url]
        return result(url, status, payload)


_INVOICE_ONE = b"<html><body><h1>Invoice 1</h1><p>owner: alice</p></body></html>"
_INVOICE_TWO = b"<html><body><h1>Invoice 2</h1><p>owner: bob</p></body></html>"


def test_stepping_an_object_identifier_reports_the_neighbour():
    fetcher = Bodies(
        {
            "https://lab.test/invoice?id=2": (200, _INVOICE_TWO),
        }
    )
    finding = run(
        probe_object_reference(
            fetcher,
            normalize_url("https://lab.test/invoice?id=1"),
            0,
            "id",
            _INVOICE_ONE.decode(),
        )
    )

    assert finding is not None
    assert finding.check_id == "idor.object-reference"
    assert finding.verification == "POTENTIAL"
    assert finding.severity.value == "medium"
    # The record itself is never quoted in the report.
    assert "bob" not in finding.evidence
    assert "alice" not in finding.evidence
    assert finding.records


def test_a_neighbour_that_is_refused_is_not_a_finding():
    fetcher = Bodies({"https://lab.test/invoice?id=2": (404, b"invoice not found")})
    assert (
        run(
            probe_object_reference(
                fetcher,
                normalize_url("https://lab.test/invoice?id=1"),
                0,
                "id",
                _INVOICE_ONE.decode(),
            )
        )
        is None
    )


def test_an_identifier_the_page_ignores_is_not_a_finding():
    fetcher = Bodies({"https://lab.test/invoice?id=2": (200, _INVOICE_ONE)})
    assert (
        run(
            probe_object_reference(
                fetcher,
                normalize_url("https://lab.test/invoice?id=1"),
                0,
                "id",
                _INVOICE_ONE.decode(),
            )
        )
        is None
    )


def test_the_record_after_the_one_in_the_path_is_stepped():
    fetcher = Bodies({"https://lab.test/basket/2": (200, _INVOICE_TWO)})
    finding = run(
        probe_object_reference_path(
            fetcher, normalize_url("https://lab.test/basket/1"), _INVOICE_ONE.decode()
        )
    )
    assert finding is not None
    assert fetcher.requested == ["https://lab.test/basket/2"]


def test_a_path_without_a_number_is_not_stepped():
    fetcher = Bodies({})
    assert (
        run(probe_object_reference_path(fetcher, normalize_url("https://lab.test/basket"), ""))
        is None
    )
    assert fetcher.requested == []


def test_a_tautology_that_matches_the_baseline_is_a_sql_finding():
    baseline = (
        "<html><body><h1>Search</h1><p>Results for apple: 3 items found.</p>"
        "<p>Apple Juice, Banana Juice, Carrot Juice</p></body></html>"
    )
    no_results = (
        "<html><body><h1>Search</h1><p>No results.</p>"
        "<p>Check the term and try again.</p></body></html>"
    )
    fetcher = Bodies(
        {
            "https://lab.test/search?q=apple%27+AND+%271%27%3D%271": (200, baseline.encode()),
            "https://lab.test/search?q=apple%27+AND+%271%27%3D%272": (200, no_results.encode()),
        }
    )
    finding = run(
        probe_sql_boolean_differential(
            fetcher, normalize_url("https://lab.test/search?q=apple"), 0, "q", baseline
        )
    )

    assert finding is not None
    assert finding.check_id == "sqli.boolean-differential"
    assert finding.verification == "POTENTIAL"
    assert len(finding.records) == 2


def test_two_identical_answers_are_not_a_sql_finding():
    baseline = (
        "<html><body><h1>Search</h1><p>Results for apple: 3 items found.</p>"
        "<p>Apple Juice, Banana Juice, Carrot Juice</p></body></html>"
    )
    no_results = (
        "<html><body><h1>Search</h1><p>No results.</p>"
        "<p>Check the term and try again.</p></body></html>"
    )
    fetcher = Bodies(
        {
            "https://lab.test/search?q=apple%27+AND+%271%27%3D%271": (200, no_results.encode()),
            "https://lab.test/search?q=apple%27+AND+%271%27%3D%272": (200, no_results.encode()),
        }
    )
    assert (
        run(
            probe_sql_boolean_differential(
                fetcher, normalize_url("https://lab.test/search?q=apple"), 0, "q", baseline
            )
        )
        is None
    )


def test_an_object_parameter_is_classified_as_an_identifier():
    assert parameter_kind("id", "1") == "identifier"
    assert parameter_kind("invoice_id", "42") == "identifier"
    # A list offset is not a record reference.
    assert parameter_kind("offset", "2") == "generic"
    # An identifier that cannot be counted is probed as an ordinary parameter.
    assert parameter_kind("id", "abc") == "generic"
