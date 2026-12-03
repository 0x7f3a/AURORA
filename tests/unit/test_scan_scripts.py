"""Client-side script analysis: secrets and sinks, without executing anything."""

from __future__ import annotations

from aurora.assessment.clientside import analyze_script
from aurora.assessment.models import Evidence
from aurora.discovery.html import parse_html


def _record(url: str = "https://lab.test/app.js") -> Evidence:
    return Evidence(
        label="script",
        method="GET",
        url=url,
        status_code=200,
        content_type="application/javascript",
        bytes_received=10,
        elapsed_seconds=0.01,
    )


def ids(text: str) -> set[str]:
    return {
        finding.check_id
        for finding in analyze_script(text, "https://lab.test/app.js", _record())
    }


def test_inline_and_external_scripts_are_extracted():
    document = parse_html(
        '<script src="/app.js"></script>'
        '<script src="https://cdn.test/lib.js"></script>'
        "<script>const a = 1;</script>"
        "<script>const b = 2;</script>"
    )
    assert document.scripts == ("/app.js", "https://cdn.test/lib.js")
    assert document.inline_scripts == ("const a = 1;", "const b = 2;")


def test_credential_shaped_string_is_masked_and_inconclusive():
    findings = analyze_script(
        'const CONFIG={apiKey:"FAKE-API-KEY-1234567890"};',
        "https://lab.test/app.js",
        _record(),
    )
    secret = next(f for f in findings if f.check_id == "content.hardcoded-secret")
    assert secret.verification == "INCONCLUSIVE"
    assert secret.severity.value == "medium"
    assert "FAKE-API-KEY-1234567890" not in secret.evidence
    assert "<redacted>" in secret.evidence
    assert secret.records
    assert secret.impact


def test_placeholder_values_are_not_reported_as_secrets():
    assert ids('const jwtSecret="secret"; const password="changeme";') == set()


def test_postmessage_handler_writing_markup_is_reported():
    text = (
        "addEventListener('message',e=>{if(e.data.banner)"
        "{document.body.innerHTML=e.data.banner}});"
    )
    findings = analyze_script(text, "https://lab.test/", _record("https://lab.test/"))
    found = {f.check_id for f in findings}
    assert "content.postmessage-sink" in found
    assert "content.dom-html-sink" in found
    assert all(f.verification == "POTENTIAL" for f in findings)


def test_postmessage_handler_that_checks_the_origin_is_not_reported():
    text = (
        "addEventListener('message',e=>{if(e.origin!=='https://app.test')return;"
        "document.body.innerHTML=e.data});"
    )
    assert "content.postmessage-sink" not in ids(text)


def test_open_redirect_sink_is_observed_but_not_confirmed():
    text = (
        "const next = new URLSearchParams(location.search).get('next');"
        "if (next) { location.href = next; }"
    )
    findings = analyze_script(text, "https://lab.test/app.js", _record())
    redirect = next(f for f in findings if f.check_id == "content.open-redirect-sink")
    assert redirect.verification == "POTENTIAL"
    assert redirect.severity.value == "low"
    assert "runtime source" in redirect.evidence


def test_storage_based_authorization_is_reported():
    text = "const role = localStorage.getItem('role'); if (role === 'admin') { show(); }"
    assert "content.client-authorization" in ids(text)


def test_merge_of_query_parameters_without_a_prototype_guard_is_reported():
    assert "content.prototype-merge" in ids("merge({theme:'x'}, qsToObj(qs))")
    assert "content.prototype-merge" not in ids(
        "merge(Object.create(null), qsToObj(qs))"
    )


def test_client_side_jwt_decoding_is_reported():
    text = "const claims = JSON.parse(atob(token.split('.')[1]));"
    assert "content.jwt-client-side" in ids(text)


def test_ordinary_script_produces_no_findings():
    assert ids("const x = 1; console.log(x);") == set()


def test_comment_mentioning_origin_does_not_suppress_the_message_sink():
    text = (
        "// VULN: postMessage without origin check\n"
        "addEventListener('message',e=>{document.body.innerHTML=e.data.banner});"
    )
    assert "content.postmessage-sink" in ids(text)


def test_every_secret_in_the_snippet_is_masked():
    findings = analyze_script(
        'const c={apiKey:"FAKE-API-KEY-1234567890",'
        'stripeKey:"sk_test_FAKE0000000000000000"};',
        "https://lab.test/app.js",
        _record(),
    )
    secret = next(f for f in findings if f.check_id == "content.hardcoded-secret")
    assert "FAKE-API-KEY-1234567890" not in secret.evidence
    assert "sk_test_FAKE0000000000000000" not in secret.evidence
    assert "Stripe secret key" in secret.description
