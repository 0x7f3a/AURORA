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


def test_a_short_placeholder_value_is_still_masked_in_the_snippet():
    findings = analyze_script(
        'const c={jwtSecret:"secret", apiKey:"FAKE-API-KEY-1234567890"};',
        "https://lab.test/app.js",
        _record(),
    )
    secret = next(f for f in findings if f.check_id == "content.hardcoded-secret")
    assert '"secret"' not in secret.evidence
    assert '<redacted>' in secret.evidence


def test_markup_assigned_from_a_fixed_value_is_not_reported():
    assert "content.dom-html-sink" not in ids(
        "document.body.innerHTML = '<b>ready</b>';"
    )


def test_markup_from_a_template_interpolation_is_reported_as_weak():
    findings = analyze_script(
        "function show(name){ panel.innerHTML = `<b>${name}</b>`; }",
        "https://lab.test/app.js",
        _record(),
    )
    dom = next(f for f in findings if f.check_id == "content.dom-html-sink")
    assert dom.verification == "POTENTIAL"
    assert dom.confidence == "low"
    assert "not established" in dom.impact


def test_markup_from_a_function_argument_is_reported_as_weak():
    findings = analyze_script(
        "function show(node, html){ node.innerHTML = html; }",
        "https://lab.test/app.js",
        _record(),
    )
    dom = next(f for f in findings if f.check_id == "content.dom-html-sink")
    assert dom.confidence == "low"
    assert "No recognised runtime source" in dom.description


def test_a_recognised_source_keeps_the_stronger_confidence():
    findings = analyze_script(
        "document.body.innerHTML = decodeURIComponent(location.hash);",
        "https://lab.test/app.js",
        _record(),
    )
    dom = next(f for f in findings if f.check_id == "content.dom-html-sink")
    assert dom.confidence == "medium"


def test_navigation_to_a_fixed_path_is_not_reported():
    assert "content.open-redirect-sink" not in ids("location.href = '/home';")


def test_a_runtime_source_far_from_the_sink_does_not_complete_the_flow():
    filler = "const padding = 1;\n" * 40
    assert "content.open-redirect-sink" not in ids(
        "location.href = '/home';\n" + filler + "const q = location.search;\n"
    )


def test_origin_check_outside_the_handler_does_not_suppress_the_message_sink():
    text = (
        "const origin = 'https://app.test';\n"
        "addEventListener('message', e => { document.body.innerHTML = e.data; });"
    )
    assert "content.postmessage-sink" in ids(text)


def test_a_library_merge_call_is_not_reported():
    assert "content.prototype-merge" not in ids("utils.merge(state, qsToObj(qs));")


def test_the_merge_call_beside_query_parsing_is_the_one_quoted():
    text = (
        "function merge(t,s){for(const k in s){t[k]=t[k]}return t}\n"
        + "const padding = 1;\n" * 10
        + "const s = merge({theme:'light'}, qsToObj(location.hash));\n"
    )
    finding = next(
        f
        for f in analyze_script(text, "https://lab.test/app.js", _record())
        if f.check_id == "content.prototype-merge"
    )
    assert "theme:'light'" in finding.evidence


def test_evidence_starts_and_ends_on_token_edges():
    text = (
        "const routes = {home: () => '<h1>home</h1>'};\n"
        + "const padding = 1;\n" * 40
        + "document.body.innerHTML = decodeURIComponent(location.hash);\n"
    )
    findings = analyze_script(text, "https://lab.test/app.js", _record())
    dom = next(f for f in findings if f.check_id == "content.dom-html-sink")
    assert dom.evidence.startswith("…")
    assert "innerHTML" in dom.evidence
    assert "decodeURIComponent" in dom.evidence


def test_jwt_finding_does_not_claim_the_server_side_was_checked():
    finding = next(
        f
        for f in analyze_script(
            "const claims = JSON.parse(atob(token.split('.')[1]));",
            "https://lab.test/app.js",
            _record(),
        )
        if f.check_id == "content.jwt-client-side"
    )
    assert "verifies the signature" not in finding.description
    assert "was not tested" in finding.description
