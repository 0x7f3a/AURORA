"""The standard-library transport must enforce the same boundaries as HTTPX.

These run against the same recording fixture server as the HTTPX tests, so the
answers come from the server side of a real socket: which peer connected, which
``Host`` arrived, which SNI name was presented.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from aurora.config.models import NetworkLimits, RunLimits
from aurora.errors import UsageError
from aurora.net.errors import (
    AddressNotAllowed,
    BudgetExhausted,
    ResponseTooLarge,
    ScopeViolation,
    TransportError,
)
from aurora.net.stdlib_client import StdlibClient
from aurora.scope.models import ScopeRule
from aurora.scope.policy import ScopePolicy
from fixtures.resolver import ScriptedResolver, policy_for


def _run(coroutine):  # noqa: ANN001, ANN201 - tiny helper
    return asyncio.run(coroutine)


def _client(policy, *, resolver=None, network=None, run=None, verify=True):  # noqa: ANN001, ANN201
    return StdlibClient(
        policy=policy,
        network_limits=network or NetworkLimits(requests_per_second=50.0),
        run_limits=run or RunLimits(),
        user_agent="aurora-test/0.0",
        resolver=resolver,
        verify=verify,
    )


def test_http_pins_the_address_and_keeps_the_host_header(server):
    resolver = ScriptedResolver(["127.0.0.1"])
    policy = ScopePolicy(
        [ScopeRule(scheme="http", host="pin.test", port=server.port, allow_private=True)]
    )
    client = _client(policy, resolver=resolver)

    result = _run(client.fetch(f"http://pin.test:{server.port}/echo"))

    payload = json.loads(result.body)
    assert payload["host"] == f"pin.test:{server.port}"
    assert server.state.requests[0].peer[0] == "127.0.0.1"
    assert server.state.requests[0].host == f"pin.test:{server.port}"
    assert result.address == "127.0.0.1"
    assert len(resolver.calls) == 1


def test_tls_uses_the_logical_hostname_for_sni_and_verification(tls_server):
    resolver = ScriptedResolver(["127.0.0.1"])
    policy = ScopePolicy(
        [
            ScopeRule(
                scheme="https",
                host="pin.test",
                port=tls_server.port,
                allow_private=True,
            )
        ]
    )
    client = _client(policy, resolver=resolver, verify=tls_server.certificate)

    result = _run(client.fetch(f"https://pin.test:{tls_server.port}/echo"))

    payload = json.loads(result.body)
    assert payload["sni"] == "pin.test"
    assert payload["host"] == f"pin.test:{tls_server.port}"
    assert tls_server.state.sni_names == ["pin.test"]


def test_an_untrusted_certificate_fails_verification(tls_server):
    policy = ScopePolicy(
        [
            ScopeRule(
                scheme="https",
                host="pin.test",
                port=tls_server.port,
                allow_private=True,
            )
        ]
    )
    client = _client(
        policy, resolver=ScriptedResolver(["127.0.0.1"]), verify=True
    )
    with pytest.raises(TransportError):
        _run(client.fetch(f"https://pin.test:{tls_server.port}/ok"))


def test_redirects_are_followed_only_within_scope(server):
    policy = policy_for(server)
    client = _client(policy)

    followed = _run(client.fetch(server.url("/redirect?to=/ok")))
    assert followed.status_code == 200
    assert followed.redirect_chain == (server.url("/redirect?to=/ok"), server.url("/ok"))

    with pytest.raises(ScopeViolation):
        _run(client.fetch(server.url("/redirect?to=http://other.test/")))
    assert server.state.paths[-1] != "/ok"


def test_loopback_requires_allow_private(server):
    policy = policy_for(server, allow_private=False)
    client = _client(policy)

    with pytest.raises(AddressNotAllowed):
        _run(client.fetch(server.url("/ok")))
    assert server.state.requests == []


def test_the_request_budget_is_enforced(server):
    client = _client(policy_for(server), run=RunLimits(max_requests=1))

    assert _run(client.fetch(server.url("/ok"))).status_code == 200
    with pytest.raises(BudgetExhausted):
        _run(client.fetch(server.url("/ok")))
    assert client.requests_made == 1


def test_the_response_size_cap_is_enforced(server):
    network = NetworkLimits(requests_per_second=50.0, max_response_bytes=1024)
    client = _client(policy_for(server), network=network)

    with pytest.raises(ResponseTooLarge):
        _run(client.fetch(server.url("/big?size=5000")))


def test_head_is_supported_and_other_methods_are_refused(server):
    client = _client(policy_for(server))

    result = _run(client.fetch(server.url("/ok"), method="HEAD"))
    assert result.status_code == 200
    assert result.body == b""

    with pytest.raises(UsageError):
        _run(client.fetch(server.url("/ok"), method="POST"))


def test_error_statuses_are_returns_not_exceptions(server):
    client = _client(policy_for(server))
    assert _run(client.fetch(server.url("/nope"))).status_code == 404
