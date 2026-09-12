"""
OPA evaluation + policy-lifecycle tests (issue #15 + fail-closed critical fix).

The critical-fix regression suite: the OLD code queried /v1/data/policyiq and
treated an empty {} body as "nothing to deny" => ALLOW (fail-open). These tests
assert the OPPOSITE convention:

  - a body with no usable literal-boolean `result` — including a completely
    empty {} — must NEVER allow; it raises OpaMisconfiguredError / maps to an
    explicit DENY,
  - only a literal bool result {"result": true|false} is a valid decision,
  - push_policy() / sync_rules() use the right HTTP method, URL, and payload.

async code is driven with asyncio.run (no pytest-asyncio in this repo).
"""

import asyncio
import os
import sys
from uuid import uuid4

import httpx
import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from gateway import opa, opa_client

BASE_OPA = opa_client.get_opa_url()
BASE_OPA_QUERY = BASE_OPA + opa_client.AUTHORIZE_PATH
POLICYIQ_TARGET = "http://policyiq:8000"


def run(coro):
    return asyncio.run(coro)


class StubResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"OPA returned HTTP {self.status_code}", request=None, response=self
            )

    def json(self):
        return self._payload


@pytest.fixture
def opa_post(monkeypatch):
    """Patches httpx.AsyncClient.post (the evaluate() REST call)."""
    stub = {"payload": {}, "status": 200, "raise": None, "calls": []}

    async def fake_post(self, url, *args, **kwargs):
        stub["calls"].append({"url": url, "json": kwargs.get("json")})
        if stub["raise"] is not None:
            raise stub["raise"]
        return StubResponse(stub["payload"], stub["status"])

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    return stub


def _input(agent_id, context=None):
    return {
        "input": {
            "applicable_action": "write",
            "resource": "secrets/hsm",
            "context": context if context is not None else {},
            "subject": {"agent_id": str(agent_id), "role": "researcher"},
        }
    }


def test_build_input_context_is_always_present():
    """The payload must carry "context" ({} default) — never omit the key."""
    built = opa.build_input(agent_id=uuid4(), role="researcher", action="write", resource="x")
    assert "context" in built
    assert built["context"] == {}


def test_build_input_context_passed_verbatim():
    built = opa.build_input(
        agent_id=uuid4(),
        role="researcher",
        action="write",
        resource="x",
        context={"approval_granted": True, "extra": 1},
    )
    assert built["context"] == {"approval_granted": True, "extra": 1}


def test_evaluate_forwards_context_into_http_body(opa_post):
    agent_id = uuid4()
    opa_post["payload"] = {"result": False}

    run(
        opa.evaluate(
            agent_id=agent_id,
            role="researcher",
            action="write",
            resource="secrets/hsm",
            context={"approval_granted": False},
        )
    )

    assert len(opa_post["calls"]) == 1
    assert opa_post["calls"][0]["json"] == _input(agent_id, context={"approval_granted": False})


def test_empty_result_body_never_allows(opa_post):
    """REG-RESSION: {} (no result key at all) is fail-closed, never allow."""
    opa_post["payload"] = {}

    with pytest.raises(opa.OpaMisconfiguredError):
        run(opa.evaluate(agent_id=uuid4(), role="researcher", action="write", resource="secrets/hsm"))


def test_missing_result_key_is_misconfiguration(opa_post):
    opa_post["payload"] = {"foo": {"bar": 1}}

    with pytest.raises(opa.OpaMisconfiguredError):
        run(opa.evaluate(agent_id=uuid4(), role="researcher", action="write", resource="secrets/hsm"))


def test_non_bool_result_is_misconfiguration(opa_post):
    opa_post["payload"] = {"result": "not-a-bool"}

    with pytest.raises(opa.OpaMisconfiguredError):
        run(opa.evaluate(agent_id=uuid4(), role="researcher", action="write", resource="secrets/hsm"))


def test_old_deny_list_shape_is_rejected(opa_post):
    """The pre-fix convention ({"result": {"deny": []}}) is now invalid input."""
    opa_post["payload"] = {"result": {"deny": []}}

    with pytest.raises(opa.OpaMisconfiguredError):
        run(opa.evaluate(agent_id=uuid4(), role="researcher", action="read", resource="docs/x"))


def test_bool_result_true_allows_with_empty_rules(opa_post):
    agent_id = uuid4()
    opa_post["payload"] = {"result": True}

    decision = run(
        opa.evaluate(agent_id=agent_id, role="researcher", action="write", resource="secrets/hsm")
    )

    assert decision is True
    assert len(opa_post["calls"]) == 1
    sent = opa_post["calls"][0]
    assert sent["url"] == BASE_OPA_QUERY
    assert sent["json"] == _input(agent_id)


def test_bool_result_false_denies(opa_post):
    opa_post["payload"] = {"result": False}

    assert (
        run(opa.evaluate(agent_id=uuid4(), role="researcher", action="read", resource="docs/x"))
        is False
    )


def test_network_error_raises_unavailable(opa_post):
    opa_post["raise"] = httpx.ConnectError("connection refused")

    with pytest.raises(opa.OpaUnavailableError):
        run(opa.evaluate(agent_id=uuid4(), role="researcher", action="read", resource="docs/x"))


def test_http_error_status_raises_unavailable(opa_post):
    opa_post["status"] = 500

    with pytest.raises(opa.OpaUnavailableError):
        run(opa.evaluate(agent_id=uuid4(), role="researcher", action="read", resource="docs/x"))


def test_exceptions_are_distinct_types():
    assert opa.OpaMisconfiguredError is not opa.OpaUnavailableError
    assert issubclass(opa.OpaMisconfiguredError, Exception)
    assert issubclass(opa.OpaUnavailableError, Exception)


def test_push_policy_uses_put_policy_url_and_text(monkeypatch):
    recorded = {}
    policy_text = opa_client.POLICY_FILE.read_text().strip()

    async def fake_put(self, url, *, content=None, headers=None, **kwargs):
        recorded["url"] = url
        recorded["content"] = content
        recorded["headers"] = headers
        return StubResponse({})

    monkeypatch.setattr(httpx.AsyncClient, "put", fake_put)

    run(opa_client.push_policy(url=BASE_OPA, max_attempts=1))

    assert recorded["url"] == BASE_OPA + "/v1/policies/prutl_authorize"
    assert recorded["content"] == policy_text
    assert recorded["headers"]["Content-Type"] == "text/plain"


def test_push_policy_retries_with_backoff_then_logs(monkeypatch, caplog):
    attempts = {"n": 0}

    async def fake_put(self, url, **kwargs):
        attempts["n"] += 1
        raise httpx.ConnectError("OPA not up yet")

    monkeypatch.setattr(httpx.AsyncClient, "put", fake_put)
    caplog.set_level("ERROR", logger="prutl.opa_client")

    run(opa_client.push_policy(url=BASE_OPA, max_attempts=3, retry_delay=0))

    assert attempts["n"] == 3
    assert any("push failed" in message for message in caplog.messages)


def test_sync_rules_get_then_put_array_as_is(monkeypatch):
    calls = []
    active_rules = [
        {"id": "r1", "applicable_action": "read", "risk_level": "high", "status": "active"}
    ]

    async def fake_get(self, url, **kwargs):
        calls.append(("get", url))
        return StubResponse(active_rules)

    async def fake_put(self, url, *, json=None, **kwargs):
        calls.append(("put", url, json))
        return StubResponse({})

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(httpx.AsyncClient, "put", fake_put)

    run(opa_client.sync_rules(policyiq_url=POLICYIQ_TARGET, opa_url=BASE_OPA))

    assert calls == [
        ("get", "http://policyiq:8000/rules?status=active"),
        ("put", BASE_OPA + "/v1/data/prutl/rules", active_rules),
    ]
    assert calls[1][2] == active_rules


def test_sync_rules_failed_fetch_never_wipes(monkeypatch):
    put_calls = []

    async def fake_get(self, url, **kwargs):
        raise httpx.ConnectError("PolicyIQ is down")

    async def fake_put(self, url, *, json=None, **kwargs):
        put_calls.append(url)
        return StubResponse({})

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(httpx.AsyncClient, "put", fake_put)

    run(opa_client.sync_rules(policyiq_url=POLICYIQ_TARGET, opa_url=BASE_OPA))

    assert put_calls == []


# Run this live group: $env:PRUTL_RUN_LIVE_TESTS = "1"; python -m pytest -m live tests/test_opa.py
@pytest.mark.live
def test_real_opa_deny_branch_fires_end_to_end():
    """
    Real-container regression for the missing-context bug.

    Uses the REAL evaluate()/build_input() path (not a hand-crafted OPA
    payload — that is exactly how this bug hid before). Requires the
    docker-compose OPA on PRUTL_OPA_URL (default localhost:8181); CI without
    Docker skips it unless PRUTL_RUN_LIVE_TESTS=1 is set.
    """
    if os.getenv("PRUTL_RUN_LIVE_TESTS") != "1":
        pytest.skip("needs the docker-compose OPA container; set PRUTL_RUN_LIVE_TESTS=1 to run")

    base = opa_client.get_opa_url()
    agent_id = uuid4()
    cases = [
        (None, False),
        ({}, False),
        ({"approval_granted": False}, False),
        ({"approval_granted": True}, True),
    ]
    with httpx.Client(timeout=5.0) as admin:
        push = admin.put(
            base + "/v1/data/prutl/rules",
            json=[{"applicable_action": "tool-use", "risk_level": "high"}],
        )
        assert push.status_code in (200, 204), push.text
        try:
            for context, expected in cases:
                result = run(
                    opa.evaluate(
                        agent_id=agent_id,
                        role="researcher",
                        action="tool-use",
                        resource="live-regression",
                        context=context,
                    )
                )
                status = "PASS" if result is expected else "FAIL"
                print(f"context={context!r} -> result={result!r} (expected {expected!r}) [{status}]")
                assert result is expected, f"context={context!r} -> {result!r}, expected {expected!r}"
        finally:
            admin.delete(base + "/v1/data/prutl/rules")


def test_sync_rules_rejects_non_json_fetch_without_wiping(monkeypatch):
    put_calls = []

    async def fake_get(self, url, **kwargs):
        raise ValueError("No JSON")

    async def fake_put(self, url, *, json=None, **kwargs):
        put_calls.append(url)
        return StubResponse({})

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(httpx.AsyncClient, "put", fake_put)

    run(opa_client.sync_rules(policyiq_url=POLICYIQ_TARGET, opa_url=BASE_OPA))

    assert put_calls == []