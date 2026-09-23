"""
Issue #14/#15/#16/#17 + FR-11 acceptance tests for the FastAPI gateway (/authorize).

Real PyJWT + real FastAPI TestClient; the Postgres layer is mocked (FakePostgres
patching identity.db.connect, the same pattern as test_identity.py and
test_jwt.py). verify_token hits the fake via identity.registry.lookup.

The OPA REST call (gateway.opa.evaluate) is mocked by patching
httpx.AsyncClient.post, so no OPA container is needed: the fake returns a body
in the current convention — a literal boolean decision — and the code under
test must treat anything else (empty/missing/non-bool result) as a fail-closed
DENY with reason "policy engine unavailable", never an allow.

The client fixture runs the app through its FastAPI lifespan so the NATS
publisher (gateway.events) really connects (to a fake nats client) at startup
and tears down at shutdown. The OPA lifecycle (gateway.opa_client) is stubbed
to no-ops so startup does not hit a real OPA/PolicyIQ. The audit write is
synchronous (on the critical path) and stubbed to a recorder; the NATS publish
goes through the real code path as a BackgroundTask.
"""

import asyncio
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from audit.log import AuditLogUnavailableError
from gateway import opa_client
from gateway.app import app
from identity import db
from ratelimit import limiter as rate_limiter

SIGNING_KEY = "test-signing-key-32bytes-or-more!!"
WRONG_KEY = "another-key-longer-than-32-bytes!!"

ISSUER = "prutl"
AUDIENCE = "sovereign-oversight"

ADMIN_KEY = "test-admin-api-key-for-gateway-tests"

OPA_QUERY_URL = opa_client.get_opa_url() + opa_client.AUTHORIZE_PATH


def _now():
    return datetime.now(timezone.utc)


class FakeCursor:
    def __init__(self, rows, rowcount):
        self._rows = rows
        self.rowcount = rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None


class FakePostgres:
    """In-memory stand-in for agent_registry lookups (identity.registry.lookup),
    agent_registry status transitions, and the agent_rate_limits override table."""

    def __init__(self):
        self._agents = {}
        self._challenges = {}
        self._rate_limits = {}  # <--- Yeh line add karni hai
        self.executed = []
        self.commits = 0

    def seed_agent(self, agent_id, public_key, role="researcher", status="active"):
        now = _now()
        self._agents[agent_id] = {
            "agent_id": agent_id,
            "public_key": public_key,
            "role": role,
            "status": status,
            "registered_at": now,
            "revoked_at": now if status == "revoked" else None,
        }

    def set_status(self, agent_id, status):
        self._agents[agent_id]["status"] = status

    def _row(self, rec):
        return (
            rec["agent_id"],
            rec["public_key"],
            rec["role"],
            rec["status"],
            rec["registered_at"],
            rec["revoked_at"],
        )

    def _update_agent(self, sql, params):
        where = sql[sql.index("WHERE") + 6 :].strip()
        if where.startswith("agent_id = %s AND status = %s"):
            # conditional transition (suspend/reinstate):
            # SET status = [%s|%s, revoked_at = NULL] WHERE agent_id = %s AND status = %s
            new_status, agent_id, from_status = params
            rec = self._agents.get(agent_id)
            if rec is None or rec["status"] != from_status:
                return FakeCursor([], 0)
            rec["status"] = new_status
            if new_status == "active":
                rec["revoked_at"] = None
            return FakeCursor([self._row(rec)], 1)
        # unconditional (revoke): SET status = %s, revoked_at = %s WHERE agent_id = %s
        status, revoked_at, agent_id = params
        rec = self._agents.get(agent_id)
        if rec is None:
            return FakeCursor([], 0)
        rec["status"] = status
        rec["revoked_at"] = revoked_at
        return FakeCursor([self._row(rec)], 1)

    def _rate_limit(self, sql, params):
        verb = sql.strip().split()[0].upper()
        if verb == "SELECT":
            (agent_id,) = params
            # Handle both UUID objects and strings for robust lookup
            rpm = self._rate_limits.get(agent_id)
            if rpm is None and isinstance(agent_id, UUID):
                rpm = self._rate_limits.get(str(agent_id))
            elif rpm is None and not isinstance(agent_id, UUID):
                try:
                    rpm = self._rate_limits.get(UUID(str(agent_id)))
                except ValueError:
                    pass
            return FakeCursor([(rpm,)] if rpm is not None else [], 1 if rpm is not None else 0)
        if verb == "INSERT":
            agent_id, rpm = params
            # Store both key types to prevent lookup mismatches
            self._rate_limits[agent_id] = rpm
            self._rate_limits[str(agent_id)] = rpm
            return FakeCursor([], 1)
        raise AssertionError(f"unhandled agent_rate_limits SQL: {sql}")

    def execute(self, sql, params=None):
        if "agent_rate_limits" in sql:
            return self._rate_limit(sql, list(params or []))
        if sql.strip().upper().startswith("UPDATE"):
            return self._update_agent(sql, list(params or []))
        (agent_id,) = list(params or [])
        rec = self._agents.get(agent_id)
        return FakeCursor([self._row(rec)] if rec else [], 1 if rec else 0)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture
def fake_db(monkeypatch):
    fake = FakePostgres()
    monkeypatch.setattr(db, "connect", lambda: fake)
    monkeypatch.setenv("PRUTL_JWT_SIGNING_KEY", SIGNING_KEY)
    monkeypatch.setenv("PRUTL_ADMIN_API_KEY", ADMIN_KEY)
    monkeypatch.setenv("PRUTL_RATE_LIMIT_PER_MINUTE", "60")
    return fake


class FakeNatsClient:
    """In-memory stand-in for the nats.py aio client used by the app lifespan."""

    def __init__(self):
        self.published = []
        self.drained = False
        self.closed = False

    async def publish(self, subject: str, payload: bytes) -> None:
        self.published.append((subject, payload))

    async def drain(self) -> None:
        self.drained = True

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def client(fake_db, monkeypatch):
    """
    TestClient for the real gateway app, run as a context manager so the
    FastAPI lifespan wires up (and tears down) the mocked NATS publisher.

    OPA is stubbed per-test via the `opa` fixture; the audit write (issue #16)
    is synchronous on the critical path and stubbed to a recorder exposed as
    `client.audit_payloads`. The real publisher path runs against the fake
    NATS client (exposed as `client.nats`), so issue #17's subject +
    serialization are asserted for real.
    """
    audit_payloads: list = []

    def _record_audit(payload):
        audit_payloads.append(payload)

    monkeypatch.setattr("gateway.app.log_decision", _record_audit)
    nats_client = FakeNatsClient()

    async def fake_connect(url=None, **kwargs):
        return nats_client

    async def noop_opa_client_op(*args, **kwargs):
        return None

    async def forever_loop(*args, **kwargs):
        await asyncio.sleep(3600)

    monkeypatch.setattr(opa_client, "push_policy", noop_opa_client_op)
    monkeypatch.setattr(opa_client, "sync_rules", noop_opa_client_op)
    monkeypatch.setattr(opa_client, "sync_rules_loop", forever_loop)
    monkeypatch.setattr("gateway.events.nats.connect", fake_connect)
    rate_limiter.reset()

    with TestClient(app) as test_client:
        test_client.audit_payloads = audit_payloads
        test_client.nats = nats_client
        yield test_client


class StubOpaResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"OPA returned HTTP {self.status_code}",
                request=None,
                response=self,
            )

    def json(self):
        return self._payload


@pytest.fixture
def opa(monkeypatch):
    """
    Stand-in for gateway.opa.evaluate's httpx.AsyncClient.post call.

    `payload` is returned as the OPA response body (status code `status`);
    set `raise` to an exception to simulate OPA being unreachable. Every
    outgoing request is recorded in `calls`.
    """
    stub = {"payload": {"result": True}, "status": 200, "raise": None, "calls": []}

    async def fake_opa_post(self, url, *args, **kwargs):
        stub["calls"].append({"url": url, "json": kwargs.get("json"), "timeout": kwargs.get("timeout")})
        if stub["raise"] is not None:
            raise stub["raise"]
        return StubOpaResponse(stub["payload"], stub["status"])

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_opa_post)
    return stub


def _mint_token(agent_id, key=SIGNING_KEY, role="researcher", ttl_minutes=15):
    now = _now()
    claims = {
        "sub": str(agent_id),
        "role": role,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
    }
    return jwt.encode(claims, key, algorithm="HS256")


def _authorize(client, token, action="read", resource="documents/internet_facing"):
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    return client.post("/authorize", json={"action": action, "resource": resource}, headers=headers)


def test_valid_token_is_allowed(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32, role="researcher")
    token = _mint_token(agent_id)

    response = _authorize(client, token, action="read", resource="docs/policy.md")

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow"
    assert body["action"] == "read"
    assert body["resource"] == "docs/policy.md"
    assert body["agent_id"] == str(agent_id)
    assert body["policy_id"] is None
    assert "timestamp" in body
    datetime.fromisoformat(body["timestamp"].replace("Z", "+00:00"))

    assert len(opa["calls"]) == 1
    sent = opa["calls"][0]
    assert sent["url"] == OPA_QUERY_URL
    assert sent["json"] == {
        "input": {
            "applicable_action": "read",
            "resource": "docs/policy.md",
            "context": {},
            "subject": {"agent_id": str(agent_id), "role": "researcher"},
        }
    }


def test_authorize_forwards_request_context_to_opa(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32, role="researcher")
    token = _mint_token(agent_id)

    response = client.post(
        "/authorize",
        json={
            "action": "tool-use",
            "resource": "browser",
            "context": {"approval_granted": True},
        },
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "allow"
    assert len(opa["calls"]) == 1
    assert opa["calls"][0]["json"]["input"]["context"] == {"approval_granted": True}


def test_opa_false_result_is_denied(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id)
    opa["payload"] = {"result": False}

    response = _authorize(client, token, action="read", resource="secrets/hsm")

    assert response.status_code == 200
    assert response.json()["decision"] == "deny"


def test_opa_empty_result_is_explicit_deny_never_allow(client, fake_db, opa):
    """REG-RESSION: {} (no result key at all) must deny, never allow."""
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id)
    opa["payload"] = {}

    response = _authorize(client, token)

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "deny"
    assert body["reason"] == "policy engine unavailable"
    assert len(client.audit_payloads) == 1  # the deny is audited, not skipped


def test_opa_non_bool_result_is_explicit_deny(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id)
    opa["payload"] = {"result": "not-a-bool"}

    response = _authorize(client, token)

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "deny"
    assert body["reason"] == "policy engine unavailable"


def test_opa_unreachable_denies_with_200(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id)
    opa["raise"] = httpx.ConnectError("connection refused")

    response = _authorize(client, token)

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "deny"
    assert body["reason"] == "policy engine unavailable"
    assert len(client.audit_payloads) == 1


def test_opa_error_status_denies_with_200(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id)
    opa["status"] = 500

    response = _authorize(client, token)

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "deny"
    assert body["reason"] == "policy engine unavailable"
    assert len(client.audit_payloads) == 1
    assert client.audit_payloads[0].decision.value == "deny"
    assert client.audit_payloads[0].reason == "policy engine unavailable"


def test_authorize_audits_synchronously_after_decision(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32, role="researcher")
    token = _mint_token(agent_id)

    response = _authorize(client, token, action="read", resource="docs/policy.md")

    assert response.status_code == 200
    assert response.json()["decision"] == "allow"
    assert len(client.audit_payloads) == 1
    payload = client.audit_payloads[0]
    assert payload.agent_id == agent_id
    assert payload.resource == "docs/policy.md"
    assert payload.action == "read"
    assert payload.decision.value == "allow"
    assert payload.policy_id is None
    assert payload.timestamp.tzinfo is not None


def test_audit_write_failure_denies_with_200(client, fake_db, opa, monkeypatch):
    """
    FR-11 finding 1: the audit write is on the critical path. If it fails,
    the action is denied with "audit log unavailable" — never a 200 allow
    that was not actually audited.

    FR-11 redesign: the failure of ONE output channel (audit) must not
    silence the OTHER (NATS) — the deny decision is still published.
    """
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32, role="researcher")
    token = _mint_token(agent_id)

    def _boom_audit(payload):
        raise AuditLogUnavailableError("audit log unavailable")

    monkeypatch.setattr("gateway.app.log_decision", _boom_audit)

    response = _authorize(client, token, action="read", resource="docs/policy.md")

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "deny"
    assert body["reason"] == "audit log unavailable"

    assert len(opa["calls"]) == 1  # OPA was consulted, then denied on audit failure

    # NATS is still attempted even though the audit write failed.
    assert len(client.nats.published) == 1
    subject, data = client.nats.published[0]
    assert subject == "prutl.decisions"
    event = json.loads(data)
    assert event["decision"] == "deny"
    assert event["reason"] == "audit log unavailable"
    assert event["resource"] == "docs/policy.md"


def test_authorize_publishes_decision_to_nats(client, fake_db, opa):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32, role="researcher")
    token = _mint_token(agent_id)

    response = _authorize(client, token, action="read", resource="docs/policy.md")

    assert response.status_code == 200
    assert len(client.nats.published) == 1
    subject, data = client.nats.published[0]
    assert subject == "prutl.decisions"
    event = json.loads(data)
    assert event["agent_id"] == str(agent_id)
    assert event["decision"] == "allow"
    assert event["action"] == "read"
    assert event["resource"] == "docs/policy.md"
    assert event["policy_id"] is None
    assert event["timestamp"]
    assert client.nats.drained is False  # still connected until lifespan teardown


def test_revoked_agent_token_is_rejected(client, fake_db):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id)

    fake_db.set_status(agent_id, "revoked")

    response = _authorize(client, token)

    assert response.status_code == 403
    assert response.json()["detail"]


def test_missing_authorization_header_is_rejected(client):
    response = client.post("/authorize", json={"action": "read", "resource": "x"})

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_malformed_bearer_header_is_rejected(client):
    token = _mint_token(uuid4())
    for header in ["", f"Token {token}", "Bearer"]:
        response = client.post(
            "/authorize",
            json={"action": "read", "resource": "x"},
            headers={"Authorization": header},
        )
        assert response.status_code == 401, header


def test_bad_signature_token_is_rejected(client, fake_db):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id, key=WRONG_KEY)

    response = _authorize(client, token)

    assert response.status_code == 401


def test_expired_token_is_rejected(client, fake_db):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32)
    token = _mint_token(agent_id, ttl_minutes=-5)

    response = _authorize(client, token)

    assert response.status_code == 401


def test_unregistered_subject_is_rejected(client):
    token = _mint_token(uuid4())

    response = _authorize(client, token)

    assert response.status_code == 401


def _admin_headers(extra: dict | None = None):
    headers = {"X-Admin-Key": ADMIN_KEY}
    if extra:
        headers.update(extra)
    return headers


def _seed_and_token(client, fake_db, role="researcher", status="active"):
    agent_id = uuid4()
    fake_db.seed_agent(agent_id, "00" * 32, role=role, status=status)
    return agent_id, _mint_token(agent_id)


# ---------------------------------------------------------------------------
# Issue #18 — admin API: suspend / throttle / revoke / reinstate
# ---------------------------------------------------------------------------


def test_admin_requires_a_valid_api_key(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)
    url = f"/admin/agents/{agent_id}/suspend"

    no_key = client.post(url)
    assert no_key.status_code == 401

    wrong_key = client.post(url, headers={"X-Admin-Key": "wrong-key"})
    assert wrong_key.status_code == 401

    ok = client.post(url, headers=_admin_headers())
    assert ok.status_code == 200


def test_admin_api_is_disabled_when_key_not_configured(client, fake_db, monkeypatch):
    monkeypatch.delenv("PRUTL_ADMIN_API_KEY", raising=False)
    response = client.post(
        f"/admin/agents/{uuid4()}/suspend",
        headers=_admin_headers(),
    )
    assert response.status_code == 500
    assert "not configured" in response.json()["detail"]


def test_admin_invalid_agent_id_is_400(client, fake_db):
    response = client.post("/admin/agents/not-a-uuid/suspend", headers=_admin_headers())
    assert response.status_code == 400


def test_admin_unknown_agent_is_404(client, fake_db):
    response = client.post(f"/admin/agents/{uuid4()}/suspend", headers=_admin_headers())
    assert response.status_code == 404


def test_admin_suspend_and_reinstate(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)

    r = client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers())
    assert r.status_code == 200
    assert r.json()["status"] == "suspended"
    assert fake_db._agents[agent_id]["status"] == "suspended"

    r = client.post(f"/admin/agents/{agent_id}/reinstate", headers=_admin_headers())
    assert r.status_code == 200
    assert r.json()["status"] == "active"
    assert fake_db._agents[agent_id]["status"] == "active"


def test_admin_reinvoke_suspend_twice_conflicts(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)
    assert client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers()).status_code == 200

    second = client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers())
    assert second.status_code == 409


def test_admin_reinstate_requires_suspension(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)
    response = client.post(f"/admin/agents/{agent_id}/reinstate", headers=_admin_headers())
    assert response.status_code == 409


def test_admin_revoke(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)
    r = client.post(f"/admin/agents/{agent_id}/revoke", headers=_admin_headers())

    assert r.status_code == 200
    assert r.json()["status"] == "revoked"
    assert r.json()["revoked_at"] is not None
    assert fake_db._agents[agent_id]["status"] == "revoked"


def test_admin_throttle_sets_per_agent_override(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)
    r = client.post(
        f"/admin/agents/{agent_id}/throttle",
        json={"requests_per_minute": 5},
        headers=_admin_headers(),
    )

    assert r.status_code == 200
    assert r.json()["requests_per_minute"] == 5
    assert fake_db._rate_limits[str(agent_id)] == 5


def test_admin_throttle_rejects_invalid_limit(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)
    r = client.post(
        f"/admin/agents/{agent_id}/throttle",
        json={"requests_per_minute": 0},
        headers=_admin_headers(),
    )
    assert r.status_code == 422


def test_admin_actions_are_audit_logged(client, fake_db):
    agent_id, _ = _seed_and_token(client, fake_db)

    client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers())
    client.post(f"/admin/agents/{agent_id}/throttle", json={"requests_per_minute": 3}, headers=_admin_headers())
    client.post(f"/admin/agents/{agent_id}/revoke", headers=_admin_headers())

    actions = [p.action for p in client.audit_payloads]
    assert "admin.suspend" in actions
    assert "admin.throttle" in actions
    assert "admin.revoke" in actions


def test_admin_action_is_fail_closed_when_audit_fails(client, fake_db, monkeypatch):
    """An admin action whose audit row cannot be written must NOT be applied."""
    agent_id, _ = _seed_and_token(client, fake_db)

    def _boom_audit(payload):
        raise AuditLogUnavailableError("audit log unavailable")

    monkeypatch.setattr("gateway.app.log_decision", _boom_audit)

    response = client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers())

    assert response.status_code == 503
    assert response.json()["detail"].startswith("Audit log unavailable")
    assert fake_db._agents[agent_id]["status"] == "active", "state must not change on audit failure"


# The acceptance test that matters most for #18: an agent suspended (or revoked)
# by the admin API has its next /authorize DENIED.
def test_suspended_agent_next_authorize_is_denied(client, fake_db):
    agent_id, token = _seed_and_token(client, fake_db)

    r = client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers())
    assert r.status_code == 200

    response = _authorize(client, token)

    assert response.status_code == 403


def test_revoked_agent_next_authorize_is_denied(client, fake_db):
    agent_id, token = _seed_and_token(client, fake_db)

    r = client.post(f"/admin/agents/{agent_id}/revoke", headers=_admin_headers())
    assert r.status_code == 200

    response = _authorize(client, token)

    assert response.status_code == 403


def test_reinstated_agent_can_authorize_again(client, fake_db, opa):
    agent_id, token = _seed_and_token(client, fake_db)

    client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers())
    assert _authorize(client, token).status_code == 403

    client.post(f"/admin/agents/{agent_id}/reinstate", headers=_admin_headers())
    response = _authorize(client, token)

    assert response.status_code == 200
    assert response.json()["decision"] == "allow"


# ---------------------------------------------------------------------------
# Inactive-agent (403) refusals MUST be audit-logged synchronously
# ---------------------------------------------------------------------------


def test_suspended_authorize_403_is_audit_logged(client, fake_db):
    agent_id, token = _seed_and_token(client, fake_db)
    assert client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers()).status_code == 200

    response = _authorize(client, token)

    assert response.status_code == 403
    payload = client.audit_payloads[-1]
    assert payload.agent_id == agent_id
    assert payload.decision.value == "deny"
    assert "suspended" in (payload.reason or "").lower()
    assert payload.action == "read"
    assert payload.resource == "documents/internet_facing"
    # the refusal still reaches NATS (background task runs on the returned response)
    subject, data = client.nats.published[-1]
    assert subject == "prutl.decisions"
    assert json.loads(data)["decision"] == "deny"


def test_revoked_authorize_403_is_audit_logged(client, fake_db):
    agent_id, token = _seed_and_token(client, fake_db)
    assert client.post(f"/admin/agents/{agent_id}/revoke", headers=_admin_headers()).status_code == 200

    response = _authorize(client, token)

    assert response.status_code == 403
    payload = client.audit_payloads[-1]
    assert payload.agent_id == agent_id
    assert payload.decision.value == "deny"
    assert "revoked" in (payload.reason or "").lower()


def test_inactive_403_is_fail_closed_when_audit_write_fails(client, fake_db, monkeypatch):
    """An inactive-agent refusal that cannot be audited must NOT be returned as
    an unrecorded 403 — fail-closed to 503."""
    agent_id, token = _seed_and_token(client, fake_db)
    assert client.post(f"/admin/agents/{agent_id}/suspend", headers=_admin_headers()).status_code == 200

    def _boom_audit(payload):
        raise AuditLogUnavailableError("audit log unavailable")

    monkeypatch.setattr("gateway.app.log_decision", _boom_audit)

    response = _authorize(client, token)

    assert response.status_code == 503
    assert "Audit log unavailable" in response.json()["detail"]


# ---------------------------------------------------------------------------
# Issue #19 — rate limiting
# ---------------------------------------------------------------------------


def test_authorize_throttles_burst_at_configured_limit(client, fake_db, opa, monkeypatch):
    """A scripted burst gets throttled at the configured limit; throttled
    requests never reach OPA, and every decision (throttled included) is
    audited and still fired to NATS."""
    monkeypatch.setenv("PRUTL_RATE_LIMIT_PER_MINUTE", "2")
    agent_id, token = _seed_and_token(client, fake_db)
    rate_limiter.reset_agent(agent_id)

    decisions = [_authorize(client, token).json()["decision"] for _ in range(4)]

    assert decisions[:2] == ["allow", "allow"]
    assert decisions[2:] == ["throttled", "throttled"]
    assert len(opa["calls"]) == 2, "throttled requests must not be evaluated by OPA"
    assert len(client.audit_payloads) == 4, "every decision must be audit-logged"

    throttled = [p for p in client.audit_payloads if p.decision.value == "throttled"]
    assert len(throttled) == 2
    assert all(p.reason == "rate limit exceeded" for p in throttled)
    assert len(client.nats.published) == 4, "throttled decisions must still reach NATS"


def test_admin_throttle_override_beats_default_limit(client, fake_db, opa, monkeypatch):
    """A per-agent override from the #18 admin API is respected over the
    default: the throttled agent hits its own small budget while another agent
    still enjoys the (much larger) default."""
    monkeypatch.setenv("PRUTL_RATE_LIMIT_PER_MINUTE", "100")
    throttled_id, _ = _seed_and_token(client, fake_db)
    default_id, _ = _seed_and_token(client, fake_db)
    throttled_token = _mint_token(throttled_id)
    default_token = _mint_token(default_id)

    r = client.post(
        f"/admin/agents/{throttled_id}/throttle",
        json={"requests_per_minute": 2},
        headers=_admin_headers(),
    )
    assert r.status_code == 200

    rate_limiter.reset_agent(throttled_id)
    rate_limiter.reset_agent(default_id)

    throttled_decisions = [_authorize(client, throttled_token).json()["decision"] for _ in range(3)]
    default_decisions = [_authorize(client, default_token).json()["decision"] for _ in range(3)]

    assert throttled_decisions == ["allow", "allow", "throttled"]
    assert default_decisions == ["allow", "allow", "allow"]


def test_throttled_request_still_denied_when_audit_fails(client, fake_db, opa, monkeypatch):
    """The throttle short-circuit must remain fail-closed: if the audit write
    fails for a throttled request it becomes a deny, not a 200 allow."""
    monkeypatch.setenv("PRUTL_RATE_LIMIT_PER_MINUTE", "1")
    agent_id, token = _seed_and_token(client, fake_db)
    rate_limiter.reset_agent(agent_id)
    assert _authorize(client, token).json()["decision"] == "allow"

    def _boom_audit(payload):
        raise AuditLogUnavailableError("audit log unavailable")

    monkeypatch.setattr("gateway.app.log_decision", _boom_audit)

    response = _authorize(client, token)

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "deny"
    assert body["reason"] == "audit log unavailable"
    assert len(client.nats.published) >= 1


def test_openapi_docs_and_health_are_reachable(client):
    assert client.get("/health").status_code == 200
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    assert "/authorize" in openapi.json()["paths"]
    for route in ("/admin/agents/{agent_id}/suspend", "/admin/agents/{agent_id}/reinstate"):
        assert route in openapi.json()["paths"]
