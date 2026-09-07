"""
FR-8/FR-9 (issue #12) acceptance tests for the identity module, including the
challenge-replay fix.

The DB layer is MOCKED: registry.py calls db.connect(); tests swap it for an
in-memory FakePostgres that faithfully applies the INSERT/UPDATE/SELECT
statements the registry emits against both `agent_registry` and
`pending_challenges`. Deterministic and CI-safe — no running Postgres required.

Scenario coverage:
  - successful registration (real Ed25519 keypair, valid, freshly-issued challenge)
  - rejected registration (forged signature — DB never touched by register())
  - same challenge cannot be reused (second attempt rejected, one agent row)
  - expired challenge rejected
  - challenge never issued rejected
  - revocation blocking a later lookup (lookup reflects 'revoked', not stale)
  - lookup of a non-existent agent_id
  - signature must be over PRUTL's issued challenge, not an arbitrary message
"""

import os
import sys
from uuid import UUID, uuid4

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from identity import db
from identity.models import AgentRecord, AgentStatus, RegisterRequest
from identity.registry import (
    AgentNotFoundError,
    AgentStatusTransitionError,
    ChallengeAlreadyUsedError,
    ChallengeExpiredError,
    ChallengeNotFoundError,
    RegistrationError,
    _signing_message,
    generate_challenge,
    lookup,
    register,
    reinstate,
    revoke,
    suspend,
)

AGENT_COLUMNS = "agent_id, public_key, role, status, registered_at, revoked_at"


def _new_keypair():
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return private_key, public_bytes.hex()


def _sign(private_key, challenge: str) -> str:
    return private_key.sign(_signing_message(challenge)).hex()


class FakeCursor:
    def __init__(self, rows, rowcount):
        self._rows = rows
        self.rowcount = rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None


class FakePostgres:
    """
    In-memory stand-in for agent_registry + pending_challenges. Applies the
    exact SQL the registry emits, including the conditional challenge claim
    (UPDATE ... WHERE used = FALSE) and the single-commit register transaction.
    """

    def __init__(self):
        self._agents = {}
        self._challenges = {}
        self.executed = []
        self.commits = 0

    def _agent_row(self, rec):
        return (
            rec["agent_id"],
            rec["public_key"],
            rec["role"],
            rec["status"],
            rec["registered_at"],
            rec["revoked_at"],
        )

    def execute(self, sql, params=None):
        params = list(params or ())
        self.executed.append((sql.strip(), params))
        if "pending_challenges" in sql:
            return self._execute_challenge(sql.strip(), params)
        return self._execute_agent(sql.strip(), params)

    def _execute_challenge(self, sql, params):
        verb = sql.strip().split()[0].upper()
        if verb == "INSERT":
            challenge, issued_at, expires_at, used = params
            self._challenges[challenge] = {
                "issued_at": issued_at,
                "expires_at": expires_at,
                "used": used,
            }
            return FakeCursor([], 1)
        if verb == "SELECT":
            (challenge,) = params
            rec = self._challenges.get(challenge)
            return FakeCursor([(rec["expires_at"],)] if rec else [], 1 if rec else 0)
        if verb == "UPDATE":
            challenge, now = params  # WHERE challenge = %s AND used = FALSE AND expires_at > %s
            rec = self._challenges.get(challenge)
            if rec and not rec["used"] and rec["expires_at"] > now:
                rec["used"] = True
                return FakeCursor([(challenge,)], 1)
            return FakeCursor([], 0)
        raise AssertionError(f"unhandled pending_challenges SQL in fake: {sql}")

    def _execute_agent(self, sql, params):
        verb = sql.strip().split()[0].upper()
        if verb == "INSERT":
            agent_id, public_key, role, status, registered_at, revoked_at = params
            rec = {
                "agent_id": agent_id,
                "public_key": public_key,
                "role": role,
                "status": status,
                "registered_at": registered_at,
                "revoked_at": None,
            }
            self._agents[agent_id] = rec
            return FakeCursor([self._agent_row(rec)], 1)
        if verb == "UPDATE":
            where = sql[sql.index("WHERE") + 6 :].strip()
            if where.startswith("agent_id = %s AND status = %s"):
                # conditional status transition (suspend/reinstate):
                # SET status = [%s|%s, revoked_at = NULL] WHERE agent_id = %s AND status = %s
                new_status, agent_id, from_status = params
                rec = self._agents.get(agent_id)
                if rec is None or rec["status"] != from_status:
                    return FakeCursor([], 0)
                rec["status"] = new_status
                if new_status == "active":
                    rec["revoked_at"] = None
                return FakeCursor([self._agent_row(rec)], 1)
            # unconditional (revoke): SET status = %s, revoked_at = %s WHERE agent_id = %s
            status, revoked_at, agent_id = params
            rec = self._agents.get(agent_id)
            if rec is None:
                return FakeCursor([], 0)
            rec["status"] = status
            rec["revoked_at"] = revoked_at
            return FakeCursor([self._agent_row(rec)], 1)
        if verb == "SELECT":
            (agent_id,) = params
            rec = self._agents.get(agent_id)
            return FakeCursor([self._agent_row(rec)] if rec else [], 1 if rec else 0)
        raise AssertionError(f"unhandled agent_registry SQL in fake: {sql}")

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture
def fake_db(monkeypatch):
    fake = FakePostgres()
    monkeypatch.setattr(db, "connect", lambda: fake)
    return fake


def _register(private_key, challenge, role="operator"):
    return RegisterRequest(
        public_key=private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
        role=role,
        challenge=challenge,
        signature=_sign(private_key, challenge),
    )


def test_register_success(fake_db):
    private_key, public_key_hex = _new_keypair()
    challenge = generate_challenge()
    assert fake_db.executed, "generate_challenge must persist the challenge row"

    commits_before = fake_db.commits
    record = register(_register(private_key, challenge, role="researcher"))

    assert isinstance(record, AgentRecord)
    assert isinstance(record.agent_id, UUID)
    assert record.public_key == public_key_hex
    assert record.role == "researcher"
    assert record.status == AgentStatus.ACTIVE
    assert record.revoked_at is None
    assert record.registered_at is not None

    # Challenge consumed in the SAME transaction as the agent INSERT (one commit).
    assert fake_db.commits == commits_before + 1
    assert fake_db._challenges[challenge]["used"] is True

    insert_sql, insert_params = fake_db.executed[-1]
    assert "INSERT INTO agent_registry" in insert_sql
    assert insert_params[1] == public_key_hex
    assert insert_params[2] == "researcher"
    assert insert_params[3] == "active"
    assert insert_params[5] is None


def test_register_rejects_bad_signature(fake_db):
    _private_key, public_key_hex = _new_keypair()
    challenge = generate_challenge()
    forged = bytearray(64)
    forged[0] = 0x01

    request = RegisterRequest(
        public_key=public_key_hex,
        role="operator",
        challenge=challenge,
        signature=forged.hex(),
    )

    statements_before = len(fake_db.executed)
    with pytest.raises(RegistrationError, match="signature"):
        register(request)

    assert len(fake_db.executed) == statements_before, (
        "a forged signature must never touch the database via register()"
    )


def test_same_challenge_cannot_be_reused(fake_db):
    private_key, _public_key_hex = _new_keypair()
    challenge = generate_challenge()

    first = register(_register(private_key, challenge))
    assert first.status == AgentStatus.ACTIVE

    with pytest.raises(ChallengeAlreadyUsedError, match="already used"):
        register(_register(private_key, challenge))

    assert len(fake_db._agents) == 1, (
        "the replayed registration must not mint a second agent row"
    )
    assert fake_db._challenges[challenge]["used"] is True


def test_expired_challenge_is_rejected(fake_db):
    private_key, _public_key_hex = _new_keypair()
    challenge = generate_challenge(expiry_seconds=-1)  # expires in the past

    with pytest.raises(ChallengeExpiredError, match="expired"):
        register(_register(private_key, challenge))

    assert len(fake_db._agents) == 0
    assert fake_db._challenges[challenge]["used"] is False


def test_never_issued_challenge_is_rejected(fake_db):
    private_key, _public_key_hex = _new_keypair()
    challenge = "prutl-identity-v1:never-issued-challenge"

    with pytest.raises(ChallengeNotFoundError, match="never issued"):
        register(_register(private_key, challenge))

    assert len(fake_db._agents) == 0


def test_revocation_blocks_later_lookup(fake_db):
    private_key, _public_key_hex = _new_keypair()
    challenge = generate_challenge()
    registered = register(_register(private_key, challenge, role="operator"))
    assert registered.status == AgentStatus.ACTIVE
    assert fake_db._challenges[challenge]["used"] is True

    revoked_record = revoke(registered.agent_id)

    assert revoked_record.status == AgentStatus.REVOKED
    assert revoked_record.revoked_at is not None
    assert revoked_record.role == "operator"

    after_revoke = lookup(registered.agent_id)
    assert after_revoke.status == AgentStatus.REVOKED, (
        "lookup must reflect the revocation, not a cached/stale active status"
    )
    assert after_revoke.revoked_at == revoked_record.revoked_at


def test_lookup_unknown_agent_raises(fake_db):
    with pytest.raises(AgentNotFoundError):
        lookup(uuid4())


def test_signature_over_submitted_challenge_is_enforced(fake_db):
    """The signature must be over PRUTL's challenge, not an arbitrary message."""
    private_key, public_key_hex = _new_keypair()
    issued_challenge = generate_challenge()

    wrong_challenge = "prutl-identity-v1:some-other-challenge"
    signature_over_wrong = _sign(private_key, wrong_challenge)

    request = RegisterRequest(
        public_key=public_key_hex,
        role="operator",
        challenge=issued_challenge,
        signature=signature_over_wrong,
    )
    with pytest.raises(RegistrationError, match="signature"):
        register(request)


def test_missing_app_credentials_raise_clear_error(monkeypatch):
    """A runtime connect() WITHOUT PRUTL_APP_USER/PRUTL_APP_PASSWORD must fail
    loudly with a clear config error — never silently connect as superuser."""
    monkeypatch.delenv("PRUTL_APP_USER", raising=False)
    monkeypatch.delenv("PRUTL_APP_PASSWORD", raising=False)

    with pytest.raises(ValueError, match="PRUTL_APP_USER and PRUTL_APP_PASSWORD"):
        db.connect()


def test_app_role_is_used_when_connection_succeeds(monkeypatch):
    """Whenever connect() succeeds it must build a DSN for the app role, not
    the superuser — the app role is used for every runtime connection."""
    monkeypatch.setenv("PRUTL_APP_USER", "prutl_app")
    monkeypatch.setenv("PRUTL_APP_PASSWORD", "app-secret-123")
    captured = {}

    def fake_connect(conninfo, *args, **kwargs):
        captured["conninfo"] = conninfo
        return FakePostgres()

    monkeypatch.setattr(psycopg, "connect", fake_connect)

    conn = db.connect()

    assert conn is not None
    assert captured["conninfo"].startswith("postgres://prutl_app:app-secret-123@")
    assert "sovereign" not in captured["conninfo"], (
        "runtime DSN must never reference the superuser role"
    )


def test_suspend_then_reinstate(fake_db):
    private_key, _public_key_hex = _new_keypair()
    challenge = generate_challenge()
    record = register(_register(private_key, challenge, role="researcher"))
    assert record.status == AgentStatus.ACTIVE

    suspended = suspend(record.agent_id)
    assert suspended.status == AgentStatus.SUSPENDED
    assert suspended.revoked_at is None, "suspension must not set revoked_at"

    assert lookup(record.agent_id).status == AgentStatus.SUSPENDED

    reinstated = reinstate(record.agent_id)
    assert reinstated.status == AgentStatus.ACTIVE
    assert reinstated.revoked_at is None
    assert lookup(record.agent_id).status == AgentStatus.ACTIVE


def test_suspend_unknown_agent_raises(fake_db):
    with pytest.raises(AgentNotFoundError):
        suspend(uuid4())


def test_reinstate_requires_suspended_status(fake_db):
    private_key, _public_key_hex = _new_keypair()
    challenge = generate_challenge()
    record = register(_register(private_key, challenge, role="operator"))

    with pytest.raises(AgentStatusTransitionError, match="expected 'suspended'"):
        reinstate(record.agent_id)


def test_cannot_suspend_a_revoked_agent(fake_db):
    private_key, _public_key_hex = _new_keypair()
    challenge = generate_challenge()
    record = register(_register(private_key, challenge, role="operator"))
    revoke(record.agent_id)

    with pytest.raises(AgentStatusTransitionError, match="expected 'active'"):
        suspend(record.agent_id)