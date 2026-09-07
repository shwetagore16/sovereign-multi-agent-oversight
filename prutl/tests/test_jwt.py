"""
FR-10/FR-11 (issue #13) acceptance tests for the JWT module.

The DB layer is MOCKED the same way as test_identity.py: auth.jwt and
identity.registry both call identity.db.connect(), which the fixture swaps for
an in-memory FakePostgres implementing agent_registry (lookup) and
auth_challenges (single-use challenge claims). Signing/verification of JWTs is
REAL (PyJWT + HS256) and uses a PRUTL_JWT_SIGNING_KEY set by the fixture.

Coverage required by the task:
  - valid token issuance & verification (claims: sub/iss/aud/iat/exp — role is
    NOT a claim; role is sourced fresh from the registry at verify time, FR-9)
  - rejection on bad signature and on expired tokens
  - immediate rejection when the agent is revoked AFTER token issuance
  - a role change AFTER issuance is reflected on the next verify_token() call
plus single-use challenges, revoked-at-issue, unknown/expired/mis-bound
challenges, and signing-key configuration errors.
"""

import os
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from auth.jwt import (
    AUDIENCE,
    ISSUER,
    AgentNotActiveError,
    AgentNotFoundError,
    AuthChallengeAlreadyUsedError,
    AuthChallengeExpiredError,
    AuthChallengeNotFoundError,
    AuthError,
    JWTConfigError,
    TokenRequest,
    TokenVerificationError,
    issue_token,
    request_auth_challenge,
    verify_token,
)
from identity import db

SIGNING_KEY = "test-signing-key-32bytes-or-more!!"


def _now():
    return datetime.now(timezone.utc)


class FakeCursor:
    def __init__(self, rows, rowcount):
        self._rows = rows
        self.rowcount = rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None


class FakePostgres:
    """
    In-memory stand-in for agent_registry + auth_challenges. Applies the exact
    SQL the auth/identity modules emit, including the conditional single-use
    challenge claim (UPDATE ... WHERE used = FALSE).
    """

    def __init__(self):
        self._agents = {}
        self._challenges = {}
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
        return agent_id

    def seed_challenge(self, challenge, agent_id, used=False, expires_at=None):
        self._challenges[challenge] = {
            "agent_id": agent_id,
            "issued_at": _now(),
            "expires_at": expires_at or (_now() + timedelta(seconds=120)),
            "used": used,
        }

    def set_status(self, agent_id, status):
        self._agents[agent_id]["status"] = status
        if status == "revoked":
            self._agents[agent_id]["revoked_at"] = _now()

    def set_role(self, agent_id, role):
        """Direct UPDATE of agent_registry.role — no app code involved."""
        self._agents[agent_id]["role"] = role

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
        if "auth_challenges" in sql:
            return self._execute_challenge(sql.strip(), params)
        return self._execute_agent(sql.strip(), params)

    def _execute_challenge(self, sql, params):
        verb = sql.strip().split()[0].upper()
        if verb == "INSERT":
            challenge, agent_id, issued_at, expires_at, used = params
            self._challenges[challenge] = {
                "agent_id": agent_id,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "used": used,
            }
            return FakeCursor([], 1)
        if verb == "SELECT":
            challenge, agent_id = params
            rec = self._challenges.get(challenge)
            if rec is not None and rec["agent_id"] == agent_id:
                return FakeCursor([(rec["expires_at"],)], 1)
            return FakeCursor([], 0)
        if verb == "UPDATE":
            challenge, agent_id, now = params
            rec = self._challenges.get(challenge)
            if (
                rec is not None
                and rec["agent_id"] == agent_id
                and not rec["used"]
                and rec["expires_at"] > now
            ):
                rec["used"] = True
                return FakeCursor([(challenge,)], 1)
            return FakeCursor([], 0)
        raise AssertionError(f"unhandled auth_challenges SQL in fake: {sql}")

    def _execute_agent(self, sql, params):
        verb = sql.strip().split()[0].upper()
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
    monkeypatch.setenv("PRUTL_JWT_SIGNING_KEY", SIGNING_KEY)
    return fake


def _new_keypair():
    private_key = Ed25519PrivateKey.generate()
    public_hex = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return private_key, public_hex


def _sign(private_key, challenge: str) -> str:
    return private_key.sign(challenge.encode("utf-8")).hex()


def test_issue_and_verify_valid_token(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex, role="researcher")

    challenge = request_auth_challenge(agent_id)
    response = issue_token(
        TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))
    )

    assert response.token
    assert isinstance(response.token, str)
    assert response.expires_at > _now()

    verified = verify_token(response.token)
    assert verified.sub == agent_id
    assert verified.role == "researcher"
    assert verified.iss == ISSUER == "prutl"
    assert verified.aud == AUDIENCE == "sovereign-oversight"
    assert verified.iat <= _now()
    assert verified.exp > verified.iat
    assert (verified.exp - verified.iat).total_seconds() == pytest.approx(15 * 60, abs=2)

    assert fake_db._challenges[challenge.challenge]["used"] is True


def test_issued_token_payload_has_no_role_claim(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex, role="researcher")
    challenge = request_auth_challenge(agent_id)
    token = issue_token(
        TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))
    ).token

    claims = jwt.decode(token, options={"verify_signature": False})

    assert claims == {
        "sub": str(agent_id),
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": claims.get("iat"),
        "exp": claims.get("exp"),
    }
    assert "role" not in claims


def test_verify_token_uses_fresh_role_after_direct_db_change(fake_db):
    """
    FR-9 regression: issue a token under role A, change the role DIRECTLY in
    the (fake) database, then verify the SAME still-valid token — the verified
    role must be the NEW role from the registry.

    Under the old code this fails twice over: the payload carried a role claim
    and verify_token() read it, so the token would verify as the stale role A.
    The claim is now stripped AND role comes from a live lookup, so this test
    can only pass with both changes.
    """
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex, role="researcher")
    challenge = request_auth_challenge(agent_id)
    token = issue_token(
        TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))
    ).token

    assert verify_token(token).role == "researcher"

    fake_db.set_role(agent_id, "admin")  # direct UPDATE to agent_registry

    verified = verify_token(token)
    assert verified.sub == agent_id
    assert verified.role == "admin"
    assert jwt.decode(token, options={"verify_signature": False}).get("role") is None


def test_issue_token_rejects_bad_signature_without_consuming_challenge(fake_db):
    agent_id = uuid4()
    _keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)
    challenge = request_auth_challenge(agent_id)

    other_keypair, _other_hex = _new_keypair()
    forged = _sign(other_keypair, challenge.challenge)

    with pytest.raises(AuthError, match="signature"):
        issue_token(TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=forged))

    assert fake_db._challenges[challenge.challenge]["used"] is False


def test_verify_token_rejects_bad_signature(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)
    challenge = request_auth_challenge(agent_id)
    token = issue_token(
        TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))
    ).token

    corrupted = token[:-2] + ("aa" if token[-2:] != "aa" else "bb")

    with pytest.raises(TokenVerificationError):
        verify_token(corrupted)


def test_verify_token_rejects_expired_token(fake_db):
    agent_id = uuid4()
    _keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)

    now = _now()
    expired_claims = {
        "sub": str(agent_id),
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": int((now - timedelta(hours=2)).timestamp()),
        "exp": int((now - timedelta(hours=1)).timestamp()),
    }
    expired_token = jwt.encode(expired_claims, SIGNING_KEY, algorithm="HS256")

    with pytest.raises(TokenVerificationError):
        verify_token(expired_token)


def test_verify_token_rejects_when_agent_revoked_after_issuance(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)
    challenge = request_auth_challenge(agent_id)
    token = issue_token(
        TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))
    ).token

    assert verify_token(token).sub == agent_id

    fake_db.set_status(agent_id, "revoked")

    with pytest.raises(AgentNotActiveError):
        verify_token(token)


def test_issue_token_rejects_revoked_agent(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex, status="revoked")
    challenge = "prutl-auth-v1:pre-seeded-challenge"
    fake_db.seed_challenge(challenge, agent_id)

    with pytest.raises(AgentNotActiveError):
        issue_token(TokenRequest(agent_id=agent_id, challenge=challenge, signature=_sign(keypair, challenge)))


def test_request_auth_challenge_rejects_revoked_and_unknown_agents(fake_db):
    revoked_id = uuid4()
    _keypair, public_hex = _new_keypair()
    fake_db.seed_agent(revoked_id, public_hex, status="revoked")
    with pytest.raises(AgentNotActiveError):
        request_auth_challenge(revoked_id)

    with pytest.raises(AgentNotFoundError):
        request_auth_challenge(uuid4())


def test_challenge_is_single_use(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)
    challenge = request_auth_challenge(agent_id)
    request = TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))

    issue_token(request)

    with pytest.raises(AuthChallengeAlreadyUsedError, match="already used"):
        issue_token(request)


def test_expired_challenge_is_rejected(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)
    challenge = request_auth_challenge(agent_id, expiry_seconds=-1)

    with pytest.raises(AuthChallengeExpiredError, match="expired"):
        issue_token(
            TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))
        )

    assert fake_db._challenges[challenge.challenge]["used"] is False


def test_unknown_challenge_is_rejected(fake_db):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)
    never_issued = "prutl-auth-v1:never-issued"

    with pytest.raises(AuthChallengeNotFoundError, match="never issued"):
        issue_token(TokenRequest(agent_id=agent_id, challenge=never_issued, signature=_sign(keypair, never_issued)))


def test_challenge_is_bound_to_the_agent_it_was_issued_for(fake_db):
    agent_a, agent_b = uuid4(), uuid4()
    _keypair_a, public_a = _new_keypair()
    keypair_b, public_b = _new_keypair()
    fake_db.seed_agent(agent_a, public_a, role="alice")
    fake_db.seed_agent(agent_b, public_b, role="bob")

    challenge_a = request_auth_challenge(agent_a)

    with pytest.raises(AuthChallengeNotFoundError):
        issue_token(TokenRequest(agent_id=agent_b, challenge=challenge_a.challenge, signature=_sign(keypair_b, challenge_a.challenge)))


def test_issue_token_fails_fast_without_or_with_short_signing_key(fake_db, monkeypatch):
    agent_id = uuid4()
    keypair, public_hex = _new_keypair()
    fake_db.seed_agent(agent_id, public_hex)
    challenge = request_auth_challenge(agent_id)
    request = TokenRequest(agent_id=agent_id, challenge=challenge.challenge, signature=_sign(keypair, challenge.challenge))

    monkeypatch.delenv("PRUTL_JWT_SIGNING_KEY")
    with pytest.raises(JWTConfigError, match="PRUTL_JWT_SIGNING_KEY"):
        issue_token(request)

    monkeypatch.setenv("PRUTL_JWT_SIGNING_KEY", "too-short")
    with pytest.raises(JWTConfigError, match="at least 32"):
        issue_token(request)

    assert fake_db._challenges[challenge.challenge]["used"] is False