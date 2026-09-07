"""
Issue #16 + FR-11 acceptance tests for the audit module (audit/log.py).

The Postgres insert is mocked with a recorder fake (patching identity.db.connect,
the same pattern used across prutl tests). log_decision is exercised directly
with a real AuthorizeResponse from the gateway models.

v2 tests exercise the hash-chain logic: advisory lock call, prev_hash linkage
from genesis, correct this_hash computation, Ed25519 signature, and that
AuditLogUnavailableError is raised on failure (fail-closed).
"""

import os
import sys
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from audit.log import (
    GENESIS_PREV_HASH,
    AuditLogUnavailableError,
    canonicalize_row,
    compute_hash,
    log_decision,
)
from gateway.app import AuthorizeResponse, Decision
from identity import db

AGENT_ID = uuid4()
TIMESTAMP = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

# Deterministic test key
_TEST_KEY = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
_TEST_KEY_HEX = "01" * 32
_TEST_PUBLIC_KEY = _TEST_KEY.public_key()
_TEST_PUBLIC_KEY_HEX = _TEST_PUBLIC_KEY.public_bytes(
    Encoding.Raw, PublicFormat.Raw
).hex()


class FakeCursor:
    """Minimal cursor stand-in with fetchone/fetchall support."""

    def __init__(self, rows=None):
        self._rows = rows or []

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return self._rows


class RecorderFake:
    """Captures every SQL call, maintains an in-memory audit_logs list."""

    def __init__(self):
        self._audit_rows = []
        self.executed = []
        self.commits = 0
        self.closed = False

    def execute(self, sql, params=None):
        sql_str = str(sql).strip() if sql else ""
        self.executed.append((sql_str, params))

        if "pg_advisory_xact_lock" in sql_str:
            return FakeCursor()

        if "SELECT this_hash FROM audit_logs" in sql_str:
            if self._audit_rows:
                last = self._audit_rows[-1]
                return FakeCursor([(last["this_hash"],)])
            return FakeCursor()  # empty table → fetchone returns None

        if "INSERT INTO audit_logs" in sql_str:
            row = {
                "log_id": params[0],
                "timestamp": params[1],
                "agent_id": params[2],
                "resource": params[3],
                "action": params[4],
                "decision": params[5],
                "policy_id": params[6],
                "prev_hash": params[7],
                "this_hash": params[8],
                "signature": params[9],
            }
            self._audit_rows.append(row)
            return FakeCursor()

        return FakeCursor()

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass

    def close(self):
        self.closed = True


@pytest.fixture
def fake_db(monkeypatch):
    fake = RecorderFake()
    monkeypatch.setattr(db, "connect", lambda: fake)
    monkeypatch.setenv("PRUTL_AUDIT_SIGNING_KEY_HEX", _TEST_KEY_HEX)
    return fake


def _payload(decision=Decision.ALLOW, policy_id=None, action="read", resource="test-data"):
    return AuthorizeResponse(
        agent_id=AGENT_ID,
        resource=resource,
        action=action,
        decision=decision,
        timestamp=TIMESTAMP,
        policy_id=policy_id,
    )


def _insert_row(fake_db, *, timestamp=None, agent_id=None, resource="x", action="r",
                decision="allow", policy_id=None, prev_hash=GENESIS_PREV_HASH):
    """Helper: insert one row via log_decision and return the inserted row dict."""
    ts = timestamp or datetime.now(timezone.utc)
    aid = agent_id or uuid4()
    payload = AuthorizeResponse(
        agent_id=aid, resource=resource, action=action,
        decision=decision, timestamp=ts, policy_id=policy_id,
    )
    log_decision(payload)
    return fake_db._audit_rows[-1]


# --- basic inserts (v1-equivalent assertions, adapted for v2 params) ---

def test_log_decision_inserts_allow_row(fake_db):
    log_decision(_payload())

    assert len(fake_db.executed) == 3  # advisory lock, SELECT, INSERT
    sql, params = fake_db.executed[2]
    assert "INSERT INTO audit_logs" in sql

    log_id, ts, aid, resource, action, decision_val, pol, prev, this, sig = params
    assert ts == TIMESTAMP
    assert aid == AGENT_ID
    assert resource == "test-data"
    assert action == "read"
    assert decision_val == "allow"
    assert pol is None
    assert prev == GENESIS_PREV_HASH

    canonical = canonicalize_row(str(log_id), TIMESTAMP, str(AGENT_ID), "test-data", "read", "allow", None)
    assert this == compute_hash(GENESIS_PREV_HASH, canonical)
    _TEST_PUBLIC_KEY.verify(bytes.fromhex(sig), this.encode("utf-8"))
    assert fake_db.commits == 1
    assert fake_db.closed is True


def test_log_decision_inserts_deny_row_with_policy_id(fake_db):
    log_decision(_payload(decision=Decision.DENY, policy_id="pol-42", action="delete", resource="secrets/hsm"))

    sql, params = fake_db.executed[2]
    assert "INSERT INTO audit_logs" in sql
    _, _, _, resource, action, decision_val, pol, prev, this, sig = params
    assert resource == "secrets/hsm"
    assert action == "delete"
    assert decision_val == "deny"
    assert pol == "pol-42"
    assert prev == GENESIS_PREV_HASH
    assert len(this) == 64  # sha256 hex
    _TEST_PUBLIC_KEY.verify(bytes.fromhex(sig), this.encode("utf-8"))
    assert fake_db.commits == 1


def test_log_decision_falls_back_to_now_for_naive_timestamp(fake_db):
    payload = _payload()
    payload.timestamp = datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc).replace(tzinfo=None)
    before = datetime.now(timezone.utc)

    log_decision(payload)

    ts_val = fake_db.executed[2][1][1]
    after = datetime.now(timezone.utc)
    assert before <= ts_val <= after
    assert ts_val.tzinfo is not None


def test_log_decision_raises_audit_unavailable_on_db_failure(fake_db):
    def boom(*args, **kwargs):
        raise RuntimeError("db down")

    fake_db.execute = boom

    with pytest.raises(AuditLogUnavailableError, match="db down"):
        log_decision(_payload())

    assert fake_db.closed is True


def test_log_decision_is_not_fire_and_forget(fake_db):
    """log_decision now raises AuditLogUnavailableError on failure (not None)."""
    row = _insert_row(fake_db)
    assert row is not None
    assert row["this_hash"] != ""


# --- chain linkage tests ---

def test_chain_links_genesis_to_first_row(fake_db):
    row = _insert_row(fake_db)
    assert row["prev_hash"] == GENESIS_PREV_HASH
    assert row["this_hash"] != GENESIS_PREV_HASH


def test_chain_links_subsequent_rows(fake_db):
    row1 = _insert_row(fake_db, resource="a")
    row2 = _insert_row(fake_db, resource="b")
    assert row2["prev_hash"] == row1["this_hash"]


def test_chain_three_rows_correct_hashes(fake_db):
    r1 = _insert_row(fake_db, resource="first")
    r2 = _insert_row(fake_db, resource="second")
    r3 = _insert_row(fake_db, resource="third")

    assert r1["prev_hash"] == GENESIS_PREV_HASH
    assert r2["prev_hash"] == r1["this_hash"]
    assert r3["prev_hash"] == r2["this_hash"]

    # Recompute each this_hash from scratch
    for row, prev in [(r1, GENESIS_PREV_HASH), (r2, r1["this_hash"]), (r3, r2["this_hash"])]:
        canonical = canonicalize_row(
            str(row["log_id"]), row["timestamp"], str(row["agent_id"]),
            row["resource"], row["action"], row["decision"], row["policy_id"],
        )
        assert row["this_hash"] == compute_hash(prev, canonical)


def test_chain_each_signature_verifies(fake_db):
    _insert_row(fake_db)
    _insert_row(fake_db)
    for row in fake_db._audit_rows:
        _TEST_PUBLIC_KEY.verify(
            bytes.fromhex(row["signature"]),
            row["this_hash"].encode("utf-8"),
        )


def test_chain_concurrent_writes_ordered(fake_db):
    """Sequential writes all chain correctly (advisory lock tested for real in live tests)."""
    for i in range(5):
        _insert_row(fake_db, resource=f"row-{i}")
    for i, row in enumerate(fake_db._audit_rows):
        expected_prev = GENESIS_PREV_HASH if i == 0 else fake_db._audit_rows[i - 1]["this_hash"]
        assert row["prev_hash"] == expected_prev, f"row {i} prev_hash mismatch"
