"""
Live integration tests (real Postgres + real OPA) for the FR-11 audit hardening.

Run with:  $env:PRUTL_RUN_LIVE_TESTS = "1"; python -m pytest tests/test_live_audit.py -m live -q

Requires:
  - docker compose up -d postgres opa
  - POSTGRES_HOST=127.0.0.1, PRUTL_APP_USER + PRUTL_APP_PASSWORD set
    (db.init_schema() creates the role; runtime connect() uses it)

These tests PROVE (against the real container):
  1. Concurrent written rows still form a valid hash chain (advisory lock).
  2. A single-row tamper (made via elevated superuser, bypassing the trigger)
     is detected and the exact broken row is identified.
  3. prutl_app's raw UPDATE against audit_logs is rejected by Postgres.
  4. Even the superuser's UPDATE is rejected by the append-only trigger.
"""

import os
import sys
import threading
from datetime import datetime, timezone
from uuid import uuid4

import psycopg
import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from audit.log import log_decision
from audit.verify import verify_chain
from gateway.app import AuthorizeResponse, Decision
from identity import db

pytestmark = pytest.mark.live

N_WRITERS = 10


@pytest.fixture(scope="module")
def bootstrap():
    """One-time bootstrap: apply schema + prutl_app role + grants + trigger,
    then clear audit_logs so every run starts from an empty, verifiable chain."""
    if os.getenv("PRUTL_RUN_LIVE_TESTS") != "1":
        pytest.skip("set PRUTL_RUN_LIVE_TESTS=1 to run live tests")
    db.init_schema()
    conn = db.bootstrap_connect()
    conn.execute("SET session_replication_role = replica")
    conn.execute("TRUNCATE audit_logs")
    conn.execute("SET session_replication_role = DEFAULT")
    conn.commit()
    conn.close()
    return True


def _payload(resource: str, decision=Decision.ALLOW):
    return AuthorizeResponse(
        agent_id=uuid4(),
        resource=resource,
        action="read",
        decision=decision,
        timestamp=datetime.now(timezone.utc),
        policy_id=None,
    )


def test_live_bootstrap_created_app_role(bootstrap):
    app_user = os.getenv("PRUTL_APP_USER", "")
    assert app_user, "PRUTL_APP_USER must be set for live tests"

    with db.bootstrap_connect() as conn:
        row = conn.execute(
            "SELECT rolname, rolsuper, rolcanlogin FROM pg_roles WHERE rolname = %s",
            (app_user,),
        ).fetchone()
    assert row is not None, f"role {app_user} was not created by init_schema()"
    assert row[1] is False, "prutl_app must NOT be a superuser"
    assert row[2] is True, "prutl_app must be LOGIN-capable"


def test_live_app_role_has_no_update_privilege_on_audit_logs(bootstrap):
    """Finding 3 item 6: raw UPDATE via prutl_app's own credentials is rejected."""
    app_user = os.getenv("PRUTL_APP_USER", "")
    with db.bootstrap_connect() as conn:
        row = conn.execute(
            "SELECT has_table_privilege(%s, 'audit_logs', 'INSERT'), "
            "       has_table_privilege(%s, 'audit_logs', 'UPDATE'), "
            "       has_table_privilege(%s, 'audit_logs', 'DELETE'), "
            "       has_table_privilege(%s, 'audit_logs', 'SELECT')",
            (app_user, app_user, app_user, app_user),
        ).fetchone()
    can_insert, can_update, can_delete, can_select = row
    assert can_insert is True
    assert can_update is False
    assert can_delete is False
    assert can_select is True


def test_live_raw_update_by_app_role_is_denied(bootstrap):
    """Prove Postgres itself rejects UPDATE with prutl_app's own credentials."""
    conn = db.connect()
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE audit_logs SET resource = 'tampered' WHERE log_id IS NOT NULL")
            conn.commit()
    finally:
        conn.close()


def test_live_raw_update_by_superuser_is_blocked_by_trigger(bootstrap):
    """Defense in depth: even the superuser cannot UPDATE — the trigger rejects it.
    A row must exist first (a row-level BEFORE trigger only fires on real rows)."""
    log_decision(_payload(f"trigger-target-{uuid4()}"))
    conn = db.bootstrap_connect()
    try:
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            conn.execute("UPDATE audit_logs SET resource = 'tampered' WHERE seq IS NOT NULL")
            conn.commit()
    finally:
        conn.close()


def test_live_concurrent_writes_form_valid_hash_chain(bootstrap):
    """
    Finding 2 item 4: ten near-simultaneous writers must produce a valid,
    linear chain — no two rows may share the same prev_hash (a fork) and every
    link + signature must verify.
    """
    errors = []
    resources = [f"concurrent-{i}-{uuid4()}" for i in range(N_WRITERS)]

    def writer(resource: str):
        try:
            log_decision(_payload(resource))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(r,)) for r in resources]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"{len(errors)} writer(s) failed: {errors[0]!r}"

    with db.bootstrap_connect() as conn:
        rows = conn.execute(
            "SELECT seq, log_id, timestamp, agent_id, resource, action, decision, "
            "policy_id, prev_hash, this_hash, signature "
            "FROM audit_logs ORDER BY seq ASC"
        ).fetchall()

        prevs = {}
        for r in rows:
            prevs.setdefault(r[8], []).append(r[1])
        forkset = {k: v for k, v in prevs.items() if len(v) > 1}
        assert not forkset, f"chain forked — {len(forkset)} prev_hash shared by multiple rows"

        ok, broken_id, msg = verify_chain(conn)
    assert ok, f"chain invalid after concurrent writes: {msg} (broken={broken_id})"
    assert len(rows) >= N_WRITERS


def test_live_tampered_row_is_identified(bootstrap):
    """
    Finding 2 + Finding 3 item 4: a single row tampered via elevated (superuser,
    trigger-bypassing) credentials is detected by the verifier, which names
    exactly that row. Then the row is restored so the chain ends valid.
    """
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT log_id, resource FROM audit_logs ORDER BY seq DESC LIMIT 3"
        ).fetchall()
    if len(rows) < 3:
        pytest.skip("need at least 3 rows to tamper (run concurrent test first)")

    target = rows[1][0]  # a middle row
    original_resource = rows[1][1]

    with db.bootstrap_connect() as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE audit_logs SET resource = %s WHERE log_id = %s", ("TAMPERED-ROW", target))
        conn.execute("SET session_replication_role = DEFAULT")
        conn.commit()

    try:
        with db.bootstrap_connect() as conn:
            ok, broken_id, msg = verify_chain(conn)
        assert ok is False, "expected verify_chain to detect the tamper"
        assert str(broken_id) == str(target), (
            f"verifier blamed {broken_id}, expected the tampered row {target}\n{msg}"
        )
        assert "this_hash mismatch" in msg
    finally:
        # restore so the chain ends valid again
        with db.bootstrap_connect() as conn:
            conn.execute("SET session_replication_role = replica")
            conn.execute("UPDATE audit_logs SET resource = %s WHERE log_id = %s", (original_resource, target))
            conn.execute("SET session_replication_role = DEFAULT")
            conn.commit()

    with db.bootstrap_connect() as conn:
        ok, _, msg = verify_chain(conn)
    assert ok, f"chain not restored after tamper-revert: {msg}"


def _public_key_hex_env():
    """Derive the public key hex from the signing key unless overridden."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    signing_hex = os.getenv("PRUTL_AUDIT_SIGNING_KEY_HEX", "")
    if not signing_hex:
        return None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signing_hex))
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def test_live_insert_then_verify_chain(bootstrap):
    """End-to-end: log_decision writes one more row; verify_chain still passes."""
    resource = f"direct-{uuid4()}"
    log_decision(_payload(resource))

    with db.bootstrap_connect() as conn:
        count = conn.execute(
            "SELECT count(*) FROM audit_logs WHERE resource = %s", (resource,)
        ).fetchone()[0]
        assert count == 1

        ok, broken_id, msg = verify_chain(conn)
    assert ok, f"verify_chain failed after insert: {msg} (broken={broken_id})"