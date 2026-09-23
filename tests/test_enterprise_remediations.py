"""
Automated verification tests for Enterprise Audit Remediations (ENTERPRISE_AUDIT_REPORT.md).

Covers:
- [P0-SEC-01] PolicyIQ Path Traversal & LFI Sanitization
- [P0-SEC-02] PolicyIQ Administrative Authentication (X-Admin-Key)
- [P1-SEC-03] Asymmetric Ed25519 (EdDSA) JWT Issuance & Public Key Verification
- [P1-SEC-04] Replay Attack Guard & Clock Skew Window
- [P0-PERF-01] Database Connection Pooling & Re-use
- [P1-CONC-03] Rate Limit Override In-Memory Caching & Lock Safety
- [P1-PERF-02] Communication Graph Sliding-Window Edge Pruning & Capacity Bounding
- [P1-PERF-03] JetStream DLQ Routing on Poison Pill Delivery
- [P0-CONC-01] KALKI ResponseEngine Bounded History & Status Synchronization
"""

import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import HTTPException
from fastapi.testclient import TestClient

# Path configuration
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "prutl" / "src"))
sys.path.insert(0, str(REPO_ROOT / "kalki"))
sys.path.insert(0, str(REPO_ROOT / "policyiq" / "src"))


# ===========================================================================
# 1. PolicyIQ Path Traversal & LFI Tests [P0-SEC-01]
# ===========================================================================

def test_policyiq_path_traversal_blocked(tmp_path):
    from policyiq.src.main import _validate_document_path

    # Traversal token in path
    with pytest.raises(HTTPException) as exc:
        _validate_document_path("../../etc/passwd")
    assert exc.value.status_code == 400
    assert "traversal" in exc.value.detail.lower()

    # Disallowed file extension (.py or .env)
    py_file = tmp_path / "script.py"
    py_file.write_text("print(1)")
    with pytest.raises(HTTPException) as exc:
        _validate_document_path(str(py_file))
    assert exc.value.status_code == 400
    assert "unsupported" in exc.value.detail.lower()

    # Dot-file / hidden file access (.env)
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=123")
    with pytest.raises(HTTPException) as exc:
        _validate_document_path(str(env_file))
    assert exc.value.status_code in (400, 403)

    # Valid document passes
    html_file = tmp_path / "policy.html"
    html_file.write_text("<html><body>All agents shall require approval.</body></html>")
    validated = _validate_document_path(str(html_file))
    assert validated.resolve() == html_file.resolve()


# ===========================================================================
# 2. PolicyIQ Admin API Key Authentication [P0-SEC-02]
# ===========================================================================

def test_policyiq_admin_auth(monkeypatch):
    from policyiq.src.main import _require_admin_key

    # When no admin key configured, passes silently
    monkeypatch.delenv("POLICYIQ_ADMIN_API_KEY", raising=False)
    _require_admin_key(None)

    # When key configured, missing or invalid key raises 401
    monkeypatch.setenv("POLICYIQ_ADMIN_API_KEY", "super-secret-admin-key")
    with pytest.raises(HTTPException) as exc:
        _require_admin_key(None)
    assert exc.value.status_code == 401

    with pytest.raises(HTTPException) as exc:
        _require_admin_key("wrong-key")
    assert exc.value.status_code == 401

    # Valid key passes
    _require_admin_key("super-secret-admin-key")


# ===========================================================================
# 3. Asymmetric Ed25519 JWT Issuance & Verification [P1-SEC-03]
# ===========================================================================

def test_asymmetric_ed25519_jwt_verification(monkeypatch):
    from auth.jwt import (
        ASYM_JWT_ALGORITHM,
        TokenRequest,
        issue_asymmetric_token,
        verify_token,
    )
    from identity.models import AgentRecord, AgentStatus

    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    sk_hex = sk.private_bytes_raw().hex()
    pk_hex = pk.public_bytes_raw().hex()

    agent_sk = Ed25519PrivateKey.generate()
    agent_pk = agent_sk.public_key()
    agent_id = uuid4()

    monkeypatch.setenv("PRUTL_JWT_ASYM_SIGNING_KEY_HEX", sk_hex)
    monkeypatch.setenv("PRUTL_JWT_ASYM_PUBLIC_KEY_HEX", pk_hex)

    # Mock agent lookup
    fake_agent = AgentRecord(
        agent_id=agent_id,
        role="reviewer",
        public_key=agent_pk.public_bytes_raw().hex(),
        status=AgentStatus.ACTIVE,
        registered_at=datetime.now(timezone.utc),
    )
    monkeypatch.setattr("auth.jwt._lookup_agent", lambda aid: fake_agent)

    # Mock DB challenge record
    class FakeCursor:
        def fetchone(self):
            return (datetime.now(timezone.utc) + timedelta(minutes=5),)

    class FakeConn:
        def execute(self, *args, **kwargs):
            return FakeCursor()
        def commit(self):
            pass
        def rollback(self):
            pass
        def close(self):
            pass

    from contextlib import contextmanager

    @contextmanager
    def fake_conn_ctx():
        yield FakeConn()

    monkeypatch.setattr("auth.jwt._connection", fake_conn_ctx)

    # Sign challenge
    challenge = "prutl-auth-v1:testchallenge123"
    sig = agent_sk.sign(challenge.encode("utf-8")).hex()

    req = TokenRequest(
        agent_id=agent_id,
        challenge=challenge,
        signature=sig,
    )

    token_resp = issue_asymmetric_token(req)
    assert token_resp.token is not None

    # Verify asymmetric token using PRUTL public key
    verified = verify_token(token_resp.token)
    assert verified.sub == agent_id
    assert verified.role == "reviewer"


# ===========================================================================
# 4. Replay Guard Tests [P1-SEC-04]
# ===========================================================================

def test_replay_guard_protection():
    from gateway.replay import ReplayGuard

    guard = ReplayGuard(max_skew_seconds=60.0)

    # Valid timestamp and nonce passes
    now = time.time()
    nonce = str(uuid4())
    guard.validate(now, nonce)

    # Replay identical nonce -> 409 Conflict
    with pytest.raises(HTTPException) as exc:
        guard.validate(now, nonce)
    assert exc.value.status_code == 409
    assert "replay" in exc.value.detail.lower()

    # Clock skew > 60s -> 401 Unauthorized
    skewed_ts = now - 120.0
    with pytest.raises(HTTPException) as exc:
        guard.validate(skewed_ts, str(uuid4()))
    assert exc.value.status_code == 401
    assert "clock skew" in exc.value.detail.lower()


# ===========================================================================
# 5. Database Connection Pooling [P0-PERF-01]
# ===========================================================================

def test_connection_pooling(monkeypatch):
    from identity.db import SimpleConnectionPool, PooledConnectionWrapper

    monkeypatch.setenv("PRUTL_APP_USER", "prutl_app")
    monkeypatch.setenv("PRUTL_APP_PASSWORD", "secret")

    # Mock psycopg connect
    mock_raw_conn = MagicMock()
    mock_raw_conn.closed = False

    with patch("psycopg.connect", return_value=mock_raw_conn) as mock_connect:
        pool = SimpleConnectionPool(min_size=2, max_size=5, timeout=1.0)
        
        # Borrow connection
        conn1 = pool.get_connection()
        assert mock_connect.call_count == 1

        # Release connection back
        pool.release_connection(conn1)
        mock_raw_conn.rollback.assert_called_once()

        # Re-borrow: should reuse from pool without calling psycopg.connect again
        conn2 = pool.get_connection()
        assert mock_connect.call_count == 1
        assert conn2 == conn1

        # PooledConnectionWrapper automatically releases on close()
        wrapper = PooledConnectionWrapper(conn2, pool)
        wrapper.close()

        # Re-borrow again from pool
        conn3 = pool.get_connection()
        assert mock_connect.call_count == 1
        assert conn3 == conn1

        pool.close()


# ===========================================================================
# 6. Rate Limit Override In-Memory Caching [P1-CONC-03]
# ===========================================================================

def test_rate_limit_override_caching(monkeypatch):
    import ratelimit
    from ratelimit import get_override, set_override, limiter

    limiter.reset()
    agent_id = uuid4()
    key = str(agent_id)

    db_call_count = 0

    class FakeCursor:
        def fetchone(self):
            return (120,)

    class FakeConn:
        def execute(self, *args, **kwargs):
            nonlocal db_call_count
            db_call_count += 1
            return FakeCursor()
        def commit(self):
            pass
        def close(self):
            pass

    monkeypatch.setattr("identity.db.connect", lambda: FakeConn())

    # First call queries DB
    rpm1 = get_override(agent_id)
    assert rpm1 == 120
    assert db_call_count == 1

    # Second call should be served from memory cache (0 additional DB calls)
    rpm2 = get_override(agent_id)
    assert rpm2 == 120
    assert db_call_count == 1

    # set_override updates cache immediately
    set_override(agent_id, 240)
    rpm3 = get_override(agent_id)
    assert rpm3 == 240


# ===========================================================================
# 7. Communication Graph Sliding-Window Pruning [P1-PERF-02]
# ===========================================================================

def test_communication_graph_pruning():
    from src.baseline.graph import CommunicationGraph
    from shared.schemas.event import ActionEvent

    graph = CommunicationGraph(retention_seconds=60, max_edges=10)
    base_time = datetime(2026, 9, 15, 12, 0, 0, tzinfo=timezone.utc)

    # Record 5 events 2 hours ago
    old_time = base_time - timedelta(hours=2)
    for i in range(5):
        event = ActionEvent(
            event_id=uuid4(),
            agent_id=uuid4(),
            resource=f"resource/old_{i}",
            action="read",
            decision="allow",
            timestamp=old_time,
        )
        graph.record_event(event)

    assert graph.graph.number_of_edges() == 5

    # Record 2 recent events at current time
    for i in range(2):
        event = ActionEvent(
            event_id=uuid4(),
            agent_id=uuid4(),
            resource=f"resource/new_{i}",
            action="write",
            decision="allow",
            timestamp=base_time,
        )
        graph.record_event(event)

    # Pruning with cutoff at base_time should evict the 5 old edges
    pruned = graph.prune_stale_edges(cutoff_seconds=60, current_time=base_time)
    assert pruned == 5
    assert graph.graph.number_of_edges() == 2


# ===========================================================================
# 8. JetStream Poison Pill DLQ Routing [P1-PERF-03]
# ===========================================================================

@pytest.mark.asyncio
async def test_jetstream_dlq_routing():
    from src.consumer.jetstream import JetStreamConsumer

    consumer = JetStreamConsumer(max_deliver=3)
    consumer._js = AsyncMock()

    # Mock a poison pill message with invalid JSON
    class FakeMetadata:
        num_delivered = 3

    fake_msg = AsyncMock()
    fake_msg.data = b"INVALID_POISON_PILL_JSON"
    fake_msg.metadata = FakeMetadata()

    await consumer._message_handler(fake_msg)

    # Should publish to DLQ and ACK original
    consumer._js.publish.assert_called_once_with("prutl.decisions.dlq", b"INVALID_POISON_PILL_JSON")
    fake_msg.ack.assert_called_once()


# ===========================================================================
# 9. KALKI ResponseEngine Bounded History & Status Sync [P0-CONC-01]
# ===========================================================================

def test_response_engine_bounded_history():
    from src.response.engine import ResponseEngine, ResponseRecord, ResponseActionType
    from src.scoring.engine import RiskTier

    engine = ResponseEngine(max_history=5)
    agent_id = uuid4()

    # Append 10 records
    for i in range(10):
        rec = ResponseRecord(
            agent_id=agent_id,
            action_type=ResponseActionType.THROTTLE,
            risk_tier=RiskTier.MEDIUM,
            risk_score=50.0,
            reason=f"Test violation {i}",
        )
        engine.history.append(rec)

    # History must stay bounded at max_history (5)
    assert len(engine.history) == 5
    assert engine.history[-1].reason == "Test violation 9"

    # Test status sync & clearing
    engine.sync_status(agent_id, ResponseActionType.SUSPEND)
    assert engine.get_status(agent_id) == ResponseActionType.SUSPEND

    engine.clear_agent(agent_id)
    assert engine.get_status(agent_id) == ResponseActionType.NONE
