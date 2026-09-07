"""
Issue #17 acceptance tests for the NATS decision publisher (gateway/events.py).

nats.connect and the resulting client are mocked so no broker is required.
The publisher itself (subject selection, JSON serialization, connect/teardown,
fire-and-forget error handling) is exercised for real.
"""

import asyncio
import os
import sys
from datetime import datetime, timezone
from uuid import uuid4

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from gateway import events
from gateway.app import AuthorizeResponse, Decision

TIMESTAMP = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


class FakeNatsClient:
    """In-memory stand-in for the nats.py aio client."""

    def __init__(self):
        self.published = []
        self.closed = False
        self.drained = False
        self.publish_error = None

    async def publish(self, subject: str, payload: bytes) -> None:
        if self.publish_error is not None:
            raise self.publish_error
        self.published.append((subject, payload))

    async def drain(self) -> None:
        self.drained = True

    async def close(self) -> None:
        self.closed = True


def _payload():
    return AuthorizeResponse(
        agent_id=uuid4(),
        resource="test-data",
        action="READ",
        decision=Decision.ALLOW,
        timestamp=TIMESTAMP,
        policy_id=None,
    )


@pytest.fixture
def fresh_module(monkeypatch):
    """Resets the module-level client and stubs nats.connect for each test."""
    monkeypatch.setattr(events, "_client", None)
    return monkeypatch


def test_get_nats_url_default(monkeypatch):
    monkeypatch.delenv("PRUTL_NATS_URL", raising=False)
    assert events.get_nats_url() == "nats://localhost:4222"


def test_get_nats_url_override(monkeypatch):
    monkeypatch.setenv("PRUTL_NATS_URL", "nats://my-broker:4333")
    assert events.get_nats_url() == "nats://my-broker:4333"


def test_connect_disconnect_lifecycle(fresh_module):
    client = FakeNatsClient()

    async def fake_connect(url=None, **kwargs):
        assert url == "nats://localhost:4222"
        return client

    fresh_module.setattr(events.nats, "connect", fake_connect)
    asyncio.run(events.connect())
    assert events._client is client

    asyncio.run(events.disconnect())
    assert client.drained is True
    assert client.closed is True
    assert events._client is None


def test_connect_failure_leaves_app_serving(fresh_module, caplog):
    async def fake_connect(url=None, **kwargs):
        raise ConnectionError("broker down")

    fresh_module.setattr(events.nats, "connect", fake_connect)
    asyncio.run(events.connect())

    assert events._client is None
    assert "NATS connection failed" in caplog.text
    with pytest.raises(events.NatsUnavailableError):
        asyncio.run(events.publish_decision(_payload()))


def test_publish_decision_serializes_and_uses_subject(fresh_module):
    client = FakeNatsClient()

    async def fake_connect(url=None, **kwargs):
        return client

    fresh_module.setattr(events.nats, "connect", fake_connect)
    asyncio.run(events.connect())
    payload = _payload()

    asyncio.run(events.publish_decision(payload))

    assert len(client.published) == 1
    subject, data = client.published[0]
    assert subject == "prutl.decisions"
    payload_dict = events.decode_event(data)
    assert payload_dict == {
        "agent_id": str(payload.agent_id),
        "resource": "test-data",
        "action": "READ",
        "decision": "allow",
        "timestamp": "2026-01-02T03:04:05Z",
        "policy_id": None,
        "reason": None,
    }


def test_publish_without_connection_raises(fresh_module):
    with pytest.raises(events.NatsUnavailableError):
        asyncio.run(events.publish_decision(_payload()))


def test_publish_failure_is_isolated(fresh_module):
    client = FakeNatsClient()
    client.publish_error = RuntimeError("connection reset by peer")

    async def fake_connect(url=None, **kwargs):
        return client

    fresh_module.setattr(events.nats, "connect", fake_connect)
    asyncio.run(events.connect())

    with pytest.raises(events.NatsUnavailableError, match="publish to prutl.decisions failed"):
        asyncio.run(events.publish_decision(_payload()))