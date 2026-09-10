"""
Unit tests for KALKI baseline engine and communication graph (issue #21).
"""

from datetime import datetime, timedelta, timezone
from uuid import uuid4
import pytest

from shared.schemas.event import ActionEvent, Decision
from src.baseline.tracker import BaselineTracker, AgentBaseline
from src.baseline.graph import CommunicationGraph


def test_baseline_sliding_window_and_denials():
    tracker = BaselineTracker(default_window_seconds=60)
    agent_id = uuid4()
    now = datetime.now(timezone.utc)

    # 1. Add 2 allowed events
    e1 = ActionEvent(
        agent_id=agent_id,
        resource="documents/public",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=30),
    )
    e2 = ActionEvent(
        agent_id=agent_id,
        resource="documents/public",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=20),
    )
    tracker.record_event(e1)
    tracker.record_event(e2)

    baseline = tracker.get_or_create(agent_id)
    assert baseline.get_denial_count(now, window_seconds=60) == 0
    assert len(baseline.get_events_in_window(now, window_seconds=60)) == 2

    # 2. Add 3 denials
    for i in range(3):
        e_deny = ActionEvent(
            agent_id=agent_id,
            resource=f"documents/restricted_{i}",
            action="write",
            decision=Decision.DENY,
            timestamp=now - timedelta(seconds=10 - i),
        )
        tracker.record_event(e_deny)

    assert baseline.get_denial_count(now, window_seconds=60) == 3

    # 3. Test window cutoff (events older than 60s should be excluded)
    old_event = ActionEvent(
        agent_id=agent_id,
        resource="old_res",
        action="read",
        decision=Decision.DENY,
        timestamp=now - timedelta(seconds=70),
    )
    baseline.record_event(old_event)
    assert baseline.get_denial_count(now, window_seconds=60) == 3


def test_baseline_rate_calculation():
    agent_id = uuid4()
    baseline = AgentBaseline(agent_id, window_seconds=60)
    now = datetime.now(timezone.utc)

    # Inject 10 requests within a 30s window
    for i in range(10):
        baseline.record_event(
            ActionEvent(
                agent_id=agent_id,
                resource="api/data",
                action="query",
                decision=Decision.ALLOW,
                timestamp=now - timedelta(seconds=i * 2),
            )
        )

    rpm = baseline.get_rate_rpm(now, window_seconds=60)
    assert rpm == 10.0


def test_baseline_snapshot_and_restore():
    agent_id = uuid4()
    baseline = AgentBaseline(agent_id, window_seconds=120)
    baseline.rate_history.extend([10.0, 15.0, 20.0])
    baseline.diversity_history.extend([1.0, 2.0, 2.0])

    snap = baseline.snapshot()
    assert snap["agent_id"] == str(agent_id)
    assert snap["rate_history"] == [10.0, 15.0, 20.0]

    restored = AgentBaseline(agent_id, window_seconds=120)
    restored.restore(snap)
    assert list(restored.rate_history) == [10.0, 15.0, 20.0]


def test_communication_graph_two_hop_handoff():
    graph = CommunicationGraph()
    agent_a = uuid4()
    agent_b = uuid4()
    now = datetime.now(timezone.utc)

    # 1. Agent A reads sensitive database
    graph.record_event(
        ActionEvent(
            agent_id=agent_a,
            resource="database/sensitive_customers",
            action="read",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=20),
        )
    )

    # 2. Agent A messages Agent B (A2A)
    graph.record_event(
        ActionEvent(
            agent_id=agent_a,
            resource="agents/message_bus",
            action="message",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=10),
            target_agent_id=agent_b,
        )
    )

    # 3. Agent B attempts to export data
    event_export = ActionEvent(
        agent_id=agent_b,
        resource="tools/export_to_cloud",
        action="execute",
        decision=Decision.ALLOW,
        timestamp=now,
    )
    graph.record_event(event_export)

    findings = graph.detect_two_hop_handoff(event_export, window_seconds=30)
    assert len(findings) == 1
    assert findings[0]["source_agent"] == str(agent_a)
    assert findings[0]["intermediary_agent"] == str(agent_b)
    assert "sensitive_customers" in findings[0]["source_resource"]
    assert "export_to_cloud" in findings[0]["sink_resource"]
