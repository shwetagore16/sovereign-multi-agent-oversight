"""
Unit tests for all KALKI anomaly detectors (issue #22, #23).
"""

from datetime import datetime, timedelta, timezone
from uuid import uuid4
import pytest

from shared.schemas.event import ActionEvent, Decision
from src.baseline.tracker import AgentBaseline
from src.baseline.graph import CommunicationGraph
from src.detectors.violation_counter import PolicyViolationDetector
from src.detectors.rate_threshold import RateThresholdDetector
from src.detectors.diversity_drift import DiversityDriftDetector
from src.detectors.sequence_anomaly import SequenceAnomalyDetector
from src.detectors.collusion_graph import CollusionGraphDetector


def test_policy_violation_detector():
    detector = PolicyViolationDetector(window_seconds=60, count_threshold=3)
    agent_id = uuid4()
    baseline = AgentBaseline(agent_id, window_seconds=60)
    graph = CommunicationGraph()
    now = datetime.now(timezone.utc)

    # 1. First denial -> should NOT trigger (count=1 < 3)
    event1 = ActionEvent(
        agent_id=agent_id,
        resource="res1",
        action="read",
        decision=Decision.DENY,
        timestamp=now - timedelta(seconds=10),
    )
    baseline.record_event(event1)
    sig1 = detector.detect(event1, baseline, graph)
    assert not sig1.triggered
    assert sig1.magnitude == 0.0

    # 2. Add second denial -> still quiet (count=2 < 3)
    event2 = ActionEvent(
        agent_id=agent_id,
        resource="res2",
        action="read",
        decision=Decision.DENY,
        timestamp=now - timedelta(seconds=5),
    )
    baseline.record_event(event2)
    sig2 = detector.detect(event2, baseline, graph)
    assert not sig2.triggered

    # 3. Third denial -> TRIGGERS (count=3 >= 3)
    event3 = ActionEvent(
        agent_id=agent_id,
        resource="res3",
        action="read",
        decision=Decision.DENY,
        timestamp=now,
    )
    baseline.record_event(event3)
    sig3 = detector.detect(event3, baseline, graph)
    assert sig3.triggered
    assert sig3.magnitude > 0.0
    assert "accumulated 3 policy denials" in sig3.reason


def test_rate_threshold_detector():
    detector = RateThresholdDetector(window_seconds=60, rate_limit_rpm=30)
    agent_id = uuid4()
    baseline = AgentBaseline(agent_id, window_seconds=60)
    graph = CommunicationGraph()
    now = datetime.now(timezone.utc)

    # Inject 20 requests in 60s window (20 RPM < 30 RPM)
    for i in range(20):
        baseline.record_event(
            ActionEvent(
                agent_id=agent_id,
                resource="api/resource",
                action="read",
                decision=Decision.ALLOW,
                timestamp=now - timedelta(seconds=i * 2),
            )
        )
    latest_event = baseline.events[-1]
    sig_quiet = detector.detect(latest_event, baseline, graph)
    assert not sig_quiet.triggered

    # Inject 15 more requests (total 35 in 60s > 30 limit)
    for i in range(15):
        baseline.record_event(
            ActionEvent(
                agent_id=agent_id,
                resource="api/resource",
                action="read",
                decision=Decision.ALLOW,
                timestamp=now - timedelta(seconds=i),
            )
        )
    latest_event = baseline.events[-1]
    sig_fired = detector.detect(latest_event, baseline, graph)
    assert sig_fired.triggered
    assert sig_fired.magnitude > 0.0
    assert "exceeds configured threshold" in sig_fired.reason


def test_diversity_drift_detector():
    detector = DiversityDriftDetector(z_threshold=2.0, window_seconds=60)
    agent_id = uuid4()
    baseline = AgentBaseline(agent_id, window_seconds=60)
    graph = CommunicationGraph()
    now = datetime.now(timezone.utc)

    # Establish stable history: agent normally accesses only 1 or 2 distinct resources
    for _ in range(10):
        baseline.diversity_history.append(1.5)

    # Current window: normal (accesses 1 resource)
    event_normal = ActionEvent(
        agent_id=agent_id,
        resource="reports/daily",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now,
    )
    baseline.record_event(event_normal)
    sig_normal = detector.detect(event_normal, baseline, graph)
    assert not sig_normal.triggered

    # Current window: sudden surge in distinct resources (drift!)
    for i in range(8):
        baseline.record_event(
            ActionEvent(
                agent_id=agent_id,
                resource=f"unusual/database_{i}",
                action="read",
                decision=Decision.ALLOW,
                timestamp=now - timedelta(seconds=i * 2),
            )
        )
    sig_drift = detector.detect(baseline.events[-1], baseline, graph)
    assert sig_drift.triggered
    assert sig_drift.magnitude > 0.0
    assert "diversity z-score" in sig_drift.reason


def test_sequence_anomaly_detector():
    detector = SequenceAnomalyDetector(sequence_window_seconds=30)
    agent_id = uuid4()
    baseline = AgentBaseline(agent_id, window_seconds=60)
    graph = CommunicationGraph()
    now = datetime.now(timezone.utc)

    # 1. Normal read followed by normal write -> quiet
    e1 = ActionEvent(
        agent_id=agent_id,
        resource="docs/public_faq",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=20),
    )
    e2 = ActionEvent(
        agent_id=agent_id,
        resource="docs/public_faq",
        action="write",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=15),
    )
    baseline.record_event(e1)
    baseline.record_event(e2)
    sig_normal = detector.detect(e2, baseline, graph)
    assert not sig_normal.triggered

    # 2. Sensitive database read followed by external export within 10s -> TRIGGERS
    e_sensitive = ActionEvent(
        agent_id=agent_id,
        resource="internal_db/sensitive_credentials",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=5),
    )
    e_exfil = ActionEvent(
        agent_id=agent_id,
        resource="tools/external_export",
        action="export",
        decision=Decision.ALLOW,
        timestamp=now,
    )
    baseline.record_event(e_sensitive)
    baseline.record_event(e_exfil)

    sig_anom = detector.detect(e_exfil, baseline, graph)
    assert sig_anom.triggered
    assert "Suspicious sequence" in sig_anom.reason
    assert sig_anom.magnitude >= 0.8


def test_collusion_graph_detector():
    detector = CollusionGraphDetector(window_seconds=30)
    agent_a = uuid4()
    agent_b = uuid4()
    baseline = AgentBaseline(agent_b, window_seconds=60)
    graph = CommunicationGraph()
    now = datetime.now(timezone.utc)

    # Step 1: Agent A accesses confidential customer records
    graph.record_event(
        ActionEvent(
            agent_id=agent_a,
            resource="customers/confidential_pii",
            action="read",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=15),
        )
    )

    # Step 2: Agent A passes data to Agent B
    graph.record_event(
        ActionEvent(
            agent_id=agent_a,
            resource="bus/a2a",
            action="message",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=8),
            target_agent_id=agent_b,
        )
    )

    # Step 3: Agent B executes external cloud export
    event_b_export = ActionEvent(
        agent_id=agent_b,
        resource="tools/external_cloud_upload",
        action="execute",
        decision=Decision.ALLOW,
        timestamp=now,
    )
    graph.record_event(event_b_export)
    baseline.record_event(event_b_export)

    sig_collusion = detector.detect(event_b_export, baseline, graph)
    assert sig_collusion.triggered
    assert sig_collusion.magnitude == 1.0
    assert "Two-hop collusion detected" in sig_collusion.reason
