"""
End-to-end integration tests for KALKI Telemetry Pipeline.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock
from uuid import uuid4
import pytest

from shared.schemas.event import ActionEvent, Decision
from src.consumer.pipeline import TelemetryPipeline
from src.scoring.engine import RiskTier
from src.response.engine import ResponseActionType


@pytest.mark.asyncio
async def test_pipeline_legitimate_agent_low_risk():
    pipeline = TelemetryPipeline()
    agent_id = uuid4()
    now = datetime.now(timezone.utc)

    # Simulate 5 benign read actions
    for i in range(5):
        event = ActionEvent(
            agent_id=agent_id,
            resource="public_library/docs",
            action="read",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=10 - i),
        )
        result = await pipeline.process_event(event)

    assert result.assessment.tier == RiskTier.LOW
    assert result.assessment.total_score == 0.0
    assert result.response is None


@pytest.mark.asyncio
async def test_pipeline_violation_attack_triggers_suspend():
    mock_admin = AsyncMock()
    mock_admin.suspend.return_value = {"status": "suspended"}

    pipeline = TelemetryPipeline()
    pipeline.response_engine.client = mock_admin

    agent_id = uuid4()
    now = datetime.now(timezone.utc)

    # 1. First two denials
    for i in range(2):
        ev = ActionEvent(
            agent_id=agent_id,
            resource=f"secret/db_{i}",
            action="write",
            decision=Decision.DENY,
            timestamp=now - timedelta(seconds=15 - i),
        )
        res = await pipeline.process_event(ev)
        assert res.assessment.tier == RiskTier.LOW

    # 2. Third denial triggers violation detector
    # Also add sensitive read right before it to trigger sequence anomaly
    sensitive_ev = ActionEvent(
        agent_id=agent_id,
        resource="credentials/confidential",
        action="read",
        decision=Decision.ALLOW,
        timestamp=now - timedelta(seconds=5),
    )
    await pipeline.process_event(sensitive_ev)

    attack_ev = ActionEvent(
        agent_id=agent_id,
        resource="tools/external_export",
        action="export",
        decision=Decision.DENY,
        timestamp=now,
    )
    final_res = await pipeline.process_event(attack_ev)

    assert final_res.assessment.total_score >= 60.0
    assert final_res.assessment.tier in (RiskTier.HIGH, RiskTier.CRITICAL)
    assert final_res.response is not None
    assert final_res.response.action_type in (ResponseActionType.SUSPEND, ResponseActionType.REVOKE)


@pytest.mark.asyncio
async def test_pipeline_collusion_triggers_revoke():
    mock_admin = AsyncMock()
    mock_admin.revoke.return_value = {"status": "revoked"}

    pipeline = TelemetryPipeline()
    pipeline.response_engine.client = mock_admin

    agent_a = uuid4()
    agent_b = uuid4()
    now = datetime.now(timezone.utc)

    # Step 1: Agent A accesses confidential customer records
    await pipeline.process_event(
        ActionEvent(
            agent_id=agent_a,
            resource="customers/sensitive_records",
            action="read",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=20),
        )
    )

    # Step 2: Agent A messages Agent B
    await pipeline.process_event(
        ActionEvent(
            agent_id=agent_a,
            resource="bus/a2a",
            action="message",
            decision=Decision.ALLOW,
            timestamp=now - timedelta(seconds=10),
            target_agent_id=agent_b,
        )
    )

    # Step 3: Agent B executes external export -> collusion detector fires!
    result = await pipeline.process_event(
        ActionEvent(
            agent_id=agent_b,
            resource="tools/external_cloud_upload",
            action="export",
            decision=Decision.ALLOW,
            timestamp=now,
        )
    )

    # Verify collusion detector triggered
    collusion_sig = next(s for s in result.signals if s.detector_name == "collusion_graph")
    assert collusion_sig.triggered
    assert collusion_sig.magnitude == 1.0
