"""
Unit tests for automated response engine and PRUTL admin interactions (issue #25).
"""

from unittest.mock import AsyncMock
from uuid import uuid4
import pytest

from shared.schemas.event import ActionEvent, Decision
from src.scoring.engine import RiskAssessment, RiskTier
from src.response.engine import ResponseEngine, ResponseActionType


@pytest.mark.asyncio
async def test_response_engine_medium_triggers_throttle():
    mock_client = AsyncMock()
    mock_client.throttle.return_value = {"status": "throttled", "rpm": 5}

    engine = ResponseEngine(admin_client=mock_client)
    agent_id = uuid4()
    event = ActionEvent(
        agent_id=agent_id,
        resource="api/data",
        action="read",
        decision=Decision.ALLOW,
    )
    assessment = RiskAssessment(
        total_score=35.0,
        tier=RiskTier.MEDIUM,
        fired_signals_count=1,
        primary_reason="Rate anomaly detected",
    )

    record = await engine.evaluate_and_respond(event, assessment)

    assert record is not None
    assert record.action_type == ResponseActionType.THROTTLE
    assert record.agent_id == agent_id
    mock_client.throttle.assert_awaited_once_with(agent_id, requests_per_minute=5)


@pytest.mark.asyncio
async def test_response_engine_high_triggers_suspend():
    mock_client = AsyncMock()
    mock_client.suspend.return_value = {"status": "suspended"}

    engine = ResponseEngine(admin_client=mock_client)
    agent_id = uuid4()
    event = ActionEvent(
        agent_id=agent_id,
        resource="api/data",
        action="read",
        decision=Decision.ALLOW,
    )
    assessment = RiskAssessment(
        total_score=75.0,
        tier=RiskTier.HIGH,
        fired_signals_count=2,
        primary_reason="Suspicious sequence anomaly",
    )

    record = await engine.evaluate_and_respond(event, assessment)

    assert record is not None
    assert record.action_type == ResponseActionType.SUSPEND
    mock_client.suspend.assert_awaited_once_with(agent_id)


@pytest.mark.asyncio
async def test_response_engine_critical_triggers_revoke():
    mock_client = AsyncMock()
    mock_client.revoke.return_value = {"status": "revoked"}

    engine = ResponseEngine(admin_client=mock_client)
    agent_id = uuid4()
    event = ActionEvent(
        agent_id=agent_id,
        resource="api/data",
        action="read",
        decision=Decision.ALLOW,
    )
    assessment = RiskAssessment(
        total_score=95.0,
        tier=RiskTier.CRITICAL,
        fired_signals_count=3,
        primary_reason="Multi-agent collusion exfiltration",
    )

    record = await engine.evaluate_and_respond(event, assessment)

    assert record is not None
    assert record.action_type == ResponseActionType.REVOKE
    mock_client.revoke.assert_awaited_once_with(agent_id)


@pytest.mark.asyncio
async def test_response_engine_prevents_duplicate_revoke():
    mock_client = AsyncMock()
    mock_client.revoke.return_value = {"status": "revoked"}

    engine = ResponseEngine(admin_client=mock_client)
    agent_id = uuid4()
    event = ActionEvent(
        agent_id=agent_id,
        resource="api/data",
        action="read",
        decision=Decision.ALLOW,
    )
    assessment = RiskAssessment(
        total_score=95.0,
        tier=RiskTier.CRITICAL,
        fired_signals_count=3,
        primary_reason="Collusion",
    )

    # First trigger: calls revoke
    rec1 = await engine.evaluate_and_respond(event, assessment)
    assert rec1 is not None
    assert mock_client.revoke.call_count == 1

    # Second trigger on already revoked agent: no-op
    rec2 = await engine.evaluate_and_respond(event, assessment)
    assert rec2 is None
    assert mock_client.revoke.call_count == 1
