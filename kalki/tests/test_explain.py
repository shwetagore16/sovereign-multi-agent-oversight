"""
Unit tests for KALKI explainability engine (issue #26, master plan §13.5).
"""

import pytest
from src.scoring.engine import RiskAssessment, RiskTier, SignalContribution
from src.scoring.explain import ExplainabilityEngine


def test_structured_explanation_breakdown():
    engine = ExplainabilityEngine(enabled=False)

    contributions = [
        SignalContribution(
            signal_name="policy_violation",
            triggered=True,
            magnitude=1.0,
            weight=30.0,
            contribution=30.0,
            reason="3 policy denials in window",
        ),
        SignalContribution(
            signal_name="rate_threshold",
            triggered=False,
            magnitude=0.0,
            weight=25.0,
            contribution=0.0,
            reason="Normal rate",
        ),
    ]

    assessment = RiskAssessment(
        total_score=30.0,
        tier=RiskTier.MEDIUM,
        contributions=contributions,
        fired_signals_count=1,
        primary_reason="Risk score 30.0 (MEDIUM): policy_violation (+30.0)",
    )

    structured = engine.generate_structured_explanation(assessment)
    assert structured["risk_score"] == 30.0
    assert structured["risk_tier"] == "medium"
    assert structured["fired_signals_count"] == 1
    assert len(structured["breakdown"]) == 1
    assert structured["breakdown"][0]["signal"] == "policy_violation"
    assert structured["breakdown"][0]["contribution"] == 30.0


@pytest.mark.asyncio
async def test_narrate_fallback_when_llm_disabled():
    engine = ExplainabilityEngine(enabled=False)
    assessment = RiskAssessment(
        total_score=70.0,
        tier=RiskTier.HIGH,
        contributions=[],
        fired_signals_count=2,
        primary_reason="Risk score 70.0 (HIGH): sequence_anomaly (+35.0), policy_violation (+35.0)",
    )

    narrative = await engine.narrate(assessment)
    # Must immediately return deterministic primary_reason without calling external network
    assert narrative == assessment.primary_reason
