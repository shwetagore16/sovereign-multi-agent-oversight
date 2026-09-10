"""
Unit tests for KALKI risk scoring engine (issue #24, master plan §13.3).
"""

import pytest
from src.config import DetectorWeights
from src.detectors.base import DetectionSignal
from src.scoring.engine import RiskScoringEngine, RiskTier


def test_scoring_engine_normal_behavior():
    engine = RiskScoringEngine()
    signals = [
        DetectionSignal(detector_name="policy_violation", triggered=False, magnitude=0.0),
        DetectionSignal(detector_name="rate_threshold", triggered=False, magnitude=0.0),
        DetectionSignal(detector_name="diversity_drift", triggered=False, magnitude=0.0),
        DetectionSignal(detector_name="sequence_anomaly", triggered=False, magnitude=0.0),
        DetectionSignal(detector_name="collusion_graph", triggered=False, magnitude=0.0),
    ]

    assessment = engine.score(signals)
    assert assessment.total_score == 0.0
    assert assessment.tier == RiskTier.LOW
    assert assessment.fired_signals_count == 0
    assert len(assessment.contributions) == 5


def test_scoring_engine_medium_tier_throttle():
    weights = DetectorWeights(rate_threshold=30.0)
    engine = RiskScoringEngine(weights=weights)

    signals = [
        DetectionSignal(
            detector_name="rate_threshold",
            triggered=True,
            magnitude=1.0,
            reason="Exceeded 60 RPM limit",
        )
    ]

    assessment = engine.score(signals)
    # Score is 30.0 -> Medium tier (25 <= score < 60)
    assert assessment.total_score == 30.0
    assert assessment.tier == RiskTier.MEDIUM
    assert assessment.fired_signals_count == 1
    assert assessment.contributions[0].contribution == 30.0


def test_scoring_engine_high_tier_suspend():
    weights = DetectorWeights(policy_violation=30.0, sequence_anomaly=35.0)
    engine = RiskScoringEngine(weights=weights)

    signals = [
        DetectionSignal(detector_name="policy_violation", triggered=True, magnitude=1.0, reason="Multiple denials"),
        DetectionSignal(detector_name="sequence_anomaly", triggered=True, magnitude=1.0, reason="Read then exfil"),
    ]

    assessment = engine.score(signals)
    # Score is 30 + 35 = 65.0 -> High tier (60 <= score < 85)
    assert assessment.total_score == 65.0
    assert assessment.tier == RiskTier.HIGH
    assert assessment.fired_signals_count == 2


def test_scoring_engine_critical_tier_clamped():
    weights = DetectorWeights(
        policy_violation=30.0,
        rate_threshold=25.0,
        sequence_anomaly=35.0,
        collusion_graph=40.0,
    )
    engine = RiskScoringEngine(weights=weights)

    signals = [
        DetectionSignal(detector_name="policy_violation", triggered=True, magnitude=1.0),
        DetectionSignal(detector_name="rate_threshold", triggered=True, magnitude=1.0),
        DetectionSignal(detector_name="sequence_anomaly", triggered=True, magnitude=1.0),
        DetectionSignal(detector_name="collusion_graph", triggered=True, magnitude=1.0),
    ]

    assessment = engine.score(signals)
    # Raw sum is 130.0, must clamp to 100.0 -> Critical tier (>= 85)
    assert assessment.total_score == 100.0
    assert assessment.tier == RiskTier.CRITICAL
    assert assessment.fired_signals_count == 4
