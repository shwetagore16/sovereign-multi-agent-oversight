"""
Risk scoring engine (issue #24, master plan §13.3).

Computes a deterministic, transparent weighted risk score from 0 to 100
across all active detectors. Categorizes risk into Low, Medium, High, or Critical
and preserves a full audit trail of signal contributions.
"""

from enum import Enum
from typing import Dict, List
from pydantic import BaseModel, Field

from src.config import settings, DetectorWeights
from src.detectors.base import DetectionSignal


class RiskTier(str, Enum):
    """Deterministic risk classification tiers (master plan §13.3)."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SignalContribution(BaseModel):
    """Transparent record of an individual signal's contribution to the score."""
    signal_name: str
    triggered: bool
    magnitude: float
    weight: float
    contribution: float
    reason: str


class RiskAssessment(BaseModel):
    """Output of the risk evaluation for an event."""
    total_score: float = Field(..., description="Risk score from 0.0 to 100.0")
    tier: RiskTier = Field(..., description="Categorical risk tier: low, medium, high, critical")
    contributions: List[SignalContribution] = Field(
        default_factory=list,
        description="Full breakdown of (signal, magnitude, weight, contribution)",
    )
    fired_signals_count: int = Field(default=0)
    primary_reason: str = Field(default="", description="Summary explanation of the risk score")


class RiskScoringEngine:
    """Evaluates detector signals and calculates deterministic risk score."""

    def __init__(self, weights: DetectorWeights | None = None) -> None:
        self.weights = weights or settings.weights
        self._weight_map: Dict[str, float] = {
            "policy_violation": self.weights.policy_violation,
            "rate_threshold": self.weights.rate_threshold,
            "diversity_drift": self.weights.diversity_drift,
            "sequence_anomaly": self.weights.sequence_anomaly,
            "collusion_graph": self.weights.collusion_graph,
        }

    def score(self, signals: List[DetectionSignal]) -> RiskAssessment:
        """
        Computes the weighted sum:
            raw_score = Σ (signal_weight_i × signal_magnitude_i)
        Clamps to [0.0, 100.0] and assigns tier.
        """
        contributions: List[SignalContribution] = []
        raw_score = 0.0
        fired_reasons: List[str] = []

        for sig in signals:
            weight = self._weight_map.get(sig.detector_name, 20.0)
            if sig.triggered and sig.magnitude > 0:
                contribution = weight * sig.magnitude
                raw_score += contribution
                fired_reasons.append(f"{sig.detector_name} (+{contribution:.1f})")
            else:
                contribution = 0.0

            contributions.append(
                SignalContribution(
                    signal_name=sig.detector_name,
                    triggered=sig.triggered,
                    magnitude=round(sig.magnitude, 3),
                    weight=weight,
                    contribution=round(contribution, 2),
                    reason=sig.reason,
                )
            )

        # Scale and clamp score to 0 - 100
        final_score = min(100.0, max(0.0, round(raw_score, 2)))

        # Categorize tier based on configured thresholds
        tiers = settings.tiers
        if final_score < tiers.low_max:
            tier = RiskTier.LOW
        elif final_score < tiers.medium_max:
            tier = RiskTier.MEDIUM
        elif final_score < tiers.high_max:
            tier = RiskTier.HIGH
        else:
            tier = RiskTier.CRITICAL

        summary = (
            f"Risk score {final_score:.1f} ({tier.value.upper()}): "
            + (", ".join(fired_reasons) if fired_reasons else "Normal behavior")
        )

        return RiskAssessment(
            total_score=final_score,
            tier=tier,
            contributions=contributions,
            fired_signals_count=len(fired_reasons),
            primary_reason=summary,
        )
