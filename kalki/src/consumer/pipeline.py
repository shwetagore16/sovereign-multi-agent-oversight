"""
Telemetry processing pipeline (issue #20, #21, #24, #25, master plan §13).

Wires together the telemetry ingestion, baseline tracker, communication graph,
detection suite, risk scoring engine, explainability engine, and response engine.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from typing import List, Optional

from shared.schemas.event import ActionEvent
from src.baseline.tracker import BaselineTracker
from src.baseline.graph import CommunicationGraph
from src.detectors.base import BaseDetector, DetectionSignal
from src.detectors.violation_counter import PolicyViolationDetector
from src.detectors.rate_threshold import RateThresholdDetector
from src.detectors.diversity_drift import DiversityDriftDetector
from src.detectors.sequence_anomaly import SequenceAnomalyDetector
from src.detectors.collusion_graph import CollusionGraphDetector
from src.scoring.engine import RiskAssessment, RiskScoringEngine, RiskTier
from src.scoring.explain import ExplainabilityEngine
from src.response.engine import ResponseEngine, ResponseRecord

logger = logging.getLogger("kalki.pipeline")


@dataclass
class PipelineResult:
    """Consolidated result of processing a single action event through KALKI."""
    event: ActionEvent
    signals: List[DetectionSignal]
    assessment: RiskAssessment
    explanation: str
    response: Optional[ResponseRecord]
    processed_at: datetime


class TelemetryPipeline:
    """Core processing pipeline for KALKI."""

    def __init__(
        self,
        tracker: Optional[BaselineTracker] = None,
        graph: Optional[CommunicationGraph] = None,
        scoring_engine: Optional[RiskScoringEngine] = None,
        explain_engine: Optional[ExplainabilityEngine] = None,
        response_engine: Optional[ResponseEngine] = None,
        detectors: Optional[List[BaseDetector]] = None,
    ) -> None:
        self.tracker = tracker or BaselineTracker()
        self.graph = graph or CommunicationGraph()
        self.scoring_engine = scoring_engine or RiskScoringEngine()
        self.explain_engine = explain_engine or ExplainabilityEngine()
        self.response_engine = response_engine or ResponseEngine()

        self.detectors: List[BaseDetector] = detectors or [
            PolicyViolationDetector(),
            RateThresholdDetector(),
            DiversityDriftDetector(),
            SequenceAnomalyDetector(),
            CollusionGraphDetector(),
        ]
        self.processed_count: int = 0
        self.anomaly_count: int = 0

    async def process_event(self, event: ActionEvent) -> PipelineResult:
        """
        Executes the full KALKI oversight pipeline on an inbound ActionEvent:
        1. Update communication graph
        2. Update agent baseline sliding window
        3. Evaluate all detectors
        4. Calculate deterministic weighted risk score
        5. Generate explainability payload
        6. Execute automated response if thresholds are met
        """
        # 1. Update Graph
        self.graph.record_event(event)

        # 2. Update Baseline
        baseline = self.tracker.record_event(event)

        # 3. Evaluate Detectors
        signals: List[DetectionSignal] = []
        for detector in self.detectors:
            try:
                sig = detector.detect(event, baseline, self.graph)
                signals.append(sig)
            except Exception as exc:
                logger.error("Detector %s raised error: %s", detector.name, exc)
                signals.append(
                    DetectionSignal(
                        detector_name=detector.name,
                        triggered=False,
                        magnitude=0.0,
                        reason=f"Error in detector: {exc}",
                    )
                )

        # 4. Score Risk
        assessment = self.scoring_engine.score(signals)

        # 5. Explainability
        explanation = await self.explain_engine.narrate(assessment)

        # 6. Response Actions (throttle, suspend, revoke)
        response_record = None
        if assessment.tier != RiskTier.LOW:
            response_record = await self.response_engine.evaluate_and_respond(event, assessment)

        result = PipelineResult(
            event=event,
            signals=signals,
            assessment=assessment,
            explanation=explanation,
            response=response_record,
            processed_at=datetime.now(timezone.utc),
        )

        self.processed_count += 1
        if assessment.tier in (RiskTier.HIGH, RiskTier.CRITICAL):
            self.anomaly_count += 1
            logger.warning(
                "ANOMALY DETECTED for agent %s: Score %0.1f (%s) - %s",
                event.agent_id,
                assessment.total_score,
                assessment.tier.value.upper(),
                explanation,
            )

        return result
