"""
Statistical resource-diversity drift detector (issue #23, master plan §13.2).

Detects behavioral drift where an agent suddenly accesses resources outside its
historical baseline pattern using a rolling z-score.
"""

from shared.schemas.event import ActionEvent
from src.baseline.tracker import AgentBaseline
from src.baseline.graph import CommunicationGraph
from src.config import settings
from src.detectors.base import BaseDetector, DetectionSignal


class DiversityDriftDetector(BaseDetector):
    """Statistical detector measuring resource diversity anomaly via rolling z-score."""

    def __init__(
        self,
        z_threshold: float | None = None,
        window_seconds: int = 120,
    ) -> None:
        self.z_threshold = z_threshold or settings.thresholds.z_score_threshold
        self.window_seconds = window_seconds

    @property
    def name(self) -> str:
        return "diversity_drift"

    def detect(
        self,
        event: ActionEvent,
        baseline: AgentBaseline,
        graph: CommunicationGraph,
    ) -> DetectionSignal:
        z_score = baseline.get_resource_diversity_zscore(event.timestamp, self.window_seconds)

        if z_score >= self.z_threshold:
            magnitude = min(1.0, z_score / (self.z_threshold * 2))
            distinct_count = len(baseline.get_distinct_resources(event.timestamp, self.window_seconds))
            return DetectionSignal(
                detector_name=self.name,
                triggered=True,
                magnitude=magnitude,
                reason=(
                    f"Resource diversity z-score {z_score:.2f} exceeds threshold "
                    f"{self.z_threshold:.1f} (accessed {distinct_count} distinct resources)"
                ),
                details={
                    "z_score": round(z_score, 2),
                    "z_threshold": self.z_threshold,
                    "distinct_resources_count": distinct_count,
                    "window_seconds": self.window_seconds,
                },
            )

        return DetectionSignal(
            detector_name=self.name,
            triggered=False,
            magnitude=0.0,
            reason="Resource diversity within historical statistical limits",
            details={
                "z_score": round(z_score, 2),
                "z_threshold": self.z_threshold,
            },
        )
