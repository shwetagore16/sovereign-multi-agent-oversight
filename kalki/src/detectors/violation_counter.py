"""
Rule-based policy violation counter detector (issue #22, master plan §13.2).

Detects bursts of denied requests from the same agent within a sliding time window.
"""

from shared.schemas.event import ActionEvent, Decision
from src.baseline.tracker import AgentBaseline
from src.baseline.graph import CommunicationGraph
from src.config import settings
from src.detectors.base import BaseDetector, DetectionSignal


class PolicyViolationDetector(BaseDetector):
    """Flags agents that accumulate policy denials within a rolling window."""

    def __init__(
        self,
        window_seconds: int | None = None,
        count_threshold: int | None = None,
    ) -> None:
        self.window_seconds = window_seconds or settings.thresholds.violation_window_seconds
        self.count_threshold = count_threshold or settings.thresholds.violation_count_trigger

    @property
    def name(self) -> str:
        return "policy_violation"

    def detect(
        self,
        event: ActionEvent,
        baseline: AgentBaseline,
        graph: CommunicationGraph,
    ) -> DetectionSignal:
        denial_count = baseline.get_denial_count(event.timestamp, self.window_seconds)

        if denial_count >= self.count_threshold:
            magnitude = min(1.0, denial_count / self.count_threshold)
            return DetectionSignal(
                detector_name=self.name,
                triggered=True,
                magnitude=magnitude,
                reason=(
                    f"Agent accumulated {denial_count} policy denials within "
                    f"{self.window_seconds}s (threshold: {self.count_threshold})"
                ),
                details={
                    "denial_count": denial_count,
                    "threshold": self.count_threshold,
                    "window_seconds": self.window_seconds,
                    "latest_decision": str(event.decision),
                    "policy_id": event.policy_id,
                },
            )

        return DetectionSignal(
            detector_name=self.name,
            triggered=False,
            magnitude=0.0,
            reason="Policy denial count within acceptable limits",
            details={
                "denial_count": denial_count,
                "threshold": self.count_threshold,
            },
        )
