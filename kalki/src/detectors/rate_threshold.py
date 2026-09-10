"""
Threshold-based rate monitor detector (issue #22, master plan §13.2).

Detects request volume spikes exceeding per-agent requests-per-minute limits.
"""

from shared.schemas.event import ActionEvent
from src.baseline.tracker import AgentBaseline
from src.baseline.graph import CommunicationGraph
from src.config import settings
from src.detectors.base import BaseDetector, DetectionSignal


class RateThresholdDetector(BaseDetector):
    """Flags agents exceeding request rate thresholds."""

    def __init__(
        self,
        window_seconds: int | None = None,
        rate_limit_rpm: int | None = None,
    ) -> None:
        self.window_seconds = window_seconds or settings.thresholds.rate_window_seconds
        self.rate_limit_rpm = rate_limit_rpm or settings.thresholds.rate_limit_rpm

    @property
    def name(self) -> str:
        return "rate_threshold"

    def detect(
        self,
        event: ActionEvent,
        baseline: AgentBaseline,
        graph: CommunicationGraph,
    ) -> DetectionSignal:
        current_rpm = baseline.get_rate_rpm(event.timestamp, self.window_seconds)

        if current_rpm > self.rate_limit_rpm:
            return DetectionSignal(
                detector_name=self.name,
                triggered=True,
                magnitude=1.0,
                reason=(
                    f"Agent request rate of {current_rpm:.1f} RPM exceeds configured "
                    f"threshold of {self.rate_limit_rpm} RPM"
                ),
                details={
                    "current_rpm": round(current_rpm, 2),
                    "limit_rpm": self.rate_limit_rpm,
                    "window_seconds": self.window_seconds,
                },
            )

        return DetectionSignal(
            detector_name=self.name,
            triggered=False,
            magnitude=0.0,
            reason="Request rate within normal volume envelope",
            details={
                "current_rpm": round(current_rpm, 2),
                "limit_rpm": self.rate_limit_rpm,
            },
        )
