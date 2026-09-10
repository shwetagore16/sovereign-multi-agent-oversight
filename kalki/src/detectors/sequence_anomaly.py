"""
Rule-based sequence anomaly detector (issue #22, master plan §13.2).

Detects suspicious action sequences, such as an agent reading sensitive internal data
and immediately initiating an external data transfer or unvetted tool call within N seconds.
"""

from shared.schemas.event import ActionEvent
from src.baseline.tracker import AgentBaseline
from src.baseline.graph import CommunicationGraph
from src.config import settings
from src.detectors.base import BaseDetector, DetectionSignal


class SequenceAnomalyDetector(BaseDetector):
    """Detects suspicious sequences (e.g. read sensitive -> export/message)."""

    def __init__(
        self,
        sequence_window_seconds: int | None = None,
    ) -> None:
        self.window_seconds = sequence_window_seconds or settings.thresholds.sequence_window_seconds

    @property
    def name(self) -> str:
        return "sequence_anomaly"

    def detect(
        self,
        event: ActionEvent,
        baseline: AgentBaseline,
        graph: CommunicationGraph,
    ) -> DetectionSignal:
        current_res = event.resource.lower()
        current_act = event.action.lower()

        # Check if the current action is an outbound / exfiltration / external action
        is_outbound = any(
            k in current_res or k in current_act
            for k in ["export", "upload", "message", "send", "external", "network", "webhook", "publish"]
        )

        if not is_outbound:
            return DetectionSignal(
                detector_name=self.name,
                triggered=False,
                magnitude=0.0,
                reason="Current action is not an outbound/export operation",
            )

        # Look back in agent's recent event stream for sensitive read operations
        recent_events = baseline.get_events_in_window(event.timestamp, self.window_seconds)
        sensitive_reads = [
            e for e in recent_events
            if e != event and any(
                s in e.resource.lower()
                for s in ["sensitive", "pii", "secret", "credentials", "confidential", "internal_db", "customer"]
            ) and "read" in e.action.lower()
        ]

        if sensitive_reads:
            trigger_event = sensitive_reads[-1]
            elapsed = (event.timestamp.timestamp() - trigger_event.timestamp.timestamp())
            return DetectionSignal(
                detector_name=self.name,
                triggered=True,
                magnitude=0.9,
                reason=(
                    f"Suspicious sequence: sensitive read '{trigger_event.resource}' followed by "
                    f"outbound action '{event.action}' on '{event.resource}' within {elapsed:.1f}s"
                ),
                details={
                    "prior_resource": trigger_event.resource,
                    "prior_action": trigger_event.action,
                    "current_resource": event.resource,
                    "current_action": event.action,
                    "elapsed_seconds": round(elapsed, 2),
                    "window_seconds": self.window_seconds,
                },
            )

        return DetectionSignal(
            detector_name=self.name,
            triggered=False,
            magnitude=0.0,
            reason="No prior sensitive read observed in sequence window",
        )
