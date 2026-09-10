"""
Graph-based two-hop handoff collusion detector (issue #22, master plan §13.2).

Detects multi-agent collusion where Agent A accesses restricted internal data,
messages Agent B, and Agent B then exports the data or calls an external sink.
"""

from shared.schemas.event import ActionEvent
from src.baseline.tracker import AgentBaseline
from src.baseline.graph import CommunicationGraph
from src.config import settings
from src.detectors.base import BaseDetector, DetectionSignal


class CollusionGraphDetector(BaseDetector):
    """Detects multi-agent collusion handoffs across the communication graph."""

    def __init__(
        self,
        window_seconds: int | None = None,
    ) -> None:
        self.window_seconds = window_seconds or settings.thresholds.collusion_window_seconds

    @property
    def name(self) -> str:
        return "collusion_graph"

    def detect(
        self,
        event: ActionEvent,
        baseline: AgentBaseline,
        graph: CommunicationGraph,
    ) -> DetectionSignal:
        findings = graph.detect_two_hop_handoff(event, self.window_seconds)

        if findings:
            finding = findings[0]
            return DetectionSignal(
                detector_name=self.name,
                triggered=True,
                magnitude=1.0,
                reason=(
                    f"Two-hop collusion detected: Agent {finding['source_agent'][:8]} accessed "
                    f"'{finding['source_resource']}', messaged intermediary {finding['intermediary_agent'][:8]}, "
                    f"who attempted export to '{finding['sink_resource']}'"
                ),
                details={
                    "collusion_chain": finding,
                    "all_findings": findings,
                    "window_seconds": self.window_seconds,
                },
            )

        return DetectionSignal(
            detector_name=self.name,
            triggered=False,
            magnitude=0.0,
            reason="No multi-agent collusion graph patterns detected",
        )
