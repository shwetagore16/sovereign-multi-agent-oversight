"""
Base detector interface and signal model (issue #22).

Every detector is an independently testable, explainable component returning
a typed DetectionSignal containing named, inspectable metrics.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict
from pydantic import BaseModel, Field

from shared.schemas.event import ActionEvent
from src.baseline.tracker import AgentBaseline
from src.baseline.graph import CommunicationGraph


class DetectionSignal(BaseModel):
    """Structured output from an individual detector."""
    detector_name: str = Field(..., description="Unique name of the detector (e.g., 'policy_violation')")
    triggered: bool = Field(default=False, description="Whether the detector fired")
    magnitude: float = Field(default=0.0, description="Normalized signal magnitude between 0.0 and 1.0")
    reason: str = Field(default="", description="Explainable description of why the signal fired")
    details: Dict[str, Any] = Field(default_factory=dict, description="Metric values, thresholds, and evidence")


class BaseDetector(ABC):
    """Abstract interface implemented by all KALKI detectors."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the detector."""
        pass

    @abstractmethod
    def detect(
        self,
        event: ActionEvent,
        baseline: AgentBaseline,
        graph: CommunicationGraph,
    ) -> DetectionSignal:
        """
        Evaluates the current event against agent baseline and communication graph.
        Returns a DetectionSignal indicating whether an anomaly was observed.
        """
        pass
