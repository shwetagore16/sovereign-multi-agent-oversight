"""
Rolling per-agent baseline engine (issue #21, master plan §13.1).

Maintains a sliding window of request rates, resource diversity, and action-type mix
in memory. Periodically provides snapshots to survive process restarts and supplies
statistical features to downstream detectors.
"""

from collections import defaultdict, deque
from datetime import datetime, timezone
import math
from typing import Any, Dict, List, Optional
from uuid import UUID

from shared.schemas.event import ActionEvent, Decision


class AgentBaseline:
    """Tracks historical and current sliding window metrics for a single agent."""

    def __init__(self, agent_id: UUID, window_seconds: int = 300) -> None:
        self.agent_id = agent_id
        self.window_seconds = window_seconds
        
        # Sliding window buffer of recent events: deque of (timestamp, ActionEvent)
        self.events: deque[ActionEvent] = deque()
        
        # Historical sample observations for rolling mean & variance
        self.rate_history: deque[float] = deque(maxlen=60)
        self.diversity_history: deque[float] = deque(maxlen=60)

    def _trim(self, now: datetime) -> None:
        """Removes events older than window_seconds from the deque."""
        cutoff_epoch = now.timestamp() - self.window_seconds
        while self.events and self.events[0].timestamp.timestamp() < cutoff_epoch:
            self.events.popleft()

    def record_event(self, event: ActionEvent) -> None:
        """Records a new event and maintains sliding window statistics."""
        self.events.append(event)
        self._trim(event.timestamp)

        # Periodically sample current rate & diversity to build historical baseline
        if len(self.events) % 5 == 0:
            rpm = self.get_rate_rpm(event.timestamp, window_seconds=60)
            self.rate_history.append(rpm)
            
            diversity = float(len(self.get_distinct_resources(event.timestamp, window_seconds=120)))
            self.diversity_history.append(diversity)

    def get_events_in_window(self, now: Optional[datetime] = None, window_seconds: Optional[int] = None) -> List[ActionEvent]:
        """Returns all events within window_seconds prior to `now`."""
        if now is None:
            now = datetime.now(timezone.utc)
        win = window_seconds or self.window_seconds
        cutoff = now.timestamp() - win
        return [e for e in self.events if e.timestamp.timestamp() >= cutoff]

    def get_denial_count(self, now: Optional[datetime] = None, window_seconds: int = 120) -> int:
        """Counts how many denied requests occurred in the last window_seconds."""
        events = self.get_events_in_window(now, window_seconds)
        return sum(1 for e in events if e.decision == Decision.DENY)

    def get_rate_rpm(self, now: Optional[datetime] = None, window_seconds: int = 60) -> float:
        """Calculates requests per minute over the given window."""
        if now is None:
            now = datetime.now(timezone.utc)
        events = self.get_events_in_window(now, window_seconds)
        count = len(events)
        if window_seconds <= 0:
            return 0.0
        return (count / window_seconds) * 60.0

    def get_distinct_resources(self, now: Optional[datetime] = None, window_seconds: int = 120) -> set[str]:
        """Returns the set of unique resources accessed in the window."""
        events = self.get_events_in_window(now, window_seconds)
        return {e.resource for e in events}

    def get_resource_diversity_zscore(self, now: Optional[datetime] = None, window_seconds: int = 120) -> float:
        """
        Calculates the z-score of distinct resource count in current window vs historical baseline.
        Returns 0.0 if not enough historical samples exist.
        """
        if len(self.diversity_history) < 5:
            return 0.0
        
        current_diversity = float(len(self.get_distinct_resources(now, window_seconds)))
        mean = sum(self.diversity_history) / len(self.diversity_history)
        variance = sum((x - mean) ** 2 for x in self.diversity_history) / len(self.diversity_history)
        std_dev = math.sqrt(variance)

        if std_dev < 1e-4:
            # If historical std_dev is negligible, any spike above baseline has high z-score
            return 3.0 if current_diversity > (mean + 2) else 0.0

        z_score = (current_diversity - mean) / std_dev
        return max(0.0, z_score)

    def snapshot(self) -> Dict[str, Any]:
        """Serializes current baseline state for persistence."""
        return {
            "agent_id": str(self.agent_id),
            "window_seconds": self.window_seconds,
            "event_count": len(self.events),
            "rate_history": list(self.rate_history),
            "diversity_history": list(self.diversity_history),
        }

    def restore(self, data: Dict[str, Any]) -> None:
        """Restores baseline history from serialized snapshot."""
        if "rate_history" in data:
            self.rate_history = deque(data["rate_history"], maxlen=60)
        if "diversity_history" in data:
            self.diversity_history = deque(data["diversity_history"], maxlen=60)


class BaselineTracker:
    """Manages baseline instances for all active agents."""

    def __init__(self, default_window_seconds: int = 300) -> None:
        self.default_window_seconds = default_window_seconds
        self.baselines: Dict[UUID, AgentBaseline] = {}

    def get_or_create(self, agent_id: UUID) -> AgentBaseline:
        """Retrieves the baseline tracker for an agent, creating one if not present."""
        if agent_id not in self.baselines:
            self.baselines[agent_id] = AgentBaseline(agent_id, self.default_window_seconds)
        return self.baselines[agent_id]

    def record_event(self, event: ActionEvent) -> AgentBaseline:
        """Records an event against the agent's baseline and returns the baseline instance."""
        baseline = self.get_or_create(event.agent_id)
        baseline.record_event(event)
        return baseline

    def reset(self) -> None:
        """Clears all in-memory baselines (useful for testing)."""
        self.baselines.clear()
