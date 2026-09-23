"""
Automated response engine (issue #25, master plan §13.4).

Maps risk tiers to mitigation responses:
- MEDIUM   -> Throttle per-agent rate limit
- HIGH     -> Suspend agent (fail-closed)
- CRITICAL -> Revoke agent identity / credentials
- ALERT    -> Log incident for human operator review
"""

from collections import deque
from datetime import datetime, timezone
from enum import Enum
import logging
import threading
from typing import Any, Dict, List, Optional
from uuid import UUID
from pydantic import BaseModel, Field

from shared.schemas.event import ActionEvent
from src.scoring.engine import RiskAssessment, RiskTier
from src.response.prutl_client import PrutlAdminClient

logger = logging.getLogger("kalki.response")


class ResponseActionType(str, Enum):
    NONE = "none"
    THROTTLE = "throttle"
    SUSPEND = "suspend"
    REVOKE = "revoke"
    ALERT = "alert"


class ResponseRecord(BaseModel):
    """Log record of a triggered automated response."""
    agent_id: UUID
    action_type: ResponseActionType
    risk_tier: RiskTier
    risk_score: float
    reason: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: str = Field(default="executed")
    details: Dict[str, Any] = Field(default_factory=dict)


class ResponseEngine:
    """Dispatches automated enforcement actions based on risk tier."""

    def __init__(
        self,
        admin_client: Optional[PrutlAdminClient] = None,
        max_history: int = 1000,
    ) -> None:
        self.client = admin_client or PrutlAdminClient()
        self.history: deque[ResponseRecord] = deque(maxlen=max_history)
        # Thread-safe status tracking to prevent duplicate mitigation thrashing
        self._active_status: Dict[UUID, ResponseActionType] = {}
        self._lock = threading.Lock()

    def sync_status(self, agent_id: UUID, status: ResponseActionType) -> None:
        """Synchronizes status from external events or distributed store."""
        with self._lock:
            self._active_status[agent_id] = status

    def clear_agent(self, agent_id: UUID) -> None:
        """Clears mitigation status when an agent is reinstated."""
        with self._lock:
            self._active_status.pop(agent_id, None)

    def get_status(self, agent_id: UUID) -> ResponseActionType:
        with self._lock:
            return self._active_status.get(agent_id, ResponseActionType.NONE)

    async def evaluate_and_respond(
        self,
        event: ActionEvent,
        assessment: RiskAssessment,
    ) -> Optional[ResponseRecord]:
        """
        Evaluates risk tier and executes the appropriate PRUTL admin response.
        Returns a ResponseRecord describing the action taken, or None if no action required.
        """
        agent_id = event.agent_id
        tier = assessment.tier
        action_type = ResponseActionType.NONE
        details: Dict[str, Any] = {}

        current_status = self.get_status(agent_id)

        # Do not repeat suspend/revoke if already executed for this agent
        if current_status == ResponseActionType.REVOKE:
            return None
        if current_status == ResponseActionType.SUSPEND and tier in (RiskTier.MEDIUM, RiskTier.HIGH):
            return None

        try:
            if tier == RiskTier.CRITICAL:
                action_type = ResponseActionType.REVOKE
                details = await self.client.revoke(agent_id)
                self.sync_status(agent_id, ResponseActionType.REVOKE)

            elif tier == RiskTier.HIGH:
                action_type = ResponseActionType.SUSPEND
                details = await self.client.suspend(agent_id)
                self.sync_status(agent_id, ResponseActionType.SUSPEND)

            elif tier == RiskTier.MEDIUM:
                action_type = ResponseActionType.THROTTLE
                # Throttle to stricter RPM (e.g. 5 requests per minute)
                details = await self.client.throttle(agent_id, requests_per_minute=5)
                self.sync_status(agent_id, ResponseActionType.THROTTLE)

            else:
                return None

            safe_details = details if isinstance(details, dict) else {"raw_response": str(details)}
            record = ResponseRecord(
                agent_id=agent_id,
                action_type=action_type,
                risk_tier=tier,
                risk_score=assessment.total_score,
                reason=assessment.primary_reason,
                status="success",
                details=safe_details,
            )
            self.history.append(record)
            logger.info("Executed mitigation: %s for agent %s", action_type.value, agent_id)
            return record

        except Exception as exc:
            logger.error("Failed to execute response %s for agent %s: %s", action_type.value, agent_id, exc)
            record = ResponseRecord(
                agent_id=agent_id,
                action_type=action_type,
                risk_tier=tier,
                risk_score=assessment.total_score,
                reason=f"Failed to execute {action_type.value}: {exc}",
                status="failed",
                details={"error": str(exc)},
            )
            self.history.append(record)
            return record
