"""
Shared ActionEvent schema — the telemetry contract between PRUTL and KALKI (issue #2).

Every authorization decision evaluated by PRUTL is published as an ActionEvent to NATS
JetStream under `prutl.decisions`. KALKI consumes this stream to track baselines,
detect anomalies, calculate risk scores, and execute mitigation responses.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class Decision(str, Enum):
    """Evaluation outcome returned by PRUTL / OPA."""
    ALLOW = "allow"
    DENY = "deny"


class ActionEvent(BaseModel):
    """
    Telemetry event emitted by PRUTL for every action authorization request.
    Directly compatible with PRUTL's AuthorizeResponse payload.
    """

    model_config = ConfigDict(extra="ignore")

    agent_id: UUID = Field(..., description="Unique ID of the agent performing the action")
    resource: str = Field(..., description="Target resource or URI (e.g., 'db/customers', 'tools/export')")
    action: str = Field(..., description="Action attempted (e.g., 'read', 'write', 'message', 'execute')")
    decision: Decision = Field(..., description="Gateway decision: allow or deny")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the decision occurred",
    )
    policy_id: Optional[str] = Field(default=None, description="Matched OPA rule ID, if applicable")
    reason: Optional[str] = Field(default=None, description="Human-readable reason or denial explanation")
    context: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional execution context (e.g., recipient agent, session parameters)",
    )
    target_agent_id: Optional[UUID] = Field(
        default=None,
        description="Target agent ID if action is agent-to-agent communication",
    )
