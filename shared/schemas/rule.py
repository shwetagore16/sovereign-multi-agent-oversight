"""
Shared Rule schema — the single source of truth for what PolicyIQ outputs
and what PRUTL / KALKI consume (see File Structure & Setup doc, "interface contracts").

DO NOT modify field names/types without notifying the whole team —
PRUTL's OPA loading and KALKI's rule-citation (FR-20) both depend on this shape.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """FR-5: risk tier assigned to each rule."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ApplicableAction(str, Enum):
    """FR-5: category assigned to each rule. Extend as new categories emerge."""
    DATA_ACCESS = "data-access"
    TOOL_USE = "tool-use"
    RATE_LIMIT = "rate-limit"
    AGENT_COMMUNICATION = "agent-communication"
    GOVERNANCE = "governance"  # process/compliance obligations not tied to a specific technical action


class RuleStatus(str, Enum):
    """FR-7: a rule/bundle is not enforceable until a human marks it active."""
    DRAFT = "draft"           # freshly extracted, not yet reviewed
    PENDING_REVIEW = "pending_review"
    ACTIVE = "active"         # human-signed-off, PRUTL may load it
    REJECTED = "rejected"
    ROLLED_BACK = "rolled_back"  # FR-6


class Rule(BaseModel):
    """
    A single machine-checkable rule extracted from a governance document.
    Matches the JSON shape defined in the File Structure doc's interface contract.
    """

    rule_id: str = Field(
        ...,
        description="Stable unique identifier, e.g. 'eu-ai-act-art9-001'",
    )
    clause_text: str = Field(
        ...,
        description="The original (or lightly cleaned) source clause this rule was extracted from",
    )
    risk_level: RiskLevel
    applicable_action: ApplicableAction

    # --- Fields beyond the minimal interface contract, needed for FR-3/4/6/7 ---
    subject: Optional[str] = Field(
        default=None, description="Who/what this rule applies to, e.g. 'agent', 'operator'"
    )
    condition: Optional[str] = Field(
        default=None, description="Condition under which the obligation/prohibition applies"
    )
    obligation: Optional[str] = Field(
        default=None, description="What must/must not happen, in plain terms"
    )

    source_document: str = Field(
        ..., description="Filename or identifier of the ingested source document"
    )
    version: int = Field(default=1, description="Bumped on every edit; supports FR-6 rollback")
    status: RuleStatus = Field(default=RuleStatus.DRAFT)

    extracted_by: str = Field(
        default="heuristic",
        description="'heuristic', 'llm', or 'human' — FR-2 traceability",
    )
    reviewed_by: Optional[str] = Field(
        default=None, description="Human reviewer identity, set on sign-off (FR-7)"
    )

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    class Config:
        use_enum_values = True