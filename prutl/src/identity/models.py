"""
PRUTL identity — Pydantic request/response models (FR-8/FR-9, issue #12).

An agent generates its own Ed25519 keypair; PRUTL only ever sees the public
half. Registration carries a signature over a PRUTL-issued challenge that
proves the agent holds the matching private key (see registry.py).
"""

from datetime import datetime
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, field_validator

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


class AgentStatus(str, Enum):
    """Lifecycle state of a registered agent, mirroring schema.sql status column."""
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class RegisterRequest(BaseModel):
    """
    Submitted by an agent to register its public identity.

    - public_key: Ed25519 public key, hex-encoded (64 hex chars = 32 bytes)
    - role: declared role (free-form for now; policy/authorization is a later step)
    - challenge: the exact challenge string PRUTL issued (see generate_challenge)
    - signature: Ed25519 signature over challenge (as UTF-8), hex-encoded
      (128 hex chars = 64 bytes)
    """

    model_config = ConfigDict(extra="forbid")

    public_key: str
    role: str
    challenge: str
    signature: str

    @field_validator("public_key")
    @classmethod
    def _check_public_key(cls, v: str) -> str:
        value = v.lower()
        if len(value) != 64 or any(c not in _HEX_CHARS for c in value):
            raise ValueError(
                "public_key must be 64 hex characters (32-byte Ed25519 public key)"
            )
        return value

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        value = v.lower()
        if len(value) != 128 or any(c not in _HEX_CHARS for c in value):
            raise ValueError(
                "signature must be 128 hex characters (64-byte Ed25519 signature)"
            )
        return value

    @field_validator("role")
    @classmethod
    def _check_role(cls, v: str) -> str:
        value = v.strip()
        if not value:
            raise ValueError("role must not be empty")
        return value


class AgentRecord(BaseModel):
    """
    Canonical view of a registered agent as stored in agent_registry.
    Returned by register(), revoke(), and lookup().
    """

    model_config = ConfigDict(extra="forbid")

    agent_id: UUID
    public_key: str
    role: str
    status: AgentStatus
    registered_at: datetime
    revoked_at: datetime | None = None