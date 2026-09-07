"""
PRUTL audit — append-only authorization log with hash-chaining (issue #16, FR-11).

log_decision() writes each /authorize result to the audit_logs table inside a
transaction serialized by pg_advisory_xact_lock, so two near-simultaneous
requests never corrupt the chain.

Chain construction:
  1. Lock the chain (advisory xact lock).
  2. Read the this_hash of the last appended row (by seq DESC — monotonically
     increasing identity that mirrors append order; GENESIS_PREV_HASH for an
     empty table).
  3. Generate a log_id (client-side uuid4), canonicalize row fields, compute
     this_hash = SHA-256(prev_hash + canonical).
  4. Sign this_hash with Ed25519 (PRUTL_AUDIT_SIGNING_KEY_HEX).
  5. INSERT all columns, commit.

CRITICAL: chain order is the seq (identity) column, NOT wall-clock timestamp —
payload timestamps are created before the lock is acquired, so timestamp order
can disagree with commit order; ordering by timestamp forked the chain under
concurrency.
"""

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from identity import db

if TYPE_CHECKING:
    from gateway.app import AuthorizeResponse

logger = logging.getLogger("prutl.audit")

GENESIS_PREV_HASH = "0" * 64
_CHAIN_LOCK_KEY = 8675309  # arbitrary int for pg_advisory_xact_lock
_AUDIT_SIGNING_KEY_ENV = "PRUTL_AUDIT_SIGNING_KEY_HEX"


class AuditLogUnavailableError(Exception):
    """Audit write failed — caller must deny the action (fail-closed)."""


# ---------------------------------------------------------------------------
# Chain helpers — shared with audit/verify.py
# ---------------------------------------------------------------------------

def get_signing_key() -> Ed25519PrivateKey:
    """Load and validate the Ed25519 private key from the environment."""
    hex_key = os.getenv(_AUDIT_SIGNING_KEY_ENV, "")
    if not hex_key:
        raise AuditLogUnavailableError(
            f"{_AUDIT_SIGNING_KEY_ENV} is not set; cannot sign audit rows"
        )
    raw = bytes.fromhex(hex_key)
    if len(raw) != 32:
        raise AuditLogUnavailableError(
            f"{_AUDIT_SIGNING_KEY_ENV} must be 64 hex chars (32 bytes), "
            f"got {len(raw)} bytes"
        )
    return Ed25519PrivateKey.from_private_bytes(raw)


def get_public_key() -> Ed25519PublicKey:
    """
    Return the public key for verification.

    Tries PRUTL_AUDIT_PUBLIC_KEY_HEX first; falls back to deriving from the
    private key (PRUTL_AUDIT_SIGNING_KEY_HEX).
    """
    pub_hex = os.getenv("PRUTL_AUDIT_PUBLIC_KEY_HEX", "")
    if pub_hex:
        raw = bytes.fromhex(pub_hex)
        if len(raw) != 32:
            raise ValueError(
                f"PRUTL_AUDIT_PUBLIC_KEY_HEX must be 64 hex chars, got {len(raw)} bytes"
            )
        return Ed25519PublicKey.from_public_bytes(raw)

    sk = get_signing_key()
    return sk.public_key()


def canonicalize_row(
    log_id: str,
    timestamp: datetime,
    agent_id: str,
    resource: str,
    action: str,
    decision: str,
    policy_id: str | None,
) -> str:
    """Deterministic canonical JSON for hash computation."""
    ts = timestamp.astimezone(timezone.utc).isoformat()
    return json.dumps(
        {
            "log_id": log_id,
            "timestamp": ts,
            "agent_id": agent_id,
            "resource": resource,
            "action": action,
            "decision": decision,
            "policy_id": policy_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def compute_hash(prev_hash: str, canonical: str) -> str:
    """SHA-256(prev_hash_bytes + canonical_bytes).hexdigest()."""
    return hashlib.sha256(
        (prev_hash + canonical).encode("utf-8")
    ).hexdigest()


def sign_row(private_key: Ed25519PrivateKey, this_hash: str) -> str:
    """Ed25519-sign the UTF-8 bytes of this_hash; return hex signature."""
    return private_key.sign(this_hash.encode("utf-8")).hex()


def verify_signature(public_key: Ed25519PublicKey, this_hash: str, signature_hex: str) -> bool:
    """True if signature_hex is a valid Ed25519 signature over this_hash."""
    try:
        public_key.verify(bytes.fromhex(signature_hex), this_hash.encode("utf-8"))
        return True
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def log_decision(payload: "AuthorizeResponse") -> None:
    """
    Inserts one audit row, chaining it to the previous row.

    Serialised by pg_advisory_xact_lock so two concurrent writers always
    produce a valid linear chain.

    Raises AuditLogUnavailableError on any failure — the caller must deny.
    """
    recorded_at = payload.timestamp
    if not isinstance(recorded_at, datetime) or recorded_at.tzinfo is None:
        recorded_at = datetime.now(timezone.utc)

    private_key = get_signing_key()

    conn = db.connect()
    try:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_CHAIN_LOCK_KEY,))

        row = conn.execute(
            "SELECT this_hash FROM audit_logs "
            "ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = row[0] if row and row[0] else GENESIS_PREV_HASH

        log_id = str(uuid4())
        canonical = canonicalize_row(
            log_id=log_id,
            timestamp=recorded_at,
            agent_id=str(payload.agent_id),
            resource=payload.resource,
            action=payload.action,
            decision=payload.decision.value,
            policy_id=payload.policy_id,
        )
        this_hash = compute_hash(prev_hash, canonical)
        sig = sign_row(private_key, this_hash)

        conn.execute(
            "INSERT INTO audit_logs "
            "(log_id, timestamp, agent_id, resource, action, decision, "
            " policy_id, prev_hash, this_hash, signature) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                log_id,
                recorded_at,
                payload.agent_id,
                payload.resource,
                payload.action,
                payload.decision.value,
                payload.policy_id,
                prev_hash,
                this_hash,
                sig,
            ),
        )
        conn.commit()
    except AuditLogUnavailableError:
        conn.rollback()
        raise
    except Exception as exc:
        conn.rollback()
        logger.error("Audit log write failed: %s", exc)
        raise AuditLogUnavailableError(f"audit insert failed: {exc}") from exc
    finally:
        conn.close()
