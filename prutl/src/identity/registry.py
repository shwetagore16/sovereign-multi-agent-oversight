"""
PRUTL identity — core logic (FR-8/FR-9, issue #12 + replay-protection fix).

Flow:
  1. PRUTL issues a challenge via generate_challenge(). It is persisted in
     pending_challenges with a short expiry (default 120s, configurable via
     PRUTL_CHALLENGE_TTL_SECONDS) and starts unused. The challenge string
     embeds a domain-separation prefix ("prutl-identity-v1:").
  2. The agent signs the exact challenge string bytes (UTF-8) with its
     Ed25519 private key and submits a RegisterRequest.
  3. register() verifies the signature (pure computation, no DB) and then, in
     ONE transaction with the agent INSERT:
       - looks the challenge up            (reject: never issued)
       - checks expiry                     (reject: expired)
       - atomically claims it via
         UPDATE ... WHERE used = FALSE     (reject: already used — this
                                            predicate is the concurrency guard:
                                            two concurrent registrations can't
                                            both succeed off one challenge)
       - inserts the agent_registry row
       - commits exactly once. Any failure rolls the whole transaction back,
         so a challenge is either consumed by a completed registration or it
         remains unused.

PRUTL never sees a private key; every function hits Postgres through db.py on
each call — there is deliberately no caching anywhere.
"""

import os
import secrets
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import db
from .models import AgentRecord, AgentStatus, RegisterRequest

if TYPE_CHECKING:
    import psycopg

CHALLENGE_PREFIX = "prutl-identity-v1:"
CHALLENGE_EXPIRY_ENV = "PRUTL_CHALLENGE_TTL_SECONDS"
CHALLENGE_EXPIRY_SECONDS_DEFAULT = 120

_AGENT_TABLE = "agent_registry"
_CHALLENGE_TABLE = "pending_challenges"
_AGENT_COLUMNS = "agent_id, public_key, role, status, registered_at, revoked_at"


class IdentityError(Exception):
    """Base error for the identity module."""


class RegistrationError(IdentityError):
    """Registration refused — e.g. signature verification failed."""


class AgentNotFoundError(IdentityError):
    """No registered agent with the requested agent_id."""


class AgentStatusTransitionError(IdentityError):
    """The requested status transition is not permitted (e.g. suspending a revoked
    agent — suspension is reversible, revocation is not)."""


class ChallengeError(IdentityError):
    """Base error for challenge validation failures."""


class ChallengeNotFoundError(ChallengeError):
    """The submitted challenge was never issued by PRUTL."""


class ChallengeExpiredError(ChallengeError):
    """The submitted challenge is past its expiry."""


class ChallengeAlreadyUsedError(ChallengeError):
    """The submitted challenge was already consumed by an earlier registration."""


@contextmanager
def _connection() -> Iterator["psycopg.Connection"]:
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


def get_challenge_expiry_seconds() -> int:
    """Challenge lifetime in seconds — PRUTL_CHALLENGE_TTL_SECONDS, default 120."""
    return int(os.getenv(CHALLENGE_EXPIRY_ENV, str(CHALLENGE_EXPIRY_SECONDS_DEFAULT)))


def generate_challenge(expiry_seconds: int | None = None) -> str:
    """
    Issues a fresh challenge and records it in pending_challenges
    (issued_at=now, expires_at=now+ttl, used=FALSE). Returns the challenge
    string an agent must sign. `expiry_seconds` overrides the env default
    (useful for tests; must be a positive value in production).
    """
    if expiry_seconds is None:
        expiry_seconds = get_challenge_expiry_seconds()
    now = datetime.now(timezone.utc)
    challenge = f"{CHALLENGE_PREFIX}{secrets.token_urlsafe(32)}"
    with _connection() as conn:
        conn.execute(
            f"INSERT INTO {_CHALLENGE_TABLE} "
            f"(challenge, issued_at, expires_at, used) VALUES (%s, %s, %s, %s)",
            (challenge, now, now + timedelta(seconds=expiry_seconds), False),
        )
        conn.commit()
    return challenge


def _signing_message(challenge: str) -> bytes:
    """The exact bytes an agent must sign: the challenge as UTF-8."""
    return challenge.encode("utf-8")


def _verify_signature(public_key_hex: str, signature_hex: str, challenge: str) -> None:
    """
    Verifies the Ed25519 signature over the challenge bytes. Raises
    RegistrationError with a clear message on any failure — never lets a
    forged signature reach the database.
    """
    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        public_key.verify(bytes.fromhex(signature_hex), _signing_message(challenge))
    except (ValueError, InvalidSignature) as exc:
        raise RegistrationError(
            "Registration rejected: signature verification failed — signature does "
            "not match the submitted public key for the given challenge."
        ) from exc


def _row_to_record(row) -> AgentRecord:
    agent_id, public_key, role, status, registered_at, revoked_at = row
    return AgentRecord(
        agent_id=agent_id,
        public_key=public_key,
        role=role,
        status=AgentStatus(status) if not isinstance(status, AgentStatus) else status,
        registered_at=registered_at,
        revoked_at=revoked_at,
    )


def register(request: RegisterRequest) -> AgentRecord:
    """
    Registers an agent after (a) verifying proof of possession of the private
    key and (b) atomically consuming the PRUTL-issued challenge.

    Accepts a RegisterRequest (or a dict coerced through Pydantic). The
    signature is verified BEFORE any database work, so a forged signature
    never claims a challenge. The challenge consumption and the agent INSERT
    share one transaction and one commit; a concurrent registration racing on
    the same challenge loses the conditional `UPDATE ... WHERE used = FALSE`
    and is rejected.
    """
    request = RegisterRequest.model_validate(request)
    _verify_signature(request.public_key, request.signature, request.challenge)

    now = datetime.now(timezone.utc)
    agent_id = uuid.uuid4()
    with _connection() as conn:
        try:
            cur = conn.execute(
                f"SELECT expires_at FROM {_CHALLENGE_TABLE} WHERE challenge = %s",
                (request.challenge,),
            )
            row = cur.fetchone()
            if row is None:
                raise ChallengeNotFoundError(
                    "Registration rejected: challenge was never issued by PRUTL."
                )
            if row[0] <= now:
                raise ChallengeExpiredError(
                    "Registration rejected: challenge has expired."
                )

            # Atomic claim: only one concurrent transaction can flip used=FALSE.
            cur = conn.execute(
                f"UPDATE {_CHALLENGE_TABLE} "
                f"SET used = TRUE "
                f"WHERE challenge = %s AND used = FALSE AND expires_at > %s "
                f"RETURNING challenge",
                (request.challenge, now),
            )
            if cur.fetchone() is None:
                raise ChallengeAlreadyUsedError(
                    "Registration rejected: challenge was already used."
                )

            cur = conn.execute(
                f"INSERT INTO {_AGENT_TABLE} "
                f"(agent_id, public_key, role, status, registered_at, revoked_at) "
                f"VALUES (%s, %s, %s, %s, %s, %s) RETURNING {_AGENT_COLUMNS}",
                (agent_id, request.public_key, request.role, AgentStatus.ACTIVE.value, now, None),
            )
            agent_row = cur.fetchone()
            if agent_row is None:
                raise RegistrationError(
                    "Registration failed: database did not return the new row."
                )

            conn.commit()
        except BaseException:
            conn.rollback()
            raise
    return _row_to_record(agent_row)


def revoke(agent_id: UUID) -> AgentRecord:
    """
    Revokes a registered agent: sets status='revoked' and records revoked_at.
    Returns the updated record. Raises AgentNotFoundError if agent_id is
    unknown. Safe to call on an already-revoked agent (idempotent UPDATE).
    """
    revoked_at = datetime.now(timezone.utc)
    with _connection() as conn:
        cur = conn.execute(
            f"UPDATE {_AGENT_TABLE} "
            f"SET status = %s, revoked_at = %s "
            f"WHERE agent_id = %s RETURNING {_AGENT_COLUMNS}",
            (AgentStatus.REVOKED.value, revoked_at, agent_id),
        )
        row = cur.fetchone()
        conn.commit()
    if row is None:
        raise AgentNotFoundError(f"No registered agent with agent_id: {agent_id}")
    return _row_to_record(row)


def suspend(agent_id: UUID) -> AgentRecord:
    """
    Suspends an ACTIVE agent: status='suspended'. This is a REVERSIBLE state —
    distinct from 'revoked' — restored via reinstate(). revoked_at stays NULL.
    Rejections: unknown agent -> AgentNotFoundError; a revoked agent cannot be
    suspended -> AgentStatusTransitionError. Already-suspended is an idempotent
    no-op that returns the current record.
    """
    with _connection() as conn:
        cur = conn.execute(
            f"UPDATE {_AGENT_TABLE} SET status = %s "
            f"WHERE agent_id = %s AND status = %s RETURNING {_AGENT_COLUMNS}",
            (AgentStatus.SUSPENDED.value, agent_id, AgentStatus.ACTIVE.value),
        )
        row = cur.fetchone()
        if row is None:
            current = conn.execute(
                f"SELECT {_AGENT_COLUMNS} FROM {_AGENT_TABLE} WHERE agent_id = %s",
                (agent_id,),
            ).fetchone()
        conn.commit()
    if row is None:
        if current is None:
            raise AgentNotFoundError(f"No registered agent with agent_id: {agent_id}")
        raise AgentStatusTransitionError(
            f"cannot suspend agent {agent_id}: status is {current[3]!r}, "
            f"expected '{AgentStatus.ACTIVE.value}'"
        )
    return _row_to_record(row)


def reinstate(agent_id: UUID) -> AgentRecord:
    """
    Restores a SUSPENDED agent to 'active' (reversible counterpart of suspend()).
    revoked_at is cleared. Rejections: unknown agent -> AgentNotFoundError;
    an agent that is not suspended -> AgentStatusTransitionError.
    """
    with _connection() as conn:
        cur = conn.execute(
            f"UPDATE {_AGENT_TABLE} SET status = %s, revoked_at = NULL "
            f"WHERE agent_id = %s AND status = %s RETURNING {_AGENT_COLUMNS}",
            (AgentStatus.ACTIVE.value, agent_id, AgentStatus.SUSPENDED.value),
        )
        row = cur.fetchone()
        if row is None:
            current = conn.execute(
                f"SELECT {_AGENT_COLUMNS} FROM {_AGENT_TABLE} WHERE agent_id = %s",
                (agent_id,),
            ).fetchone()
        conn.commit()
    if row is None:
        if current is None:
            raise AgentNotFoundError(f"No registered agent with agent_id: {agent_id}")
        current_status = current[3]
        raise AgentStatusTransitionError(
            f"cannot reinstate agent {agent_id}: status is {current_status!r}, "
            f"expected '{AgentStatus.SUSPENDED.value}'"
        )
    return _row_to_record(row)


def lookup(agent_id: UUID) -> AgentRecord:
    """
    Returns the current status and role for a registered agent.

    ALWAYS a fresh SELECT against Postgres — never a cached value — so a
    revocation or reinstate is reflected immediately.
    """
    with _connection() as conn:
        cur = conn.execute(
            f"SELECT {_AGENT_COLUMNS} FROM {_AGENT_TABLE} WHERE agent_id = %s",
            (agent_id,),
        )
        row = cur.fetchone()
    if row is None:
        raise AgentNotFoundError(f"No registered agent with agent_id: {agent_id}")
    return _row_to_record(row)