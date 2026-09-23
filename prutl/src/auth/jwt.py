"""
PRUTL auth — JWT issuance and verification (FR-10/FR-11, GitHub issue #13).

Agents prove their identity by asking PRUTL for a short-lived, single-use
authentication challenge bound to their agent_id, signing it with the Ed25519
private key they registered (identity module), and exchanging it for an HS256
JWT signed with the PRUTL_JWT_SIGNING_KEY secret.

Token lifecycle (all reachable via the future gateway):
  request_auth_challenge()  -> records a challenge row in auth_challenges
  issue_token()             -> needs the agent to be 'active', verifies the
                               signature over the challenge and the challenge's
                               single-use status, then mints a short-lived JWT
  verify_token()            -> validates signature / iss / aud / exp and
                               re-checks Postgres that the agent_id inside the
                               token is STILL 'active', so a revocation after
                               issuance is honoured on the very next verify.

Database access reuses identity.db (same env-driven connection layer). There is
no token cache — every verify_token() hits Postgres.
"""

import os
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING
from uuid import UUID

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, field_validator

from identity import db
from identity.models import AgentStatus
from identity.registry import AgentNotFoundError as _IdentityAgentNotFoundError
from identity.registry import lookup as _registry_lookup

if TYPE_CHECKING:
    import psycopg

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

ISSUER = "prutl"
AUDIENCE = "sovereign-oversight"
JWT_ALGORITHM = "HS256"
ASYM_JWT_ALGORITHM = "EdDSA"
JWT_DEFAULT_TTL_MINUTES = 15
AUTH_CHALLENGE_PREFIX = "prutl-auth-v1:"
DEFAULT_AUTH_CHALLENGE_TTL_SECONDS = 120
_MIN_SIGNING_KEY_BYTES = 32

_JWT_KEY_ENV = "PRUTL_JWT_SIGNING_KEY"
_JWT_TTL_ENV = "PRUTL_JWT_TTL_MINUTES"
_AUTH_CHALLENGE_TTL_ENV = "PRUTL_AUTH_CHALLENGE_TTL_SECONDS"
_ASYM_SIGNING_KEY_ENV = "PRUTL_JWT_ASYM_SIGNING_KEY_HEX"
_ASYM_PUBLIC_KEY_ENV = "PRUTL_JWT_ASYM_PUBLIC_KEY_HEX"


class AuthError(Exception):
    """Base error for the auth module."""


class AgentNotFoundError(AuthError):
    """No registered agent with the requested agent_id."""


class AgentNotActiveError(AuthError):
    """The agent exists but is not in 'active' status (e.g. revoked/suspended).

    Carries the agent_id and the current status so a caller (the gateway) can
    audit-log the refusal with a precise reason."""

    def __init__(self, message: str, *, agent_id=None, status=None):
        super().__init__(message)
        self.agent_id = agent_id
        self.status = status


class AuthChallengeError(AuthError):
    """Base error for auth challenge validation failures."""


class AuthChallengeNotFoundError(AuthChallengeError):
    """The submitted challenge was never issued for this agent."""


class AuthChallengeExpiredError(AuthChallengeError):
    """The submitted challenge is past its expiry."""


class AuthChallengeAlreadyUsedError(AuthChallengeError):
    """The submitted challenge was already consumed by an earlier token request."""


class JWTConfigError(AuthError):
    """PRUTL is not configured to sign JWTs (bad/missing PRUTL_JWT_SIGNING_KEY)."""


class TokenVerificationError(AuthError):
    """The token failed signature/claims validation, or claims are malformed."""


class AuthChallengeResponse(BaseModel):
    """Returned by request_auth_challenge()."""

    model_config = ConfigDict(extra="forbid")

    agent_id: UUID
    challenge: str
    expires_at: datetime


class TokenRequest(BaseModel):
    """
    Submitted by an agent to exchange a signed authentication challenge for a JWT.

    - agent_id:   the requesting agent (must match the challenge's issuing agent)
    - challenge:  the exact challenge string PRUTL issued (request_auth_challenge)
    - signature:  Ed25519 signature over the challenge bytes (UTF-8), hex-encoded
    """

    model_config = ConfigDict(extra="forbid")

    agent_id: UUID
    challenge: str
    signature: str

    @field_validator("signature")
    @classmethod
    def _check_signature(cls, v: str) -> str:
        value = v.lower()
        if len(value) != 128 or any(c not in _HEX_CHARS for c in value):
            raise ValueError(
                "signature must be 128 hex characters (64-byte Ed25519 signature)"
            )
        return value


class TokenResponse(BaseModel):
    """Returned by issue_token()."""

    model_config = ConfigDict(extra="forbid")

    token: str
    expires_at: datetime


class VerifiedToken(BaseModel):
    """Returned by verify_token() after signature + claims + DB checks pass."""

    model_config = ConfigDict(extra="forbid")

    sub: UUID
    role: str
    iss: str
    aud: str
    iat: datetime
    exp: datetime


def get_signing_key() -> str:
    """
    Returns the HS256 signing key from PRUTL_JWT_SIGNING_KEY, enforcing the
    HMAC-SHA256 minimum key length (32 bytes). Raises JWTConfigError otherwise.
    """
    key = os.getenv(_JWT_KEY_ENV, "")
    if not key:
        raise JWTConfigError(
            f"Missing {_JWT_KEY_ENV} environment variable needed to sign/verify JWTs."
        )
    if len(key.encode("utf-8")) < _MIN_SIGNING_KEY_BYTES:
        raise JWTConfigError(
            f"{_JWT_KEY_ENV} must be at least {_MIN_SIGNING_KEY_BYTES} bytes for HS256."
        )
    return key


def get_asym_signing_key() -> Ed25519PrivateKey:
    """Returns the Ed25519 private key for asymmetric JWT signing."""
    raw_hex = os.getenv(_ASYM_SIGNING_KEY_ENV, "")
    if not raw_hex:
        audit_hex = os.getenv("PRUTL_AUDIT_SIGNING_KEY_HEX", "")
        if audit_hex and len(audit_hex) == 64:
            return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(audit_hex))
        raise JWTConfigError(
            f"Missing {_ASYM_SIGNING_KEY_ENV} environment variable needed for EdDSA signing."
        )
    raw = bytes.fromhex(raw_hex)
    if len(raw) != 32:
        raise JWTConfigError(f"{_ASYM_SIGNING_KEY_ENV} must be 64 hex characters (32 bytes).")
    return Ed25519PrivateKey.from_private_bytes(raw)


def get_asym_public_key() -> Ed25519PublicKey:
    """Returns the Ed25519 public key for asymmetric JWT verification."""
    pub_hex = os.getenv(_ASYM_PUBLIC_KEY_ENV, "")
    if pub_hex and len(pub_hex) == 64:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    return get_asym_signing_key().public_key()


def get_token_ttl_minutes() -> int:
    """JWT lifetime in minutes — PRUTL_JWT_TTL_MINUTES, default 15."""
    return int(os.getenv(_JWT_TTL_ENV, str(JWT_DEFAULT_TTL_MINUTES)))


def get_auth_challenge_ttl_seconds() -> int:
    """Auth challenge lifetime in seconds — PRUTL_AUTH_CHALLENGE_TTL_SECONDS, default 120."""
    return int(os.getenv(_AUTH_CHALLENGE_TTL_ENV, str(DEFAULT_AUTH_CHALLENGE_TTL_SECONDS)))


def _lookup_agent(agent_id: UUID):
    try:
        return _registry_lookup(agent_id)
    except _IdentityAgentNotFoundError as exc:
        raise AgentNotFoundError(f"No registered agent with agent_id: {agent_id}") from exc


def _require_active(agent) -> None:
    if agent.status != AgentStatus.ACTIVE:
        raise AgentNotActiveError(
            f"agent {agent.agent_id} is not active (status: {agent.status.value})",
            agent_id=agent.agent_id,
            status=agent.status,
        )


@contextmanager
def _connection() -> Iterator["psycopg.Connection"]:
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


def request_auth_challenge(agent_id: UUID, expiry_seconds: int | None = None) -> AuthChallengeResponse:
    """
    FR-11: issues a fresh authentication challenge bound to agent_id.

    The agent must exist and be 'active' (a revoked agent gets no challenge).
    Records the challenge in auth_challenges with single-use semantics.
    `expiry_seconds` overrides the env default (useful in tests).
    """
    agent = _lookup_agent(agent_id)
    _require_active(agent)

    if expiry_seconds is None:
        expiry_seconds = get_auth_challenge_ttl_seconds()
    now = datetime.now(timezone.utc)
    challenge = f"{AUTH_CHALLENGE_PREFIX}{secrets.token_urlsafe(32)}"
    expires_at = now + timedelta(seconds=expiry_seconds)

    with _connection() as conn:
        conn.execute(
            "INSERT INTO auth_challenges "
            "(challenge, agent_id, issued_at, expires_at, used) VALUES (%s, %s, %s, %s, %s)",
            (challenge, agent_id, now, expires_at, False),
        )
        conn.commit()

    return AuthChallengeResponse(agent_id=agent_id, challenge=challenge, expires_at=expires_at)


def _verify_agent_signature(public_key_hex: str, signature_hex: str, challenge: str) -> None:
    """
    Verifies the Ed25519 signature over the challenge bytes against the
    agent's registered public key. Raises AuthError on any failure, so a bad
    signature never consumes a challenge.
    """
    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        public_key.verify(bytes.fromhex(signature_hex), challenge.encode("utf-8"))
    except (ValueError, InvalidSignature) as exc:
        raise AuthError(
            "Token request rejected: signature does not match the agent's registered "
            "public key for the given challenge."
        ) from exc


def issue_token(request: TokenRequest) -> TokenResponse:
    """
    FR-10: exchanges a signed authentication challenge for a short-lived JWT.

    Order of checks (signature first, so bad signatures never burn a challenge):
      1. agent exists and is 'active' in Postgres
      2. signature over the challenge verifies against the agent's public key
      3. challenge exists, is bound to this agent, is unexpired, and is still
         unused — consumed atomically via a conditional UPDATE
    Then mints an HS256 JWT. FR-9: the payload carries ONLY the agent identity
    and standard claims (sub, iss, aud, iat, exp) — never role/permissions, so a
    verifier can never source authorization from a token; role is always looked
    up fresh from the registry at verification time.
    """
    request = TokenRequest.model_validate(request)
    signing_key = get_signing_key()
    agent = _lookup_agent(request.agent_id)
    _require_active(agent)
    _verify_agent_signature(agent.public_key, request.signature, request.challenge)

    now = datetime.now(timezone.utc)
    with _connection() as conn:
        try:
            cur = conn.execute(
                "SELECT expires_at FROM auth_challenges "
                "WHERE challenge = %s AND agent_id = %s",
                (request.challenge, request.agent_id),
            )
            row = cur.fetchone()
            if row is None:
                raise AuthChallengeNotFoundError(
                    "Token request rejected: challenge was never issued for this agent."
                )
            if row[0] <= now:
                raise AuthChallengeExpiredError(
                    "Token request rejected: challenge has expired."
                )

            cur = conn.execute(
                "UPDATE auth_challenges SET used = TRUE "
                "WHERE challenge = %s AND agent_id = %s AND used = FALSE "
                "AND expires_at > %s RETURNING challenge",
                (request.challenge, request.agent_id, now),
            )
            if cur.fetchone() is None:
                raise AuthChallengeAlreadyUsedError(
                    "Token request rejected: challenge was already used."
                )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    exp_at = now + timedelta(minutes=get_token_ttl_minutes())
    claims = {
        "sub": str(request.agent_id),
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(exp_at.timestamp()),
    }
    token = jwt.encode(claims, signing_key, algorithm=JWT_ALGORITHM)
    return TokenResponse(token=token, expires_at=exp_at)


def issue_asymmetric_token(request: TokenRequest) -> TokenResponse:
    """
    Issues an RFC 8037 EdDSA (Ed25519) signed JWT token using PRUTL's private key.
    Verifiers can validate this token using PRUTL's public key without possessing
    the signing secret.
    """
    request = TokenRequest.model_validate(request)
    signing_key = get_asym_signing_key()
    agent = _lookup_agent(request.agent_id)
    _require_active(agent)
    _verify_agent_signature(agent.public_key, request.signature, request.challenge)

    now = datetime.now(timezone.utc)
    with _connection() as conn:
        try:
            cur = conn.execute(
                "SELECT expires_at FROM auth_challenges "
                "WHERE challenge = %s AND agent_id = %s",
                (request.challenge, request.agent_id),
            )
            row = cur.fetchone()
            if row is None:
                raise AuthChallengeNotFoundError(
                    "Token request rejected: challenge was never issued for this agent."
                )
            if row[0] <= now:
                raise AuthChallengeExpiredError(
                    "Token request rejected: challenge has expired."
                )

            cur = conn.execute(
                "UPDATE auth_challenges SET used = TRUE "
                "WHERE challenge = %s AND agent_id = %s AND used = FALSE "
                "AND expires_at > %s RETURNING challenge",
                (request.challenge, request.agent_id, now),
            )
            if cur.fetchone() is None:
                raise AuthChallengeAlreadyUsedError(
                    "Token request rejected: challenge was already used."
                )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    exp_at = now + timedelta(minutes=get_token_ttl_minutes())
    claims = {
        "sub": str(request.agent_id),
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(exp_at.timestamp()),
    }
    token = jwt.encode(claims, signing_key, algorithm=ASYM_JWT_ALGORITHM)
    return TokenResponse(token=token, expires_at=exp_at)


def verify_token(token: str) -> VerifiedToken:
    """
    FR-10: validates a JWT and the agent that issued it.
    Supports both symmetric HS256 and asymmetric EdDSA (Ed25519) tokens.

    Stationary checks (no DB): signature, expiry (exp), issuer (iss="prutl"),
    audience (aud="sovereign-oversight"), required claims.
    Live check (each call): agent_id (sub) must still be 'active' in Postgres —
    a token issued just before revoke() is rejected on the next verify.
    FR-9: the returned role is taken from that SAME fresh registry lookup, never
    from a token claim — a role change after issuance is reflected immediately.
    """
    try:
        header = jwt.get_unverified_header(token)
        alg = header.get("alg", JWT_ALGORITHM)
    except Exception:
        alg = JWT_ALGORITHM

    if alg == ASYM_JWT_ALGORITHM:
        key = get_asym_public_key()
        algorithms = [ASYM_JWT_ALGORITHM]
    else:
        key = get_signing_key()
        algorithms = [JWT_ALGORITHM]

    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=algorithms,
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "iss", "aud", "iat", "exp"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenVerificationError(f"Token verification failed: {exc}") from exc

    try:
        agent_id = UUID(claims["sub"])
    except ValueError as exc:
        raise TokenVerificationError(
            "Token verification failed: sub is not a valid agent UUID."
        ) from exc
    except KeyError as exc:
        raise TokenVerificationError(
            "Token verification failed: missing sub claim."
        ) from exc

    agent = _lookup_agent(agent_id)  # live registry.lookup — role is sourced from here
    _require_active(agent)

    return VerifiedToken(
        sub=agent_id,
        role=agent.role,
        iss=claims.get("iss", ""),
        aud=claims.get("aud", ""),
        iat=datetime.fromtimestamp(claims.get("iat", 0), tz=timezone.utc),
        exp=datetime.fromtimestamp(claims.get("exp", 0), tz=timezone.utc),
    )